// IIS native module: sends every request to the CrowdSec AppSec engine before IIS or ASP.NET
// processes it, and returns 403 when AppSec says ban (unless log_only is set).
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <httpserv.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>

#include "appsec_client.h"
#include "logic.h"

namespace {

const wchar_t kConfigRelPath[] = L"\\CrowdSec\\bouncers\\crowdsec-iis-bouncer.yaml";
const wchar_t kUserAgent[] = L"crowdsec-iis-bouncer/v0.3.0";
const wchar_t kEventSource[] = L"crowdsec-iis-bouncer";

enum EventId : DWORD { kEvBlocked = 1000, kEvDetected = 1001, kEvFailure = 1002, kEvConfig = 1003, kEvStarted = 1004 };

csb::Config g_cfg;
bool g_enabled = false;
// The config was read (so appsec_failure_action is known) but the AppSec client could not be set up:
// every request then gets the failure action instead of passing silently.
bool g_initFailed = false;
HINTERNET g_session = nullptr;
HINTERNET g_connect = nullptr;
std::wstring g_path;
bool g_secure = false;
HANDLE g_eventSource = nullptr;
volatile LONG64 g_lastFailureLog = 0;
volatile LONG g_failuresSinceLog = 0;
volatile LONG g_consecutiveFailures = 0;
volatile LONG64 g_skipUntil = 0;
// Tick of the last AppSec timeout (0 = none yet). An engine swamped by slow requests can miss
// connects, so connect errors then say nothing about whether it is up and must not trip the breaker
// (cancelled calls reset their sockets: 0 TIME_WAIT after 12,800 cancels, so not port exhaustion).
volatile LONG64 g_lastTimeout = 0;
const LONG64 kTimeoutQuietMs = 150000;  // outlasts AppSec working through abandoned bodies
// Synchronous body reads in progress; each holds an IIS thread, so cap them process-wide and per
// client (one client must not take every slot).
const LONG kMaxBodyReads = 32;
const int kMaxBodyReadsPerIp = 8;
volatile LONG g_bodyReads = 0;
SRWLOCK g_ipLock = SRWLOCK_INIT;
std::unordered_map<std::string, int> g_ipBodyReads;  // guarded by g_ipLock
const DWORD kBodyStart = 16 * 1024;     // first buffer for bodies of unknown length
const ULONGLONG kBodyReadMs = 10000;    // wall-clock budget for reading one body

// 64-bit globals: a plain read can tear on x86.
LONG64 Load64(volatile LONG64* p) { return InterlockedCompareExchange64(p, 0, 0); }

// At most `limit` events per window; the rest are counted and reported with the next logged one.
struct LogLimit {
    volatile LONG64 windowStart;
    volatile LONG inWindow;
    volatile LONG suppressed;
};
LogLimit g_verdictLog;  // events 1000/1001
LogLimit g_busyLog;     // too many concurrent body reads
LogLimit g_slowBodyLog; // body read deadline reached and the request not blocked
LogLimit g_bodyLostLog; // InsertEntityBody failed, request answered 500

bool ShouldLog(LogLimit* l, LONG64 now, LONG64 windowMs, LONG limit, LONG* suppressed) {
    *suppressed = 0;
    LONG64 start = Load64(&l->windowStart);
    if (now - start >= windowMs && InterlockedCompareExchange64(&l->windowStart, now, start) == start) {
        InterlockedExchange(&l->inWindow, 0);
        *suppressed = InterlockedExchange(&l->suppressed, 0);
    }
    if (InterlockedIncrement(&l->inWindow) <= limit) return true;
    InterlockedExchangeAdd(&l->suppressed, *suppressed + 1);
    *suppressed = 0;
    return false;
}

std::string Suppressed(LONG n) { return n ? " suppressed_since_last_log=" + std::to_string(n) : std::string(); }

// Client-controlled strings in event text are capped so one request cannot fill a 4000-byte event.
std::string Cap(const std::string& s) { return s.size() > 512 ? s.substr(0, 512) + "..." : s; }

struct SrwExclusive {
    SRWLOCK* lock;
    explicit SrwExclusive(SRWLOCK* l) : lock(l) { AcquireSRWLockExclusive(lock); }
    ~SrwExclusive() { ReleaseSRWLockExclusive(lock); }
    SrwExclusive(const SrwExclusive&) = delete;
    SrwExclusive& operator=(const SrwExclusive&) = delete;
};

// Holds a process-wide and a per-client body-read slot while it lives; taken is false when either
// limit is reached (ipFull says which). The process-wide count only includes requests that passed
// the per-client check, so one client over its cap does not use up the shared slots.
struct BodyReadSlot {
    std::string ip;
    bool taken = false;
    bool ipFull = false;
    bool counted = false;  // g_bodyReads was incremented
    explicit BodyReadSlot(const std::string& clientKey) : ip(clientKey) {
        int n = 0;
        {
            SrwExclusive guard(&g_ipLock);
            n = ++g_ipBodyReads[ip];  // the only call that can throw; nothing is counted if it does
        }
        ipFull = n > kMaxBodyReadsPerIp;
        if (ipFull) return;
        counted = true;
        taken = InterlockedIncrement(&g_bodyReads) <= kMaxBodyReads;
    }
    ~BodyReadSlot() {
        if (counted) InterlockedDecrement(&g_bodyReads);
        SrwExclusive guard(&g_ipLock);
        auto it = g_ipBodyReads.find(ip);
        if (it != g_ipBodyReads.end() && --it->second <= 0) g_ipBodyReads.erase(it);
    }
    BodyReadSlot(const BodyReadSlot&) = delete;
    BodyReadSlot& operator=(const BodyReadSlot&) = delete;
};

// Byte-for-byte widening. WinHTTP narrows header chars through the ANSI code page and fails the
// request (ERROR_INVALID_PARAMETER) on a char it cannot hold, so BuildAppsecHeaders keeps the
// header block 7-bit ASCII (bytes >= 0x80 as %XX); event-log text may still hold any byte.
std::wstring Widen(const std::string& s) {
    std::wstring w(s.size(), L'\0');
    for (size_t i = 0; i < s.size(); ++i) w[i] = static_cast<unsigned char>(s[i]);
    return w;
}

void Log(WORD type, DWORD id, std::string msg) {
    if (!g_eventSource) return;
    if (msg.size() > 4000) msg.resize(4000);
    std::wstring w = Widen(msg);
    LPCWSTR strings[] = {w.c_str()};
    ReportEventW(g_eventSource, type, 0, id, nullptr, 1, 0, strings, nullptr);
}

// ProgramData from HKLM, not from w3wp's environment: with the app pool profile loaded, that block takes
// the pool identity's HKCU\Environment, which the identity itself can write (ProgramData=C:\nowhere).
bool ConfigPath(std::wstring* out) {
    wchar_t v[MAX_PATH];
    DWORD size = sizeof(v);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                     L"ProgramData", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, v,
                     &size) != ERROR_SUCCESS)
        return false;
    std::wstring dir = v;
    const std::wstring sysDrive = L"%SystemDrive%";
    if (dir.size() >= sysDrive.size() &&
        CompareStringOrdinal(dir.c_str(), static_cast<int>(sysDrive.size()), sysDrive.c_str(),
                             static_cast<int>(sysDrive.size()), TRUE) == CSTR_EQUAL) {
        wchar_t win[MAX_PATH];
        UINT n = GetSystemWindowsDirectoryW(win, MAX_PATH);
        if (n < 2 || n >= MAX_PATH || win[1] != L':') return false;
        dir.replace(0, sysDrive.size(), win, 2);
    }
    if (dir.size() < 3 || dir[1] != L':' || dir[2] != L'\\' || dir.find(L'%') != std::wstring::npos) return false;
    *out = dir + kConfigRelPath;
    return true;
}

// False with *err set on failure. Read sharing only: while a writer (install.ps1, an editor) holds the file
// the open fails with ERROR_SHARING_VIOLATION (Init retries) instead of reading a half-written config.
bool ReadConfigFile(std::string* out, DWORD* err) {
    *err = ERROR_SUCCESS;
    std::wstring path;
    if (!ConfigPath(&path)) {
        *err = ERROR_BAD_PATHNAME;  // not "file not found": an init failure, not "not configured"
        return false;
    }
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        *err = GetLastError();
        return false;
    }
    // A file or link a non-admin planted (bouncers\ may inherit ProgramData's Users:create) could point AppSec
    // at the planter's listener: refuse it like an unreadable file (init failure, not "not configured").
    if (!csb::TrustedConfigFile(f)) {
        *err = ERROR_INVALID_OWNER;
        CloseHandle(f);
        return false;
    }
    LARGE_INTEGER size;
    SetLastError(ERROR_INVALID_DATA);  // what a too-large file or a short read reports
    bool ok = GetFileSizeEx(f, &size) && size.QuadPart < 1024 * 1024;
    if (ok) {
        out->resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        ok = out->empty() || (ReadFile(f, &(*out)[0], static_cast<DWORD>(out->size()), &read, nullptr) &&
                              read == out->size());
    }
    if (!ok) *err = GetLastError();
    CloseHandle(f);
    return ok;
}

void Init() {
    g_eventSource = RegisterEventSourceW(nullptr, kEventSource);
    std::string text;
    DWORD err;
    bool read = ReadConfigFile(&text, &err);
    // A writer (install.ps1, an editor) may hold the file for a moment: wait up to 2 s for it.
    for (int i = 0; !read && (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) && i < 20; ++i) {
        Sleep(100);
        read = ReadConfigFile(&text, &err);
    }
    if (!read) {
        // Only a missing file means "not configured". A file that is there but cannot be read (held open
        // without sharing, access denied) is an init failure, logged per request (event 1002); its policy
        // is unknown, so the default failure action (passthrough) applies.
        g_initFailed = err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND;
        Log(EVENTLOG_ERROR_TYPE, kEvConfig,
            "cannot read config file (error " + std::to_string(err) + ")" +
                (err == ERROR_INVALID_OWNER ? " - a link, or owned or writable by someone other than Administrators, SYSTEM or TrustedInstaller" : "") +
                "; " +
                (g_initFailed ? "bouncer init failed, default appsec_failure_action (passthrough) applies"
                              : "bouncer disabled, all requests pass"));
        return;
    }
    std::vector<std::string> errors;
    g_cfg = csb::ParseConfig(text, &errors);
    for (const auto& e : errors) Log(EVENTLOG_WARNING_TYPE, kEvConfig, "config " + e);
    if (g_cfg.api_key.empty()) {
        Log(EVENTLOG_ERROR_TYPE, kEvConfig, "api_key is not set; bouncer disabled, all requests pass");
        return;
    }

    std::wstring url = Widen(g_cfg.appsec_url);
    wchar_t host[256] = {}, path[2048] = {};
    URL_COMPONENTS uc = {sizeof(uc)};
    uc.lpszHostName = host;
    uc.dwHostNameLength = ARRAYSIZE(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = ARRAYSIZE(path);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) {
        g_initFailed = true;
        Log(EVENTLOG_ERROR_TYPE, kEvConfig, "appsec_url is not a valid URL; appsec_failure_action applies to every request");
        return;
    }
    g_path = path[0] ? path : L"/";
    g_secure = uc.nScheme == INTERNET_SCHEME_HTTPS;

    // Asynchronous, so appsec_timeout_ms can be one deadline for the whole call (see appsec_client.cpp).
    g_session = WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS,
                            WINHTTP_FLAG_ASYNC);
    if (g_session) g_connect = WinHttpConnect(g_session, host, uc.nPort, 0);
    if (!g_connect) {
        g_initFailed = true;
        Log(EVENTLOG_ERROR_TYPE, kEvConfig,
            "WinHTTP init failed (" + std::to_string(GetLastError()) + "); appsec_failure_action applies to every request");
        return;
    }
    // WinHTTP callbacks can run after a call returns (a cancelled call's last ones): keep the DLL loaded.
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCWSTR>(&Init), &self);
    // A host name is resolved per connection and its addresses are tried in turn: "localhost" tries ::1
    // first, and a refused connect takes about 2 s, past appsec_timeout_ms, so AppSec is never reached.
    IN6_ADDR ip6;
    IN_ADDR ip4;
    if (InetPtonW(AF_INET, host, &ip4) != 1 && InetPtonW(AF_INET6, host, &ip6) != 1)
        Log(EVENTLOG_WARNING_TYPE, kEvConfig,
            "appsec_url host is a name, not an IP address: if its first address does not answer within "
            "appsec_timeout_ms, AppSec is never reached; use the IP address of AppSec's listen_addr");
    g_enabled = true;
    Log(EVENTLOG_INFORMATION_TYPE, kEvStarted,
        "started: appsec_url=" + g_cfg.appsec_url + " log_only=" + (g_cfg.log_only ? "true" : "false") +
            " timeout_ms=" + std::to_string(g_cfg.appsec_timeout_ms) +
            " failure_action=" + (g_cfg.failure_blocks ? "ban" : "passthrough") +
            " max_body_bytes=" + std::to_string(g_cfg.max_body_bytes));
}

void Shutdown() {
    if (g_connect) WinHttpCloseHandle(g_connect);
    if (g_session) WinHttpCloseHandle(g_session);
    if (g_eventSource) DeregisterEventSource(g_eventSource);
    g_connect = g_session = nullptr;
    g_eventSource = nullptr;
    g_enabled = g_initFailed = false;
}

std::string FormatIp(const SOCKADDR* sa) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (!sa) return "";
    if (sa->sa_family == AF_INET) {
        inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, buf, sizeof(buf));
    } else if (sa->sa_family == AF_INET6) {
        const in6_addr& a = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(&a)) inet_ntop(AF_INET, &a.u.Byte[12], buf, sizeof(buf));
        else inet_ntop(AF_INET6, &a, buf, sizeof(buf));
    }
    return buf;
}

// Per-client key for the body-read cap: the IPv4 address, or the /64 of an IPv6 one (one host
// usually holds a whole /64 and could otherwise take every slot with a few addresses).
std::string SlotKey(const SOCKADDR* sa) {
    if (!sa || sa->sa_family != AF_INET6) return FormatIp(sa);
    in6_addr a = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&a)) return FormatIp(sa);
    memset(&a.u.Byte[8], 0, 8);
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, &a, buf, sizeof(buf));
    return std::string(buf) + "/64";
}

// Request header names indexed by HTTP_HEADER_ID (http.h, HttpHeaderCacheControl..HttpHeaderUserAgent).
const char* const kKnownHeaders[HttpHeaderRequestMaximum] = {
    "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma", "Trailer", "Transfer-Encoding", "Upgrade",
    "Via", "Warning", "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language",
    "Content-Location", "Content-MD5", "Content-Range", "Expires", "Last-Modified", "Accept", "Accept-Charset",
    "Accept-Encoding", "Accept-Language", "Authorization", "Cookie", "Expect", "From", "Host", "If-Match",
    "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards",
    "Proxy-Authorization", "Referer", "Range", "TE", "Translate", "User-Agent"};

std::string Known(const HTTP_REQUEST* raw, HTTP_HEADER_ID id) {
    const HTTP_KNOWN_HEADER& h = raw->Headers.KnownHeaders[id];
    return h.pRawValue ? std::string(h.pRawValue, h.RawValueLength) : std::string();
}

// The host http.sys routed on (absolute-form URI host wins over the Host header), as host[:port].
std::string RoutedHost(const HTTP_REQUEST* raw) {
    const HTTP_COOKED_URL& cu = raw->CookedUrl;
    if (!cu.pHost || !cu.HostLength) return Known(raw, HttpHeaderHost);
    int chars = cu.pAbsPath ? static_cast<int>(cu.pAbsPath - cu.pHost) : cu.HostLength / sizeof(wchar_t);
    char buf[512];
    int n = WideCharToMultiByte(CP_UTF8, 0, cu.pHost, chars, buf, sizeof(buf), nullptr, nullptr);
    return n > 0 ? std::string(buf, n) : Known(raw, HttpHeaderHost);
}

// The path IIS routes on, in UTF-8: http.sys has already decoded and canonicalized it. Empty if absent.
std::string CookedPath(const HTTP_REQUEST* raw) {
    const HTTP_COOKED_URL& cu = raw->CookedUrl;
    if (!cu.pAbsPath) return std::string();
    const wchar_t* end = cu.pAbsPath + cu.AbsPathLength / sizeof(wchar_t);  // lengths are in bytes
    if (cu.pQueryString && cu.pQueryString >= cu.pAbsPath && cu.pQueryString < end) end = cu.pQueryString;
    int chars = static_cast<int>(end - cu.pAbsPath);
    if (chars <= 0) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, cu.pAbsPath, chars, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, cu.pAbsPath, chars, &out[0], n, nullptr, nullptr) != n) return std::string();
    return out;
}

// Only "the engine is not there" errors trip the breaker. Timeouts and HTTP error statuses can be
// caused by one client's request, so they fail only that request.
bool EngineUnreachable(DWORD err) {
    switch (err) {
    case ERROR_WINHTTP_CANNOT_CONNECT:
    case ERROR_WINHTTP_CONNECTION_ERROR:
    case ERROR_WINHTTP_NAME_NOT_RESOLVED:
        return true;
    default:
        return false;
    }
}

// CallAppsec plus circuit-breaker bookkeeping: after 5 "cannot reach the engine" errors in a row,
// AppSec is skipped for 10 s so a dead engine does not cost every request a connect attempt.
// *localReject is set when WinHTTP refused the request itself (ERROR_INVALID_PARAMETER): only the
// client's bytes can cause that, so it must not become a passthrough failure.
// engineReached: an earlier call of this request got an answer, so a connect cut short by the shared
// deadline is a slow call (fails closed), not a stopped engine.
unsigned CallAndTrack(const std::string& headers, const void* body, DWORD bodyLen, ULONGLONG deadline,
                      bool engineReached, bool* localReject, bool* timedOut) {
    DWORD err = 0;
    unsigned status = csb::CallAppsec(g_connect, g_path, g_secure, Widen(headers), body, bodyLen, deadline, &err);
    if (status == 0 && engineReached && EngineUnreachable(err)) err = ERROR_WINHTTP_TIMEOUT;
    if (status == 0 && err == ERROR_INVALID_PARAMETER) *localReject = true;
    LONG64 now = static_cast<LONG64>(GetTickCount64());
    if (status == 0 && err == ERROR_WINHTTP_TIMEOUT) {
        *timedOut = true;
        InterlockedExchange64(&g_lastTimeout, now);
    } else if (status == 0 && EngineUnreachable(err)) {
        LONG64 lastTimeout = Load64(&g_lastTimeout);
        bool recentTimeout = lastTimeout != 0 && now - lastTimeout < kTimeoutQuietMs;
        if (!recentTimeout && InterlockedIncrement(&g_consecutiveFailures) >= 5) {
            InterlockedExchange(&g_consecutiveFailures, 0);
            InterlockedExchange64(&g_skipUntil, now + 10000);
        }
    } else if (status != 0) {  // the engine answered, so it is reachable
        InterlockedExchange(&g_consecutiveFailures, 0);
    }
    return status;
}

// A dead engine fails every request: log at most once a minute, with the count since the last log.
void LogFailure(bool block, const char* what, const std::string& detail) {
    LONG64 now = static_cast<LONG64>(GetTickCount64());
    LONG failures = InterlockedIncrement(&g_failuresSinceLog);
    LONG64 last = Load64(&g_lastFailureLog);
    if (now - last > 60000 && InterlockedCompareExchange64(&g_lastFailureLog, now, last) == last) {
        InterlockedExchangeAdd(&g_failuresSinceLog, -failures);
        Log(EVENTLOG_ERROR_TYPE, kEvFailure,
            std::string(what) + ", request " + (block ? "blocked" : "passed") +
                " failures_since_last_log=" + std::to_string(failures) + detail);
    }
}

// Answers with a short plain-text status and ends the request.
REQUEST_NOTIFICATION_STATUS SendStatus(IHttpContext* ctx, USHORT code, const char* reason, const char* body) {
    IHttpResponse* resp = ctx->GetResponse();
    resp->Clear();
    resp->SetStatus(code, reason);
    resp->SetHeader(HttpHeaderContentType, "text/plain", 10, TRUE);
    HTTP_DATA_CHUNK chunk;
    chunk.DataChunkType = HttpDataChunkFromMemory;
    chunk.FromMemory.pBuffer = const_cast<char*>(body);  // string literal, only read
    chunk.FromMemory.BufferLength = static_cast<ULONG>(strlen(body));
    DWORD sent = 0;
    resp->WriteEntityChunks(&chunk, 1, FALSE, TRUE, &sent);
    // Send it now: once the headers are out, ASP.NET cannot replace the answer with its own error page
    // (seen in testing: a 400 "invalid characters" page written later in the same request).
    resp->Flush(FALSE, FALSE, &sent);
    return RQ_NOTIFICATION_FINISH_REQUEST;
}

// The bouncer itself failed (no memory, exception, init failure, body read error): apply appsec_failure_action,
// as for an AppSec failure, since passing would be a bypass a client could trigger; a request that sent
// (or would send) AppSec more than kFailClosedBytes, or timed out, is blocked either way. Never throws.
REQUEST_NOTIFICATION_STATUS ApplyFailure(IHttpContext* ctx, const char* what, const std::string& detail,
                                         size_t appsecBytes = 0, bool timedOut = false) {
    bool block = csb::FailureBlocks(g_cfg, appsecBytes, timedOut);
    try {
        LogFailure(block, what, detail);
        if (block) return SendStatus(ctx, 503, "Service Unavailable", "Service Unavailable\r\n");
    } catch (...) {
    }
    return block ? RQ_NOTIFICATION_FINISH_REQUEST : RQ_NOTIFICATION_CONTINUE;
}

class BouncerModule : public CHttpModule {
public:
    REQUEST_NOTIFICATION_STATUS OnBeginRequest(IHttpContext* ctx, IHttpEventProvider*) override {
        if (!g_enabled) {
            if (g_initFailed) return ApplyFailure(ctx, "bouncer init failed (see event 1003)", std::string());
            return RQ_NOTIFICATION_CONTINUE;  // no readable config or no api_key: no policy (logged at start)
        }
        bool bodyHeld = false;  // body bytes read but not yet put back
        size_t sentBytes = 0;   // what AppSec is (or would be) sent so far; SIZE_MAX after a timeout
        try {
            return Check(ctx, &bodyHeld, &sentBytes);
        } catch (...) {  // the failure action, never an unhandled exception in the worker process
            // A request whose body was consumed must not go on without it, whatever the failure action.
            if (bodyHeld) return SendStatus(ctx, 500, "Internal Server Error", "Internal Server Error\r\n");
            return ApplyFailure(ctx, "unexpected error in the bouncer", std::string(), sentBytes);
        }
    }

private:
    static REQUEST_NOTIFICATION_STATUS Check(IHttpContext* ctx, bool* bodyHeld, size_t* sentBytes) {
        IHttpRequest* req = ctx->GetRequest();
        const HTTP_REQUEST* raw = req->GetRawHttpRequest();
        // For the catch-all (FailureBlocks), counted before anything can throw: URL and header bytes.
        size_t rawBytes = raw->RawUrlLength;
        for (int i = 0; i < HttpHeaderRequestMaximum; ++i) rawBytes += raw->Headers.KnownHeaders[i].RawValueLength;
        for (USHORT i = 0; i < raw->Headers.UnknownHeaderCount; ++i)
            rawBytes += raw->Headers.pUnknownHeaders[i].NameLength + raw->Headers.pUnknownHeaders[i].RawValueLength;
        *sentBytes = rawBytes;

        csb::RequestInfo ri;
        ri.ip = FormatIp(req->GetRemoteAddress());
        ri.uri = csb::ToOriginForm(std::string(raw->pRawUrl ? raw->pRawUrl : "", raw->RawUrlLength));
        ri.host = RoutedHost(raw);
        ri.verb = req->GetHttpMethod();
        ri.user_agent = Known(raw, HttpHeaderUserAgent);
        ri.http_version = raw->Version.MajorVersion * 10 + raw->Version.MinorVersion;

        csb::Headers headers;
        for (int i = 0; i < HttpHeaderRequestMaximum; ++i) {
            const HTTP_KNOWN_HEADER& kh = raw->Headers.KnownHeaders[i];
            if (kh.pRawValue && kh.RawValueLength) headers.emplace_back(kKnownHeaders[i], std::string(kh.pRawValue, kh.RawValueLength));
        }
        for (USHORT i = 0; i < raw->Headers.UnknownHeaderCount; ++i) {
            const HTTP_UNKNOWN_HEADER& uh = raw->Headers.pUnknownHeaders[i];
            if (uh.pName && uh.pRawValue)
                headers.emplace_back(std::string(uh.pName, uh.NameLength), std::string(uh.pRawValue, uh.RawValueLength));
        }

        // Body: the first max_body_bytes (de-chunked by IIS) are read, sent to AppSec, and put back with
        // InsertEntityBody; any remainder stays queued in http.sys for the application to read.
        // shortcut: the read is synchronous, so a client trickling a body holds an IIS thread (at most
        // kMaxBodyReads of them, kMaxBodyReadsPerIp per client, see SlotKey, for at most kBodyReadMs plus
        // one ReadEntityBody call, which can block until IIS/http.sys entity-body timeout); go async in v0.2.
        void* body = nullptr;
        DWORD bodyLen = 0;
        std::string bodyNote;
        bool readTimedOut = false;
        bool bodyCut = true;  // only a prefix (maybe none) of the body was read: a multipart close may be missing
        const char* readFailure = nullptr;  // the body could not be read in full: inspect what arrived
        std::string cl = Known(raw, HttpHeaderContentLength);
        unsigned long contentLength = cl.empty() ? 0 : strtoul(cl.c_str(), nullptr, 10);
        bool chunked = !Known(raw, HttpHeaderTransferEncoding).empty();
        // HTTP/2 bodies may come without Content-Length; http.sys flags requests that still have a body to read.
        bool hasBody = contentLength > 0 || chunked || raw->EntityChunkCount > 0 ||
                       (raw->Flags & HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS) != 0;
        if (g_cfg.max_body_bytes && hasBody) {
            BodyReadSlot slot(SlotKey(req->GetRemoteAddress()));
            if (!slot.taken) {
                // Never let the request skip inspection: that would be a bypass anyone can trigger.
                LONG dropped = 0;
                bool logIt = ShouldLog(&g_busyLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped);
                try {  // the 503 must happen even if building the log line fails
                    std::string what = g_cfg.log_only ? "passed (log_only)" : "answered 503";
                    if (logIt)
                        Log(EVENTLOG_WARNING_TYPE, kEvFailure,
                            std::string("body inspection skipped: too many concurrent body reads") +
                                (slot.ipFull ? " from this IP" : "") + "; request " + what + " ip=" + ri.ip +
                                " uri=" + Cap(ri.uri) + Suppressed(dropped));
                } catch (...) {
                }
                if (g_cfg.log_only) return RQ_NOTIFICATION_CONTINUE;
                return SendStatus(ctx, 503, "Service Unavailable", "Service Unavailable\r\n");
            }
            DWORD cap = g_cfg.max_body_bytes;
            if (contentLength > 0 && !chunked && contentLength < cap) cap = contentLength;
            // Start small and double as bytes arrive, so a request that claims (Content-Length) or may send
            // a large body but sends nothing does not cost max_body_bytes. The buffer is on the heap and
            // freed here: request memory would keep every outgrown buffer until the request ends.
            DWORD size = cap < kBodyStart ? cap : kBodyStart;
            std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[size]);
            if (!buf) readFailure = "cannot allocate the body buffer";  // URI and headers are still inspected
            unsigned long readHr = 0;
            ULONGLONG deadline = GetTickCount64() + kBodyReadMs;
            while (buf && bodyLen < cap) {
                if (GetTickCount64() > deadline) {  // a trickled body must not hold a slot for ever
                    readTimedOut = true;  // inspect what arrived; see the 408 below
                    break;
                }
                if (bodyLen == size) {
                    DWORD bigger = size > cap / 2 ? cap : size * 2;
                    std::unique_ptr<BYTE[]> grown(new (std::nothrow) BYTE[bigger]);
                    if (!grown) {
                        readFailure = "cannot grow the body buffer";
                        break;
                    }
                    memcpy(grown.get(), buf.get(), bodyLen);
                    buf = std::move(grown);
                    size = bigger;
                }
                DWORD got = 0;
                BOOL pending = FALSE;
                HRESULT hr = req->ReadEntityBody(buf.get() + bodyLen, size - bodyLen, FALSE, &got, &pending);
                if (hr == HRESULT_FROM_WIN32(ERROR_HANDLE_EOF) || (hr == S_OK && got == 0)) {
                    // A part of a body must not be inspected as if it were all of it.
                    if (csb::PrematureEof(contentLength, chunked, bodyLen)) readFailure = "request body ended before Content-Length";
                    break;
                }
                if (FAILED(hr) || got == 0) {  // another success code with no bytes is not a known EOF
                    readFailure = FAILED(hr) ? "cannot read the request body" : "unexpected empty body read";
                    readHr = static_cast<unsigned long>(hr);
                    break;
                }
                bodyLen += got;
                *sentBytes = rawBytes + bodyLen;
                *bodyHeld = true;  // only once bytes were really consumed
            }
            // Put the bytes back before anything that can throw, so a request that continues keeps its body.
            // InsertEntityBody keeps the pointer until the request ends, so the bytes move to request memory.
            if (bodyLen) {
                body = ctx->AllocateRequestMemory(bodyLen);
                if (body) memcpy(body, buf.get(), bodyLen);
            }
            buf.reset();
            if (bodyLen && (!body || FAILED(req->InsertEntityBody(body, bodyLen)))) {
                // The application would get a truncated body, so end the request even in log_only.
                LONG dropped = 0;
                try {  // the 500 must happen even if building the log line fails
                    if (ShouldLog(&g_bodyLostLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped))
                        Log(EVENTLOG_ERROR_TYPE, kEvFailure,
                            "cannot put the request body back; request body lost, request answered 500 ip=" + ri.ip +
                                " uri=" + Cap(ri.uri) + Suppressed(dropped));
                } catch (...) {
                }
                return SendStatus(ctx, 500, "Internal Server Error", "Internal Server Error\r\n");
            }
            *bodyHeld = false;
            // No Content-Length and not chunked is an HTTP/2 body of unknown length: cap reached counts as truncated.
            bool capped = bodyLen == g_cfg.max_body_bytes && (chunked || contentLength == 0 || contentLength > bodyLen);
            if (capped) bodyNote = " body=truncated-to-max_body_bytes";
            // A timed-out or failed read was cut short too (it gets 408 or the failure action anyway).
            bodyCut = capped || readTimedOut || readFailure != nullptr;
            if (readTimedOut) bodyNote = " body=read-timeout-at-" + std::to_string(bodyLen) + "-bytes";
            // Returning here would skip the URI and headers too, a bypass any client can trigger by
            // cutting its body short: inspect what arrived; a 403 blocks, anything else is the failure action.
            if (readFailure)
                bodyNote = " body=read-stopped-at-" + std::to_string(bodyLen) + "-bytes" +
                           (readHr ? " hr=" + std::to_string(readHr) : std::string());
        }

        LARGE_INTEGER t0, t1, freq;
        QueryPerformanceCounter(&t0);
        LONG64 now = static_cast<LONG64>(GetTickCount64());
        unsigned status = 0;
        std::string ct = Known(raw, HttpHeaderContentType);
        // What AppSec inspects of the body: a body cut short (max_body_bytes, read stop) without a trailing partial
        // UTF-8 character, on which Go's XML reader would fail; the application still gets every byte.
        std::string_view seen(static_cast<const char*>(body), bodyLen);
        if (bodyCut) seen = seen.substr(0, csb::Utf8CutLength(seen));
        // ASP.NET decodes the body and the query string with x-up-devcap-post-charset or, when there is a
        // body (inspected or not), the Content-Type charset (ibm037, utf-16, utf-7...); AppSec reads raw
        // bytes and would see nothing, so a charset it cannot read is a detection.
        // A body that carries its own charset (UTF-16/32 byte-order mark, XML encoding) is the same case.
        bool badCharset = (hasBody && csb::UnsafeBodyCharset(ct)) || csb::UnsafeDevcapCharset(headers) ||
                          (!seen.empty() && csb::UnsafeBodyEncoding(seen));
        // Go's multipart parser (AppSec) and ASP.NET's can split one body into different form fields and
        // files; a multipart body not in the canonical form browsers send is a detection.
        bool badMultipart =
            hasBody && csb::UnsafeMultipart(ct, seen, bodyCut);
        // A JSON or XML body AppSec's parser fails on, stops in or splits differently from ASP.NET's would hide its
        // fields from AppSec's rules: judged on the raw body (the form copy is for forms only).
        bool badStructure =
            hasBody && !seen.empty() && csb::UnsafeStructuredBody(ct, seen, bodyCut);
        // AppSec does not inflate a compressed body; ASP.NET Core's UseRequestDecompression does.
        bool badEncoding = hasBody && csb::UnsafeContentEncoding(headers);
        // A form or JSON to classic ASP.NET, JSON or XML to ASP.NET Core: AppSec can read it only one way.
        bool badType = hasBody && csb::AmbiguousBodyType(ct);
        // Client X-Crowdsec-Appsec-* headers never reach AppSec (they would spoof its inputs) but do reach the app.
        // Not part of the gate below: AppSec still inspects (and alerts on) the rest of the request.
        bool badHeader = csb::SpoofedAppsecHeader(headers);
        bool localReject = badCharset || badMultipart || badStructure || badEncoding || badType;
        // ASP.NET's Request.Form decodes %uXXXX in a form body as it does in the URL: AppSec gets a copy
        // with those translated and repeated names' values joined as Request.Form and Request.Params join
        // them (the application keeps the original bytes).
        // That copy can be 9x the body. AppSec's time grows with it (a 10 MB copy took 3.8 s in the live test,
        // past any timeout); past its body limit (CrowdSec max_body_size, 10 MiB by default) AppSec drops it,
        // cuts the joined pairs off its end ("partial") or skips the body ("allow"); and building it can run a
        // 32-bit pool out of memory: a copy over FormCopyLimit, or one that cannot be built, is a detection.
        const void* inspect = body;
        DWORD inspectLen = static_cast<DWORD>(seen.size());
        std::string form;
        bool badCopy = false;
        if (!seen.empty() && !localReject && csb::IsFormUrlencoded(ct)) {
            size_t q = ri.uri.find('?');
            std::string_view query = q == std::string::npos ? std::string_view() : std::string_view(ri.uri).substr(q + 1);
            try {
                badCopy = !csb::FormCopy(seen, query, headers,
                                         csb::FormCopyLimit(g_cfg.max_body_bytes), &form);
            } catch (const std::bad_alloc&) {
                badCopy = true;
            }
            localReject = badCopy;
            inspect = form.data();
            inspectLen = static_cast<DWORD>(form.size());
        }
        std::string cookedUri;
        std::string appsecHeaders;
        if (!localReject) appsecHeaders = csb::BuildAppsecHeaders(ri, headers, g_cfg.api_key, !form.empty());
        // What AppSec is sent (or would be, if skipped): past kFailClosedBytes a failure blocks (FailureBlocks).
        size_t appsecBytes = appsecHeaders.size() + (std::max)(inspectLen, bodyLen);
        *sentBytes = (std::max)(*sentBytes, appsecBytes);
        bool timedOut = false;  // AppSec was reachable but too slow: something in this request may have made it so
        // Requests skipped by the circuit breaker (see CallAndTrack) get the failure action.
        if (!localReject && now >= Load64(&g_skipUntil)) {
            // appsec_timeout_ms is one deadline for every AppSec call of this request, both calls included.
            ULONGLONG deadline = GetTickCount64() + g_cfg.appsec_timeout_ms;
            status = CallAndTrack(appsecHeaders, inspect, inspectLen, deadline, false, &localReject, &timedOut);
            if (timedOut) *sentBytes = SIZE_MAX;  // a timeout fails closed, also if a later step throws
            // IIS routes on the cooked path, so "/x%u002Eaxd" or "/a\..\x.axd" would slip past rules
            // anchored on "/x.axd" if AppSec saw only the raw one. When the two differ, a second call
            // sends the cooked path (plus the raw query), also when the first call failed (a client
            // may have made it fail on purpose). A block (403, 431) from any call blocks; otherwise a failure
            // of either call is a failure; otherwise the request is allowed.
            // ASP.NET also runs "/upload.aspx/a" as /upload.aspx (PATH_INFO "/a"): then one more call sends the
            // cooked path cut after the handler segment, so rules anchored on "/upload.aspx" (endsWith) see it.
            size_t q = ri.uri.find('?');
            std::string rawPath = ri.uri.substr(0, q);
            std::string cooked = CookedPath(raw);
            std::string handler = csb::HandlerPath(cooked);
            bool reached = status != 0;
            for (const std::string* alt : {&cooked, &handler}) {
                if (csb::MapStatus(status) == csb::Verdict::Block || localReject || alt->empty() ||
                    !csb::NeedsCookedCheck(rawPath, *alt))
                    continue;
                if (alt == &handler && handler == cooked) continue;  // already sent
                csb::RequestInfo rc = ri;
                rc.uri = csb::PercentEncodePath(*alt) + (q == std::string::npos ? std::string() : ri.uri.substr(q));
                cookedUri = rc.uri;
                std::string cookedHeaders = csb::BuildAppsecHeaders(rc, headers, g_cfg.api_key, !form.empty());
                appsecBytes = (std::max)(appsecBytes, cookedHeaders.size() + size_t{inspectLen});
                *sentBytes = (std::max)(*sentBytes, appsecBytes);
                unsigned cookedStatus = CallAndTrack(cookedHeaders, inspect, inspectLen, deadline, reached,
                                                     &localReject, &timedOut);
                reached |= cookedStatus != 0;
                if (csb::MapStatus(cookedStatus) == csb::Verdict::Block || status == 200) status = cookedStatus;
            }
            if (timedOut) *sentBytes = SIZE_MAX;
        }
        localReject |= badHeader;
        QueryPerformanceCounter(&t1);
        QueryPerformanceFrequency(&freq);
        long long us = (t1.QuadPart - t0.QuadPart) * 1000000 / freq.QuadPart;

        csb::Verdict v = localReject ? csb::Verdict::Block : csb::MapStatus(status);
        if (v == csb::Verdict::Allow && !readFailure) return Pass(ctx, readTimedOut, ri, bodyNote);

        // From here the verdict is decided: a failure to build a log line must not turn a 403 into a pass.
        std::string detail;
        try {
            detail = " ip=" + ri.ip + " verb=" + Cap(ri.verb) + " host=" + Cap(ri.host) + " uri=" + Cap(ri.uri) +
                     (cookedUri.empty() ? std::string() : " cooked_uri=" + Cap(cookedUri)) +
                     " appsec_status=" + std::to_string(status) + " appsec_us=" + std::to_string(us) + bodyNote;
        } catch (...) {
        }
        if (readFailure && v != csb::Verdict::Block) return ApplyFailure(ctx, readFailure, detail, appsecBytes, timedOut);
        bool block;
        if (v == csb::Verdict::Block) {
            block = !g_cfg.log_only;
            // An attack flood must not wrap the event log: bursts of 20, at most 5 a second sustained.
            LONG dropped = 0;
            try {  // the 403 must happen even if building the log line fails
                if (ShouldLog(&g_verdictLog, now, 4000, 20, &dropped))
                    Log(EVENTLOG_WARNING_TYPE, block ? kEvBlocked : kEvDetected,
                        std::string(block ? "blocked" : "detected (log_only, not blocked)") +
                            (badCharset ? ": charset AppSec cannot read (Content-Type, x-up-devcap-post-charset or body BOM/XML encoding)"
                                          " content_type=" + Cap(ct)
                             : badMultipart ? ": multipart body not in canonical form content_type=" + Cap(ct)
                             : badEncoding ? ": Content-Encoding AppSec cannot read content_encoding=" +
                                                 Cap(Known(raw, HttpHeaderContentEncoding))
                             : badType ? ": Content-Type is a different body type to classic ASP.NET and ASP.NET Core content_type=" + Cap(ct)
                             : badStructure ? ": JSON or XML body AppSec cannot parse content_type=" + Cap(ct)
                             : badCopy ?": form copy for AppSec over its limit (2x max_body_bytes, within 10 MiB)"
                                         " body_bytes=" + std::to_string(bodyLen)
                             : badHeader ? std::string(": client sent an X-Crowdsec-Appsec-* header")
                             : localReject ? std::string(": appsec request rejected locally (invalid header)")
                                           : std::string()) +
                            detail +
                            Suppressed(dropped));
            } catch (...) {
            }
        } else {
            block = csb::FailureBlocks(g_cfg, appsecBytes, timedOut);
            try {  // a throw here would skip Pass() and its 408 for a timed-out body
                LogFailure(block,
                           !block || g_cfg.failure_blocks ? "appsec failure"
                           : timedOut                     ? "appsec timeout (fails closed)"
                                                          : "appsec failure on a request over 16 KiB (fails closed)",
                           detail + " appsec_bytes=" + std::to_string(appsecBytes));
            } catch (...) {
            }
        }
        if (!block) return Pass(ctx, readTimedOut, ri, bodyNote);
        return SendStatus(ctx, 403, "Forbidden", "Forbidden\r\n");
    }

    // Lets an uninspected-or-allowed request go on, except that in enforce mode a client that did not
    // send its body within the read deadline gets 408 (its body was only partly inspected). A timed-out
    // read is logged either way (event 1002, at most once a minute).
    static REQUEST_NOTIFICATION_STATUS Pass(IHttpContext* ctx, bool readTimedOut, const csb::RequestInfo& ri,
                                            const std::string& bodyNote) {
        if (!readTimedOut) return RQ_NOTIFICATION_CONTINUE;
        LONG dropped = 0;
        try {  // the 408 must happen even if building the log line fails
            if (ShouldLog(&g_slowBodyLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped))
                Log(EVENTLOG_WARNING_TYPE, kEvFailure,
                    std::string("body read timed out; partial body inspected; request ") +
                        (g_cfg.log_only ? "passed (log_only)" : "answered 408") + " ip=" + ri.ip +
                        " uri=" + Cap(ri.uri) + bodyNote + Suppressed(dropped));
        } catch (...) {
        }
        if (g_cfg.log_only) return RQ_NOTIFICATION_CONTINUE;
        return SendStatus(ctx, 408, "Request Timeout", "Request Timeout\r\n");
    }
};

class BouncerFactory : public IHttpModuleFactory {
public:
    HRESULT GetHttpModule(CHttpModule** module, IModuleAllocator*) override {
        *module = new (std::nothrow) BouncerModule();
        return *module ? S_OK : E_OUTOFMEMORY;
    }
    void Terminate() override {
        Shutdown();
        delete this;
    }
};

}  // namespace

HRESULT __stdcall RegisterModule(DWORD, IHttpModuleRegistrationInfo* info, IHttpServer*) {
    try {
        Init();
    } catch (...) {  // e.g. out of memory: treat as an init failure, never pass silently once a policy was read
        if (!g_enabled) {
            g_initFailed = !g_cfg.api_key.empty();
            try {
                Log(EVENTLOG_ERROR_TYPE, kEvConfig,
                    g_initFailed ? "unexpected error during init; appsec_failure_action applies to every request"
                                 : "unexpected error during init; bouncer disabled, all requests pass");
            } catch (...) {
            }
        }
    }
    auto* factory = new (std::nothrow) BouncerFactory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT hr = info->SetRequestNotifications(factory, RQ_BEGIN_REQUEST, 0);
    if (FAILED(hr)) {
        delete factory;
        return hr;
    }
    // Run before URL Rewrite site/app rules, auth and ASP.NET, like ModSecurity's IIS module
    // (URL Rewrite global rules run earlier, in GL_PRE_BEGIN_REQUEST).
    return info->SetPriorityForRequestNotification(RQ_BEGIN_REQUEST, PRIORITY_ALIAS_FIRST);
}
