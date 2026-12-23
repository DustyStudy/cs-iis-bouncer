// IIS native module: sends every request to the CrowdSec AppSec engine before IIS or ASP.NET
// processes it, and returns 403 when AppSec says ban (unless log_only is set).
#define _CRT_RAND_S  // rand_s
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
#include <optional>
#include <string>

#include "appsec_client.h"
#include "logic.h"
#include "module_logic.h"
#include "version.h"

// Stub of the logic lane's interface: delete it once src/logic.h declares Reading and ExtraReadings.
namespace csb {
struct Reading {
    std::string query;  // replaces the request's query, without '?'; empty: the original one
    std::string body;   // with type, replace the body and Content-Type; an empty type keeps those of the first call
    std::string type;
};
static bool ExtraReadings(const RequestInfo&, const Headers&, std::string_view, bool, size_t, std::vector<Reading>*) { return true; }
// Stub too: 0 until the logic lane's Config has appsec_routines; then use g_cfg.appsec_routines instead.
template <class C>
auto AppsecRoutines(const C& c, int) -> decltype(c.appsec_routines) { return c.appsec_routines; }
template <class C>
unsigned AppsecRoutines(const C&, long) { return 0; }
}  // namespace csb

namespace {

using csb::SrwExclusive;

const wchar_t kConfigRelPath[] = L"\\CrowdSec\\bouncers\\crowdsec-iis-bouncer.yaml";
const wchar_t kUserAgent[] = L"crowdsec-iis-bouncer/v" CSB_VERSION;
const wchar_t kEventSource[] = L"crowdsec-iis-bouncer";

// 1005 is install.ps1's hub task.
enum EventId : DWORD {
    kEvBlocked = 1000, kEvDetected = 1001, kEvFailure = 1002, kEvConfig = 1003, kEvStarted = 1004,
    kEvBodyLimit = 1006, kEvCounters = 1007, kEvProtection = 1008
};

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
volatile LONG g_consecutiveFailures = 0;
volatile LONG64 g_skipUntil = 0;
// Tick of the last AppSec timeout (0 = none yet). An engine swamped by slow requests can miss
// connects, so connect errors then say nothing about whether it is up and must not trip the breaker
// (cancelled calls reset their sockets: 0 TIME_WAIT after 12,800 cancels, so not port exhaustion).
volatile LONG64 g_lastTimeout = 0;
const LONG64 kTimeoutQuietMs = 150000;  // outlasts AppSec working through abandoned bodies
volatile LONG g_unprotected = 0;  // AppSec gives no verdicts or refuses the key (event 1008 on each change)
volatile LONG64 g_failingSince = 0;     // tick of the first failure since AppSec's last verdict, 0 = none
volatile LONG64 g_lastFailure = 0;
const LONG64 kUnprotectedMs = 60000;    // no verdict for this long, whatever the failure: protection is lost
const LONG64 kFailureGapMs = 30000;     // failures further apart than this are separate incidents
// Requests with a body over kFailClosedBytes being inspected; each holds an IIS thread and AppSec's time, so they are
// capped process-wide and per client (one client must not take every slot): max_concurrent_bodies(_per_client).
SRWLOCK g_slotLock = SRWLOCK_INIT;
csb::BodySlots g_slots;  // guarded by g_slotLock
// Null without appsec_routines. Never deleted: WinHTTP's callbacks give places back after Shutdown too.
csb::AppsecGate* g_gate = nullptr;
// Bodies being read. g_readsLock and a BodyRead's own lock are never held together: CancelIo under the second one may
// take a while, and every request with a body needs the first.
SRWLOCK g_readsLock = SRWLOCK_INIT;
csb::BodyReads g_reads;           // guarded by g_readsLock, as is g_readTimerOn
PTP_TIMER g_readTimer = nullptr;  // runs while g_reads is not empty: ends reads that are due
bool g_readTimerOn = false;
const DWORD kReadTimerMs = 500;

const size_t kMaxReadings = 8;  // more other readings of one request than this are a detection

// 64-bit globals: a plain read can tear on x86.
LONG64 Load64(volatile LONG64* p) { return InterlockedCompareExchange64(p, 0, 0); }

// At most `limit` events per window; the rest are counted and reported with the next logged one.
struct LogLimit {
    volatile LONG64 windowStart;
    volatile LONG inWindow;
    volatile LONG suppressed;
};
LogLimit g_verdictLog;  // events 1000/1001 on an AppSec verdict
LogLimit g_localLog;    // events 1000/1001 on a local check: cheap to trigger, so they must not hide the others
LogLimit g_passedLog;   // failures where the request went on uninspected
LogLimit g_failedLog;   // failures where it was blocked: must not hide the ones that passed
LogLimit g_busyLog;     // no body slot left
LogLimit g_slowBodyLog; // body read ended at its deadline or evicted, and the request not blocked
LogLimit g_bodyLostLog; // InsertEntityBody failed, request answered 500
SRWLOCK g_bodyLimitLock = SRWLOCK_INIT;
csb::BodyLimitLog g_bodyLimitLog;  // body longer than max_body_bytes, allowed; guarded by g_bodyLimitLock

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

// Totals of this worker process, logged as event 1007 (LogCounters): events are rate-limited, these are not.
struct Counters {
    volatile LONG64 requests, blocked, detected, uninspected, bodyPartial;
};
Counters g_count;
volatile LONG64 g_lastCounters = 0;
const LONG64 kCountersMs = 15 * 60 * 1000;

// Holds a body slot (see csb::BodySlots) while it lives; taken is false when none is left for this client
// (ipFull) or for anyone.
struct BodyReadSlot {
    std::string key, wide;
    bool taken = false;
    bool ipFull = false;
    explicit BodyReadSlot(const std::string& ip) : key(csb::SlotKey(ip, 8)), wide(csb::SlotKey(ip, 6)) {
        SrwExclusive guard(&g_slotLock);
        auto r = g_slots.Take(key, wide, g_cfg.max_concurrent_bodies_per_client, g_cfg.max_concurrent_bodies);
        taken = r == csb::BodySlots::Result::Taken;
        ipFull = r == csb::BodySlots::Result::ClientFull;
    }
    ~BodyReadSlot() {
        if (!taken) return;
        SrwExclusive guard(&g_slotLock);
        g_slots.Release(key, wide);
    }
    BodyReadSlot(const BodyReadSlot&) = delete;
    BodyReadSlot& operator=(const BodyReadSlot&) = delete;
};

// Ends a body read that is late or evicted: with it pending, its completion then resumes the request.
void EndRead(csb::BodyRead& r, csb::BodyRead::Stop why) {
    SrwExclusive guard(&r.lock);
    switch (r.StopRead(why, GetTickCount64())) {
    case csb::BodyRead::Cancel::Io:
        r.ctx->CancelIo();  // an error (nothing left to cancel) means the completion is on its way
        break;
    case csb::BodyRead::Cancel::Connection:
        r.ctx->GetResponse()->ResetConnection();
        break;
    default:
        break;
    }
}

void CALLBACK OnReadTimer(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER timer) {
    try {
        std::vector<std::shared_ptr<csb::BodyRead>> due;
        {
            SrwExclusive guard(&g_readsLock);
            g_reads.Due(GetTickCount64(), &due);
            if (g_reads.Empty()) {
                SetThreadpoolTimer(timer, nullptr, 0, 0);
                g_readTimerOn = false;
            }
        }
        for (const auto& r : due) EndRead(*r, csb::BodyRead::Stop::Deadline);
    } catch (...) {  // no memory: the next tick tries again
    }
}

// Counts the buffer bytes of a read and, over a limit, ends other reads (or this one).
void HoldBytes(csb::BodyRead& r, size_t bytes) {
    std::shared_ptr<csb::BodyRead> victim;
    do {
        {
            SrwExclusive guard(&g_readsLock);
            g_reads.Hold(r, bytes);
            victim = g_reads.Evict();
        }
        if (victim) EndRead(*victim, csb::BodyRead::Stop::Evicted);
    } while (victim);
}

bool ShouldLogBodyLimit(const std::string& ip, const std::string& path, LONG64 now, LONG* suppressed) {
    const std::string key = csb::SlotKey(ip, 6);  // one IPv6 host may hold many /64s
    SrwExclusive guard(&g_bodyLimitLock);
    return g_bodyLimitLog.ShouldLog(key, path, now, suppressed);
}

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

void LogCounters() {
    LONG64 requests = Load64(&g_count.requests);
    if (requests)
        Log(EVENTLOG_INFORMATION_TYPE, kEvCounters,
            "totals of this worker process: requests=" + std::to_string(requests) +
                " blocked=" + std::to_string(Load64(&g_count.blocked)) +
                " detected=" + std::to_string(Load64(&g_count.detected)) +
                " passed_uninspected=" + std::to_string(Load64(&g_count.uninspected)) +
                " passed_body_partly_inspected=" + std::to_string(Load64(&g_count.bodyPartial)));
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

// True when AppSec gave a verdict: it runs and accepts the key.
bool Protecting(unsigned status) { return csb::MapStatus(status) != csb::Verdict::Failure; }

// One event when protection is lost (the caller decides that it is: the start check, the breaker, a 401 or a minute
// without a verdict) and one
// when AppSec answers again.
void TrackProtection(unsigned status, DWORD err) {
    if (Protecting(status)) {
        if (g_unprotected && InterlockedExchange(&g_unprotected, 0))
            Log(EVENTLOG_INFORMATION_TYPE, kEvProtection, "protection restored: AppSec answers again");
    } else if (!InterlockedExchange(&g_unprotected, 1)) {
        Log(EVENTLOG_ERROR_TYPE, kEvProtection,
            std::string("protection lost: ") + (status == 401 ? "AppSec rejects the api_key" : "no usable answer from AppSec") +
                "; requests get the failure action appsec_status=" + std::to_string(status) +
                " appsec_error=" + std::to_string(err));
    }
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
    std::string copy;
    const bool haveCopy = csb::ReadConfigCopy(HKEY_LOCAL_MACHINE, &copy);
    if (!read) {
        // Only a missing file means "not configured". One that is there but cannot be used (held open without sharing,
        // access denied, not trusted) must not switch inspection off: install.ps1's copy applies. Without a copy it is
        // an init failure, logged per request (event 1002); the policy is unknown, so g_cfg's log_only default applies:
        // requests pass.
        g_initFailed = err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND;
        const bool useCopy = g_initFailed && haveCopy;
        Log(EVENTLOG_ERROR_TYPE, kEvConfig,
            "cannot read config file (error " + std::to_string(err) + ")" +
                (err == ERROR_INVALID_OWNER ? " - a link, or owned or writable by someone other than Administrators, SYSTEM or TrustedInstaller" : "") +
                "; " +
                (useCopy ? "using the copy install.ps1 made, edits made since then do not apply; repair the file and rerun install.ps1"
                 : g_initFailed ? "bouncer init failed, policy unknown, all requests pass uninspected; there is no copy of it, rerun install.ps1"
                                : "bouncer disabled, all requests pass"));
        if (!useCopy) return;
        text = copy;
    }
    // A copy whose key was revoked would refuse every request, one without a key would pass them silently: the policy
    // is unknown then too.
    auto copyUnusable = [](const char* why) {
        g_cfg = csb::Config();
        g_initFailed = true;
        Log(EVENTLOG_ERROR_TYPE, kEvConfig,
            std::string("config file cannot be used and the installed copy has ") + why +
                "; bouncer init failed, policy unknown, all requests pass uninspected; rerun install.ps1");
    };
    std::vector<std::string> errors;
    g_cfg = csb::ParseConfig(text, &errors);
    for (const auto& e : errors)
        Log(EVENTLOG_ERROR_TYPE, kEvConfig, "config " + csb::LogValue(e) + "; an invalid line is ignored: an earlier valid one or the default applies");
    if (g_cfg.api_key.empty()) {
        if (!read) return copyUnusable("no api_key");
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

    g_readTimer = CreateThreadpoolTimer(OnReadTimer, nullptr, nullptr);
    if (!g_readTimer) {  // body reads would have no deadline
        g_initFailed = true;
        Log(EVENTLOG_ERROR_TYPE, kEvConfig,
            "cannot create a timer (" + std::to_string(GetLastError()) + "); appsec_failure_action applies to every request");
        return;
    }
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
    char narrow[1024] = {};
    WideCharToMultiByte(CP_UTF8, 0, host, -1, narrow, sizeof(narrow) - 1, nullptr, nullptr);
    const bool local = csb::IsLoopbackHost(narrow);
    if (!g_secure && !local)
        Log(EVENTLOG_WARNING_TYPE, kEvConfig,
            "appsec_url is plain http to another machine: the API key and every request's cookies, credentials and "
            "body cross the network in clear text; use https");
    const unsigned routines = csb::AppsecRoutines(g_cfg, 0);
    if (routines)
        g_gate = new csb::AppsecGate(routines, csb::AppsecGate::Cap(routines, local ? GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) : 0));
    else
        Log(EVENTLOG_WARNING_TYPE, kEvConfig,
            "appsec_routines is not set: one client's slow requests can make AppSec too slow for every other client; set "
            "it to the 'routines' of AppSec's acquisition (1 if that has none)");
    // Ask AppSec once, so "started" says whether requests will be inspected. A stopped engine costs a start up to 2 s.
    csb::RequestInfo probe;
    probe.ip = "127.0.0.1";
    probe.uri = "/";
    probe.host = "localhost";
    probe.verb = "GET";
    DWORD probeErr = 0;
    unsigned probeStatus = csb::CallAppsec(g_connect, g_path, g_secure, Widen(csb::BuildAppsecHeaders(probe, {}, g_cfg.api_key)),
                                           nullptr, 0, GetTickCount64() + 2000, &probeErr);
    if (!read && probeStatus == 401) return copyUnusable("an api_key AppSec rejects");
    g_initFailed = false;
    g_enabled = true;
    Log(EVENTLOG_INFORMATION_TYPE, kEvStarted,
        "started: version=" CSB_VERSION " appsec_url=" + g_cfg.appsec_url + " log_only=" + (g_cfg.log_only ? "true" : "false") +
            " timeout_ms=" + std::to_string(g_cfg.appsec_timeout_ms) +
            " failure_action=" + (g_cfg.failure_blocks ? "ban" : "passthrough") +
            " max_body_bytes=" + std::to_string(g_cfg.max_body_bytes) +
            " body_limit_action=" + (g_cfg.body_limit == csb::BodyLimit::Block ? "block" : g_cfg.body_limit == csb::BodyLimit::Log ? "log" : "pass") +
            " overrides=" + std::to_string(g_cfg.overrides.size()) +
            " appsec_routines=" + std::to_string(routines) +
            " trusted_proxies=" + std::to_string(g_cfg.trusted_proxies.size()) +
            " config=" + (read ? "file" : "copy") +
            (!read || copy == text ? "" : haveCopy ? " fallback_copy=stale" : " fallback_copy=missing") +
            " config_errors=" + std::to_string(errors.size()) +
            " appsec_check=" + (Protecting(probeStatus) ? "ok" : "failed"));
    TrackProtection(probeStatus, probeErr);
}

void Shutdown() {
    if (g_enabled) {
        try {
            LogCounters();
        } catch (...) {
        }
    }
    if (g_readTimer) {
        SetThreadpoolTimer(g_readTimer, nullptr, 0, 0);
        WaitForThreadpoolTimerCallbacks(g_readTimer, TRUE);
        CloseThreadpoolTimer(g_readTimer);
        g_readTimer = nullptr;
    }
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

csb::Headers RequestHeaders(const HTTP_REQUEST* raw) {
    csb::Headers headers;
    for (int i = 0; i < HttpHeaderRequestMaximum; ++i) {
        const HTTP_KNOWN_HEADER& kh = raw->Headers.KnownHeaders[i];
        if (kh.pRawValue) headers.emplace_back(kKnownHeaders[i], std::string(kh.pRawValue, kh.RawValueLength));
    }
    for (USHORT i = 0; i < raw->Headers.UnknownHeaderCount; ++i) {
        const HTTP_UNKNOWN_HEADER& uh = raw->Headers.pUnknownHeaders[i];
        if (uh.pName)  // pRawValue can be null for an empty value; the application still finds the header
            headers.emplace_back(std::string(uh.pName, uh.NameLength),
                                 uh.pRawValue ? std::string(uh.pRawValue, uh.RawValueLength) : std::string());
    }
    return headers;
}

struct BodyInfo {
    unsigned long contentLength;
    bool chunked, present;
    explicit BodyInfo(const HTTP_REQUEST* raw)
        : contentLength(strtoul(Known(raw, HttpHeaderContentLength).c_str(), nullptr, 10)),
          chunked(!Known(raw, HttpHeaderTransferEncoding).empty()),
          // HTTP/2 bodies may come without Content-Length; http.sys flags requests that still have a body to read.
          present(contentLength > 0 || chunked || raw->EntityChunkCount > 0 ||
                  (raw->Flags & HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS) != 0) {}
};

// The IIS site name in UTF-8, as it is in the config file.
std::string SiteName(IHttpContext* ctx) {
    IHttpSite* site = ctx->GetSite();
    PCWSTR w = site ? site->GetSiteName() : nullptr;
    if (!w) return std::string();
    char buf[1024];
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, sizeof(buf), nullptr, nullptr);
    return n > 1 ? std::string(buf, n - 1) : std::string();
}

// Names one request in its event and in the answer the client sees, so a complaint finds its event.
std::string NewRequestId() {
    unsigned char b[8];
    for (size_t i = 0; i < sizeof(b); i += sizeof(unsigned)) {
        unsigned r = 0;
        if (rand_s(&r) != 0) return std::string();
        memcpy(b + i, &r, sizeof(r));
    }
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : b) {
        out += hex[c >> 4];
        out += hex[c & 0x0F];
    }
    return out;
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

std::string Utf8(const wchar_t* w, int chars) {
    if (chars <= 0) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, chars, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, w, chars, &out[0], n, nullptr, nullptr) != n) return std::string();
    return out;
}

// The path IIS routes on, in UTF-8: http.sys has already decoded and canonicalized it. Empty if absent.
std::string CookedPath(const HTTP_REQUEST* raw) {
    const HTTP_COOKED_URL& cu = raw->CookedUrl;
    if (!cu.pAbsPath) return std::string();
    const wchar_t* end = cu.pAbsPath + cu.AbsPathLength / sizeof(wchar_t);  // lengths are in bytes
    if (cu.pQueryString && cu.pQueryString >= cu.pAbsPath && cu.pQueryString < end) end = cu.pQueryString;
    const std::string path = Utf8(cu.pAbsPath, static_cast<int>(end - cu.pAbsPath));
    return path.empty() ? path : csb::ToOriginForm(path);  // an ARR rule's target is "http://farm/path"
}

// The query string the application gets, with its '?': http.sys leaves it as sent, a rewrite replaces it.
std::string CookedQuery(const HTTP_REQUEST* raw) {
    const HTTP_COOKED_URL& cu = raw->CookedUrl;
    return cu.pQueryString ? Utf8(cu.pQueryString, cu.QueryStringLength / sizeof(wchar_t)) : std::string();
}

// The path of the raw URL, as the client sent it (or as a rewrite left it).
std::string RawPath(const HTTP_REQUEST* raw) {
    const std::string uri = csb::ToOriginForm(std::string(raw->pRawUrl ? raw->pRawUrl : "", raw->RawUrlLength));
    return uri.substr(0, uri.find('?'));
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
// deadline is a slow call (fails closed), not a stopped engine. So is a connect that fails while calls time out: a
// client can swamp the engine with slow bodies, and its small request must not pass because the connect was missed.
// (An engine that really stops within kTimeoutQuietMs of a timeout blocks small requests until that has passed.)
// ip: the client, whose calls wait here while others are in AppSec (see csb::AppsecGate). *waited is set when that took
// until the deadline: a timeout too, but no sign of a slow engine by itself, so not in g_lastTimeout.
unsigned CallAndTrack(const std::string& ip, const std::string& headers, const void* body, DWORD bodyLen, ULONGLONG deadline,
                      bool engineReached, bool* localReject, bool* timedOut, bool* waited, DWORD* lastErr) {
    DWORD err = 0;
    const std::wstring wide = Widen(headers);
    if (GetTickCount64() >= deadline) {  // used up by this request's earlier calls: never started, so not in g_lastTimeout
        *lastErr = ERROR_WINHTTP_TIMEOUT;
        *timedOut = true;
        return 0;
    }
    using Gate = csb::AppsecGate::Result;
    std::unique_ptr<csb::AppsecPlace> place;
    const Gate gate = g_gate ? g_gate->Enter(csb::SlotKey(ip, 8), csb::SlotKey(ip, 6), deadline, &place) : Gate::Entered;
    unsigned status = 0;
    if (gate == Gate::Entered)
        status = csb::CallAppsec(g_connect, g_path, g_secure, wide, body, bodyLen, deadline, &err, std::move(place));
    else
        err = gate == Gate::Late ? ERROR_WINHTTP_TIMEOUT : ERROR_WINHTTP_CANNOT_CONNECT;
    if (gate == Gate::Late) *waited = true;
    if (status == 0) *lastErr = err;
    if (status == 0 && engineReached && EngineUnreachable(err)) err = ERROR_WINHTTP_TIMEOUT;
    if (status == 0 && err == ERROR_INVALID_PARAMETER) *localReject = true;
    LONG64 now = static_cast<LONG64>(GetTickCount64());
    if (status == 0 && err == ERROR_WINHTTP_TIMEOUT) {
        *timedOut = true;
        if (gate == Gate::Entered) InterlockedExchange64(&g_lastTimeout, now);
    } else if (status == 0 && EngineUnreachable(err)) {
        LONG64 lastTimeout = Load64(&g_lastTimeout);
        bool recentTimeout = lastTimeout != 0 && now - lastTimeout < kTimeoutQuietMs;
        if (recentTimeout) {
            *timedOut = true;
        } else if (gate == Gate::Entered && InterlockedIncrement(&g_consecutiveFailures) >= 5) {
            InterlockedExchange(&g_consecutiveFailures, 0);
            InterlockedExchange64(&g_skipUntil, now + 10000);
            if (g_gate) g_gate->Abandon();
            TrackProtection(status, err);
        }
    } else if (status != 0) {  // the engine answered, so it is reachable
        InterlockedExchange(&g_consecutiveFailures, 0);
        if (Protecting(status) || status == 401) TrackProtection(status, 0);  // another error status is that request's
    }
    // A hung engine, or one that answers every request with an error, never trips the breaker: a minute without any
    // verdict is lost protection too. One client's slow requests do not count while others get verdicts.
    if (Protecting(status)) {
        InterlockedExchange64(&g_failingSince, 0);
    } else if (!*localReject) {
        if (now - InterlockedExchange64(&g_lastFailure, now) > kFailureGapMs) InterlockedExchange64(&g_failingSince, 0);
        LONG64 since = InterlockedCompareExchange64(&g_failingSince, now, 0);
        if (since && now - since >= kUnprotectedMs) TrackProtection(status, err);
    }
    return status;
}

// A dead engine fails every request: log at most once a minute for each outcome, with the count dropped since.
void LogFailure(bool block, const char* what, const std::string& detail) {
    if (!block) InterlockedIncrement64(&g_count.uninspected);
    LONG dropped = 0;
    if (ShouldLog(block ? &g_failedLog : &g_passedLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped))
        Log(EVENTLOG_ERROR_TYPE, kEvFailure,
            std::string(what) + ", request " + (block ? "blocked" : "passed") + Suppressed(dropped) + detail);
}

// Answers with a short plain-text status and ends the request. id: the event's request_id, shown to the client.
// dropRest: the client still owes a part of its body: close the connection instead of waiting for it (http.sys would,
// for up to 120 s). HTTP/1.x only: on HTTP/2 it may end the connection's other streams.
REQUEST_NOTIFICATION_STATUS SendStatus(IHttpContext* ctx, USHORT code, const char* reason, const char* body,
                                       const std::string& id = std::string(), bool dropRest = false) {
    if (code == 403 || code == 503) InterlockedIncrement64(&g_count.blocked);
    if (!id.empty()) {  // request memory: IIS may still read the chunk after this returns
        const size_t n = strlen(body) + id.size() + 32;
        char* text = static_cast<char*>(ctx->AllocateRequestMemory(static_cast<DWORD>(n)));
        if (text && sprintf_s(text, n, "%sRequest ID: %s\r\n", body, id.c_str()) > 0) body = text;
    }
    IHttpResponse* resp = ctx->GetResponse();
    resp->Clear();
    if (dropRest && ctx->GetRequest()->GetRawHttpRequest()->Version.MajorVersion < 2) resp->SetNeedDisconnect();
    resp->SetStatus(code, reason);
    resp->SetHeader(HttpHeaderContentType, "text/plain", 10, TRUE);
    HTTP_DATA_CHUNK chunk;
    chunk.DataChunkType = HttpDataChunkFromMemory;
    chunk.FromMemory.pBuffer = const_cast<char*>(body);  // only read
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
REQUEST_NOTIFICATION_STATUS ApplyFailure(IHttpContext* ctx, const csb::Policy& policy, const char* what,
                                         const std::string& detail, size_t appsecBytes = 0, bool timedOut = false,
                                         const std::string& id = std::string()) {
    bool block = csb::FailureBlocks(policy, appsecBytes, timedOut);
    try {
        LogFailure(block, what, detail);
    } catch (...) {
    }
    try {
        if (block) return SendStatus(ctx, 503, "Service Unavailable", "Service Unavailable\r\n", id);
    } catch (...) {
    }
    return block ? RQ_NOTIFICATION_FINISH_REQUEST : RQ_NOTIFICATION_CONTINUE;
}

class BouncerModule : public CHttpModule {
public:
    REQUEST_NOTIFICATION_STATUS OnBeginRequest(IHttpContext* ctx, IHttpEventProvider*) override {
        if (!g_enabled) {
            if (g_initFailed) {
                csb::Policy policy = g_cfg;
                try {
                    policy = PolicyOf(ctx);
                } catch (...) {  // no memory: the general settings
                }
                if (policy.off) return RQ_NOTIFICATION_CONTINUE;
                return ApplyFailure(ctx, policy, "bouncer init failed (see event 1003)", std::string());
            }
            return RQ_NOTIFICATION_CONTINUE;  // no readable config or no api_key: no policy (logged at start)
        }
        InterlockedIncrement64(&g_count.requests);
        LONG64 now = static_cast<LONG64>(GetTickCount64()), last = Load64(&g_lastCounters);
        if (now - last >= kCountersMs && InterlockedCompareExchange64(&g_lastCounters, now, last) == last && last) {
            try {
                LogCounters();
            } catch (...) {
            }
        }
        return Run(ctx, nullptr);
    }

    REQUEST_NOTIFICATION_STATUS OnAsyncCompletion(IHttpContext* ctx, DWORD, BOOL, IHttpEventProvider*,
                                                  IHttpCompletionInfo* info) override {
        return Run(ctx, info);
    }

    // After every module's BEGIN_REQUEST, so after URL Rewrite's site and application rules. What its global rules
    // changed shows here too: the first look sends the client's own query.
    REQUEST_NOTIFICATION_STATUS OnPostBeginRequest(IHttpContext* ctx, IHttpEventProvider*) override { return Again(ctx, true); }

    // The last point before the handler: after HttpContext.RewritePath, and with the handler known.
    REQUEST_NOTIFICATION_STATUS OnPostPreExecuteRequestHandler(IHttpContext* ctx, IHttpEventProvider*) override {
        return Again(ctx, false);
    }

private:
    std::shared_ptr<csb::BodyRead> read_;  // set once, before the first read; null: no body to read
    // The request as the client sent it, for the second look (Again), which must not read the body or judge the policy,
    // the client's address or the host again: a rule may have rewritten what they come from.
    struct First {
        // An enforcing site let the request go on after the last look. Not after a log_only hit: that site would have
        // ended it there, so log_only stays an exact preview and logs it once.
        bool open = false;
        csb::Policy pol;
        std::string ip, host, id, uri;
        void* body = nullptr;  // what is inspected of it, in request memory
        DWORD bodyLen = 0;
        bool hasBody = false;
        bool capped = false;       // more body than AppSec is shown (all of it with max_body_bytes 0)
        bool bodyCut = true;       // only a prefix (maybe none) of the body was read: a multipart close may be missing
        bool uninspected = false;  // counted in g_count
        std::string bodyNote;
    } first_;
    csb::Look seen_;  // what the last look asked AppSec about

    // The request from its start (info null) or from the end of an asynchronous read. After a PENDING result another
    // thread may already have ended the request and deleted this object: nothing of either may be used then.
    REQUEST_NOTIFICATION_STATUS Run(IHttpContext* ctx, IHttpCompletionInfo* info) {
        bool bodyHeld = false;  // body bytes read but not yet put back
        size_t sentBytes = 0;   // what AppSec is (or would be) sent so far; SIZE_MAX after a timeout
        first_.pol = g_cfg;     // until Check has resolved the site's and path's overrides
        std::shared_ptr<csb::BodyRead> read;  // declared before any guard on its lock: the lock outlives its release
        try {
            if (info) {
                read = read_;
                if (!read || !Completed(*read, info))
                    return ApplyFailure(ctx, first_.pol, "unexpected completion in the bouncer", std::string());
            } else {
                read = read_ = StartRead(ctx);
            }
            if (read) {
                if (Pump(ctx, read.get())) return RQ_NOTIFICATION_PENDING;
                bodyHeld = read->len != 0;
            }
            return Check(ctx, read.get(), nullptr, &bodyHeld, &sentBytes);
        } catch (...) {  // the failure action, never an unhandled exception in the worker process
            // A request whose body was consumed must not go on without it, whatever the failure action.
            if (bodyHeld) return SendStatus(ctx, 500, "Internal Server Error", "Internal Server Error\r\n");
            return ApplyFailure(ctx, first_.pol, "unexpected error in the bouncer", std::string(), sentBytes);
        }
    }

    // The second look: asks AppSec again when the application gets another URL, script or (early) headers than those the
    // last look was about.
    REQUEST_NOTIFICATION_STATUS Again(IHttpContext* ctx, bool early) {
        if (!first_.open) return RQ_NOTIFICATION_CONTINUE;
        bool bodyHeld = false;
        size_t sentBytes = 0;
        try {
            const HTTP_REQUEST* raw = ctx->GetRequest()->GetRawHttpRequest();
            const std::string cooked = CookedPath(raw);
            csb::Look now;
            now.paths.push_back(cooked);
            now.rawPath = RawPath(raw);
            now.query = CookedQuery(raw);
            now.script = csb::ScriptOf(cooked);
            now.headers = csb::WithoutOriginalUrl(RequestHeaders(raw));
            const IScriptMapInfo* map = early ? nullptr : ctx->GetScriptMap();
            const PCWSTR processor = map ? map->GetScriptProcessor() : nullptr;
            const unsigned handler = processor ? csb::ScriptOfProcessor(processor) : 0;
            if (handler) {
                now.script |= handler;
                // PATH_INFO after an extension PathSpellings does not know ("/x.phtml/a"): the script is a path too.
                const PCWSTR name = ctx->GetScriptName();
                const std::string script = name ? Utf8(name, static_cast<int>(wcslen(name))) : std::string();
                if (!script.empty() && cooked.compare(0, script.size() + 1, script + "/") == 0) now.paths.push_back(script);
            }
            if (!csb::NeedsSecondLook(seen_, now, early)) return RQ_NOTIFICATION_CONTINUE;
            first_.open = false;
            return Check(ctx, nullptr, &now, &bodyHeld, &sentBytes);
        } catch (...) {
            return ApplyFailure(ctx, first_.pol, "unexpected error in the bouncer", std::string(), sentBytes);
        }
    }

    // The body read of this request, counted in g_reads until Pump ends it; null when no body is inspected.
    static std::shared_ptr<csb::BodyRead> StartRead(IHttpContext* ctx) {
        const HTTP_REQUEST* raw = ctx->GetRequest()->GetRawHttpRequest();
        const BodyInfo info(raw);
        if (!info.present) return nullptr;
        const csb::Policy pol = PolicyOf(ctx);
        if (pol.off || !pol.max_body_bytes) return nullptr;
        auto read = std::make_shared<csb::BodyRead>(info.contentLength, info.chunked, pol.max_body_bytes, GetTickCount64());
        read->ctx = ctx;
        read->mayReset = !pol.log_only && raw->Version.MajorVersion < 2;
        read->client = csb::SlotKey(csb::ClientIp(FormatIp(ctx->GetRequest()->GetRemoteAddress()), g_cfg, RequestHeaders(raw)), 6);
        SrwExclusive guard(&g_readsLock);
        g_reads.Add(read);
        if (!g_readTimerOn) {
            LARGE_INTEGER first;
            first.QuadPart = -10000LL * kReadTimerMs;  // relative, in 100 ns
            FILETIME due = {first.LowPart, static_cast<DWORD>(first.HighPart)};
            SetThreadpoolTimer(g_readTimer, &due, kReadTimerMs, 100);
            g_readTimerOn = true;
        }
        return read;
    }

    // Reads the body into read->buf. True: a read is pending and its completion resumes the request. False: it is over,
    // and nothing else uses ctx any more. Never throws.
    static bool Pump(IHttpContext* ctx, csb::BodyRead* read) {
        while (!read->Done()) {
            if (read->len == read->size) {
                const DWORD bigger = read->NextSize();
                HoldBytes(*read, size_t{read->size} + bigger);
                read->Grow(bigger);
                HoldBytes(*read, read->size);
                if (read->failure) break;
            }
            SrwExclusive guard(&read->lock);
            if (read->stop != csb::BodyRead::Stop::None) {
                read->stopped = read->stop;
                break;
            }
            DWORD got = 0;
            BOOL pending = FALSE;
            HRESULT hr = ctx->GetRequest()->ReadEntityBody(read->buf.get() + read->len, read->size - read->len, TRUE, &got, &pending);
            if (pending) {  // the completion waits for the lock
                read->pending = true;
                return true;
            }
            read->Took(hr, got);
        }
        SrwExclusive guard(&g_readsLock);
        g_reads.Remove(*read);
        return false;
    }

    // False: no read was pending.
    static bool Completed(csb::BodyRead& read, IHttpCompletionInfo* info) {
        SrwExclusive guard(&read.lock);
        if (!read.pending) return false;
        read.pending = false;
        read.Took(info->GetCompletionStatus(), info->GetCompletionBytes());
        return true;
    }

    // The settings for this request's site and path.
    static csb::Policy PolicyOf(IHttpContext* ctx) {
        if (g_cfg.overrides.empty()) return g_cfg;
        const HTTP_REQUEST* raw = ctx->GetRequest()->GetRawHttpRequest();
        const std::string cooked = CookedPath(raw);
        std::vector<std::string> readings;
        const bool elsewhere = csb::AmbiguousPath(RawPath(raw), cooked, &readings);
        return csb::PolicyFor(g_cfg, SiteName(ctx), cooked, elsewhere, readings);
    }

    // One look at the request: the first one (again null), or a later one at the URL and headers a rewrite left, with the
    // body, policy and client of the first.
    REQUEST_NOTIFICATION_STATUS Check(IHttpContext* ctx, csb::BodyRead* read, const csb::Look* again, bool* bodyHeld,
                                      size_t* sentBytes) {
        IHttpRequest* req = ctx->GetRequest();
        const HTTP_REQUEST* raw = req->GetRawHttpRequest();
        // For the catch-all (FailureBlocks), counted before anything can throw: URL and header bytes.
        size_t rawBytes = raw->RawUrlLength;
        for (int i = 0; i < HttpHeaderRequestMaximum; ++i) rawBytes += raw->Headers.KnownHeaders[i].RawValueLength;
        for (USHORT i = 0; i < raw->Headers.UnknownHeaderCount; ++i)
            rawBytes += raw->Headers.pUnknownHeaders[i].NameLength + raw->Headers.pUnknownHeaders[i].RawValueLength;
        // The first max_body_bytes of the body (de-chunked by IIS) were read; they go to AppSec and back to the request;
        // any remainder stays queued in http.sys for the application to read. Put them back before anything that can
        // throw or answer, so a request that continues keeps its body.
        // InsertEntityBody keeps the pointer until the request ends, so the bytes move to request memory.
        void* body = first_.body;
        DWORD bodyLen = read ? read->len : first_.bodyLen;
        *sentBytes = rawBytes + bodyLen;
        if (read && bodyLen) {
            body = ctx->AllocateRequestMemory(bodyLen);
            if (body) memcpy(body, read->buf.get(), bodyLen);
        }
        if (read) read->buf.reset();
        const bool bodyLost = read && bodyLen && (!body || FAILED(req->InsertEntityBody(body, bodyLen)));
        if (!bodyLost) *bodyHeld = false;

        csb::RequestInfo ri;
        const std::string peer = FormatIp(req->GetRemoteAddress());
        ri.uri = again ? again->rawPath + again->query
                       : csb::ToOriginForm(std::string(raw->pRawUrl ? raw->pRawUrl : "", raw->RawUrlLength));
        const size_t rawQuery = ri.uri.find('?');
        const std::string rawPath = ri.uri.substr(0, rawQuery), cooked = CookedPath(raw), site = SiteName(ctx);
        if (!again) first_.pol = PolicyOf(ctx);
        const csb::Policy& pol = first_.pol;
        if (pol.off) return RQ_NOTIFICATION_CONTINUE;
        ri.script = again ? again->script : csb::ScriptOf(cooked);
        const std::string verb = req->GetHttpMethod();  // as sent, for the events
        ri.verb = csb::StandardVerb(verb);
        ri.user_agent = Known(raw, HttpHeaderUserAgent);
        ri.http_version = raw->Version.MajorVersion * 10 + raw->Version.MinorVersion;

        const csb::Headers headers = again ? again->headers : RequestHeaders(raw);
        if (!again) {
            first_.ip = csb::ClientIp(peer, g_cfg, headers);
            first_.host = RoutedHost(raw);
            first_.id = NewRequestId();
            first_.uri = ri.uri;
        }
        ri.ip = first_.ip;
        ri.host = first_.host;
        const std::string& id = first_.id;
        // Trusted fields first; every client-controlled value is quoted (LogValue), so none can forge a field.
        auto where = [&]() {
            return " ip=" + ri.ip + (ri.ip == peer ? std::string() : " peer=" + peer) + " request_id=" + id +
                   " site=" + csb::LogValue(site) + " verb=" + csb::LogValue(verb) + " host=" + csb::LogValue(ri.host) +
                   " uri=" + csb::LogValue(csb::LogUri(first_.uri, g_cfg.log_query));
        };

        if (bodyLost) {
            // The application would get a truncated body, so end the request even in log_only.
            LONG dropped = 0;
            try {  // the 500 must happen even if building the log line fails
                if (ShouldLog(&g_bodyLostLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped))
                    Log(EVENTLOG_ERROR_TYPE, kEvFailure,
                        "cannot put the request body back; request body lost, request answered 500" + Suppressed(dropped) + where());
            } catch (...) {
            }
            return SendStatus(ctx, 500, "Internal Server Error", "Internal Server Error\r\n", id);
        }
        using Stop = csb::BodyRead::Stop;
        const BodyInfo info(raw);
        const unsigned long contentLength = info.contentLength;
        if (!again) first_.hasBody = first_.capped = read || info.present;
        const bool hasBody = first_.hasBody;
        bool& capped = first_.capped;
        bool& bodyCut = first_.bodyCut;
        const Stop readStop = read ? read->stopped : Stop::None;  // the client was too slow, or the read was evicted
        const char* readFailure = read ? read->failure : nullptr;
        std::string& bodyNote = first_.bodyNote;
        if (read) {
            capped = bodyLen > pol.max_body_bytes || (read->known && contentLength > pol.max_body_bytes && bodyLen == read->cap);
            bodyLen = (std::min)(bodyLen, static_cast<DWORD>(pol.max_body_bytes));  // from here: what is inspected
            if (capped) bodyNote = " body=truncated-to-max_body_bytes";
            // A stopped or failed read was cut short too (it gets 408 or the failure action anyway).
            bodyCut = capped || readStop != Stop::None || readFailure != nullptr;
            if (readStop != Stop::None)
                bodyNote = (readStop == Stop::Evicted ? " body=read-evicted-at-" : " body=read-timeout-at-") + std::to_string(bodyLen) + "-bytes";
            // Returning here would skip the URI and headers too, a bypass any client can trigger by
            // cutting its body short: inspect what arrived; a 403 blocks, anything else is the failure action.
            if (readFailure)
                bodyNote = " body=read-stopped-at-" + std::to_string(bodyLen) + "-bytes" +
                           (read->hr ? " hr=" + std::to_string(read->hr) : std::string());
            first_.body = body;
            first_.bodyLen = bodyLen;
        }
        // Held through the AppSec calls of a request that sends enough body to make them slow (they queue up in AppSec
        // too). Never while a body is read: a client that stalls has none.
        std::optional<BodyReadSlot> slot;
        // False when there is none: the request must then end with `noSlot`.
        auto takeSlot = [&]() {
            if (slot) return true;
            slot.emplace(ri.ip);
            // A second look goes on without one: its request had a slot a moment ago, and an ordinary one must not get 503
            // because others from its address took it.
            if (slot->taken || again) return true;
            // Never let the request skip inspection: that would be a bypass anyone can trigger.
            LONG dropped = 0;
            bool logIt = ShouldLog(&g_busyLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped);
            if (pol.log_only) InterlockedIncrement64(&g_count.uninspected);
            try {  // the 503 must happen even if building the log line fails
                std::string what = pol.log_only ? "passed (log_only)" : "answered 503";
                if (logIt)
                    Log(EVENTLOG_WARNING_TYPE, kEvFailure,
                        std::string("inspection skipped: too many concurrent requests with a body") +
                            (slot->ipFull ? " from this IP" : "") + "; request " + what + Suppressed(dropped) + where());
            } catch (...) {
            }
            return false;
        };
        auto noSlot = [&]() {
            if (pol.log_only) return RQ_NOTIFICATION_CONTINUE;
            return SendStatus(ctx, 503, "Service Unavailable", "Service Unavailable\r\n", id, readStop != Stop::None);
        };
        if (bodyLen > csb::kFailClosedBytes && !takeSlot()) return noSlot();

        LARGE_INTEGER t0, t1, freq;
        QueryPerformanceCounter(&t0);
        LONG64 now = static_cast<LONG64>(GetTickCount64());
        unsigned status = 0;
        std::string ct = Known(raw, HttpHeaderContentType);
        // What AppSec inspects of the body: a body cut short (max_body_bytes, read stop) without a trailing partial
        // UTF-8 character, on which Go's XML reader would fail; the application still gets every byte.
        std::string_view seen(static_cast<const char*>(body), bodyLen);
        if (bodyCut) seen = seen.substr(0, csb::Utf8CutLength(seen));
        auto allowed = [&pol](csb::Check c) { return (pol.allow & c) != 0; };
        // AppSec does not inflate a compressed body; ASP.NET Core's UseRequestDecompression does.
        const bool compressed = hasBody && csb::UnsafeContentEncoding(headers);
        bool badEncoding = compressed && !allowed(csb::kCheckEncoding);
        // The checks that read the body say nothing about compressed bytes.
        const std::string_view text = compressed ? std::string_view() : seen;
        // ASP.NET decodes the body and the query string with x-up-devcap-post-charset or, when there is a
        // body (inspected or not, "Content-Length: 00" too), the Content-Type charset (ibm037, utf-16, utf-7...);
        // AppSec reads raw bytes and would see nothing, so a charset it cannot read is a detection.
        // A body that carries its own charset (UTF-16/32 byte-order mark, XML encoding) is the same case.
        const HTTP_KNOWN_HEADER* kh = raw->Headers.KnownHeaders;
        const bool charsetApplies =
            hasBody || csb::SystemWebHasBody(kh[HttpHeaderContentLength].pRawValue != nullptr, Known(raw, HttpHeaderContentLength),
                                             kh[HttpHeaderTransferEncoding].pRawValue != nullptr);
        bool badCharset = !allowed(csb::kCheckCharset) &&
                          ((charsetApplies && csb::UnsafeBodyCharset(ct)) || csb::UnsafeDevcapCharset(headers) ||
                           csb::UnsafeAscii(charsetApplies ? ct : std::string(), headers, text,
                                            rawQuery == std::string::npos ? std::string_view() : std::string_view(ri.uri).substr(rawQuery + 1)) ||
                           (!text.empty() && csb::UnsafeBodyEncoding(text)));
        // Go's multipart parser (AppSec) and ASP.NET's can split one body into different form fields and
        // files; a multipart body not in the canonical form browsers send is a detection.
        bool badMultipart =
            hasBody && !compressed && !allowed(csb::kCheckMultipart) && csb::UnsafeMultipart(ct, text, bodyCut);
        // A JSON or XML body AppSec's parser fails on, stops in or splits differently from ASP.NET's would hide its
        // fields from AppSec's rules: judged on the raw body (the form copy is for forms only).
        bool badStructure =
            !text.empty() && !allowed(csb::kCheckStructured) && csb::UnsafeStructuredBody(ct, text, bodyCut);
        // A form or JSON to classic ASP.NET, JSON or XML to ASP.NET Core: AppSec can read it only one way.
        bool badType = hasBody && !allowed(csb::kCheckBodyType) && csb::AmbiguousBodyType(ct);
        // Client X-Crowdsec-Appsec-* headers never reach AppSec (they would spoof its inputs) but do reach the app.
        // Not part of the gate below: AppSec still inspects (and alerts on) the rest of the request.
        bool badHeader = !allowed(csb::kCheckHeader) && csb::SpoofedAppsecHeader(headers);
        // max_body_bytes 0 asks for no body inspection: logged, never blocked.
        bool badLimit = capped && pol.max_body_bytes && pol.body_limit == csb::BodyLimit::Block;
        // The paths IIS or ASP.NET may run for this one; AppSec is asked about each.
        std::vector<std::string> paths;
        const bool badPath = !csb::PathSpellings(cooked, &paths);
        if (again)
            for (const std::string& p : again->paths)
                if (std::find(paths.begin(), paths.end(), p) == paths.end()) paths.push_back(p);
        seen_ = {paths, rawPath, rawQuery == std::string::npos ? std::string() : ri.uri.substr(rawQuery), ri.script,
                 csb::WithoutOriginalUrl(headers)};
        bool localReject = badCharset || badMultipart || badStructure || badEncoding || badType || badLimit || badPath;
        // ASP.NET's Request.Form decodes %uXXXX in a form body as it does in the URL: AppSec gets a copy
        // with those translated and repeated names' values joined as Request.Form and Request.Params join
        // them (the application keeps the original bytes).
        // That copy can be 9x the body. AppSec's time grows with it (a 10 MB copy took 3.8 s in the live test,
        // past any timeout); past its body limit (CrowdSec max_body_size, 10 MiB by default) AppSec drops it,
        // cuts the joined pairs off its end ("partial") or skips the body ("allow"); and building it can run a
        // 32-bit pool out of memory: a copy over FormCopyLimit, or one that cannot be built, is a detection.
        const void* inspect = body;
        DWORD inspectLen = static_cast<DWORD>(seen.size());
        std::string form, typedCopy;
        bool badCopy = false;
        const bool urlencoded = csb::IsFormUrlencoded(ct);
        // JSON or XML under a type AppSec does not parse is one more reading, with the matching type.
        std::string_view typed = text;
        const std::string bodyType = text.empty() || bodyCut ? std::string() : csb::SniffBodyType(ct, &typed);
        std::vector<csb::Reading> readings;
        auto addTyped = [&](std::string_view b) {
            if (!bodyType.empty()) readings.push_back({std::string(), std::string(b), bodyType});
        };
        if (!localReject || pol.log_only) {  // the same requests as ask below
            std::string_view query = rawQuery == std::string::npos ? std::string_view() : std::string_view(ri.uri).substr(rawQuery + 1);
            const size_t limit = csb::FormCopyLimit(pol.max_body_bytes);
            try {
                // A multipart body gets the same joined values, as extra parts in front of it.
                if (!text.empty())
                    badCopy = urlencoded ? !csb::FormCopy(text, query, headers, limit, &form, ri.script)
                                         : !csb::MultipartCopy(ct, text, bodyCut, query, headers, limit, &form, ri.script) ||
                                               !csb::JsonCopy(ct, text, bodyCut, limit, &form) ||
                                               !csb::JsonCopy(bodyType, typed, false, limit, &typedCopy);
                addTyped(typedCopy.empty() ? typed : typedCopy);
                badCopy = badCopy || !csb::ExtraReadings(ri, headers, text, bodyCut, limit, &readings) ||
                          readings.size() > kMaxReadings;
            } catch (const std::bad_alloc&) {
                badCopy = true;
            }
            if (badCopy) {
                form.clear();
                readings.clear();
                addTyped(typed);
            }
            if (allowed(csb::kCheckFormCopy)) badCopy = false;  // AppSec gets the body as sent
            localReject |= badCopy;
            if (!form.empty()) {
                inspect = form.data();
                inspectLen = static_cast<DWORD>(form.size());
            }
        }
        // By what AppSec gets: a 16 KB form can grow to 120 KB in the copy, and AppSec's time with it.
        size_t sentLen = (std::max)(inspectLen, bodyLen), allLen = sentLen;  // the largest call's, and every reading's
        for (const csb::Reading& r : readings) {
            const size_t n = r.type.empty() ? inspectLen : r.body.size();
            sentLen = (std::max)(sentLen, n);
            allLen += n;
        }
        if (allLen > csb::kFailClosedBytes && !takeSlot()) return noSlot();
        // In log_only a locally refused request goes on, so AppSec still sees it, as sent: its rules may match too.
        const bool ask = !localReject || pol.log_only;
        // A multipart copy leaves the query's and cookies' own joins to the URI (MultipartCopy).
        const bool formCopy = urlencoded && !form.empty();
        std::string cookedUri = again ? ri.uri : std::string();
        std::string appsecHeaders;
        if (ask) appsecHeaders = csb::BuildAppsecHeaders(ri, headers, g_cfg.api_key, formCopy);
        // What AppSec is sent (or would be, if skipped): past kFailClosedBytes a failure blocks (FailureBlocks).
        size_t appsecBytes = appsecHeaders.size() + sentLen;
        *sentBytes = (std::max)(*sentBytes, appsecBytes);
        bool timedOut = false;  // AppSec was reachable but too slow: something in this request may have made it so
        bool waited = false;    // the deadline passed before this request's turn in AppSec
        DWORD appsecErr = 0;
        bool badRequest = false;  // WinHTTP refused the client's headers
        // Requests skipped by the circuit breaker (see CallAndTrack) get the failure action.
        if (ask && now >= Load64(&g_skipUntil)) {
            // IIS routes on the cooked path, so "/x%u002Eaxd" or "/a\..\x.axd" would slip past rules
            // anchored on "/x.axd" if AppSec saw only the raw one. When the two differ, a second call
            // sends the cooked path (plus the raw query).
            // IIS also runs "/upload.aspx/a" as /upload.aspx (PATH_INFO "/a"): then one more call sends the cooked
            // path cut after the handler segment, so rules anchored on "/upload.aspx" (endsWith) see it.
            // Each other reading of the query or body goes with every such path. Deadlines and verdicts: see AskAll.
            const std::string& query = seen_.query;
            auto respelled = [&](const std::string& path) { return !path.empty() && csb::NeedsCookedCheck(rawPath, path); };
            std::vector<std::string> uris(1, rawPath);
            for (const std::string& path : paths)
                if (respelled(path)) uris.push_back(csb::PercentEncodePath(path));
            status = csb::AskAll(readings.size(), uris.size(), respelled(cooked) ? 1 : 0, g_cfg.appsec_timeout_ms,
                                 [&](size_t r, size_t u, ULONGLONG deadline, bool reached) {
                const csb::Reading* other = r ? &readings[r - 1] : nullptr;
                const bool retyped = other && !other->type.empty();
                csb::RequestInfo rc = ri;
                rc.uri = uris[u] + (other && !other->query.empty() ? "?" + other->query : query);
                if (u || again) cookedUri = rc.uri;
                if (r || u) appsecHeaders = csb::BuildAppsecHeaders(rc, headers, g_cfg.api_key, formCopy, retyped ? other->type : std::string());
                const DWORD len = retyped ? static_cast<DWORD>(other->body.size()) : inspectLen;
                appsecBytes = (std::max)(appsecBytes, appsecHeaders.size() + size_t{len});
                *sentBytes = (std::max)(*sentBytes, appsecBytes);
                const unsigned got = CallAndTrack(ri.ip, appsecHeaders, retyped ? other->body.data() : inspect, len, deadline, reached,
                                                  &badRequest, &timedOut, &waited, &appsecErr);
                if (timedOut) *sentBytes = SIZE_MAX;  // a timeout fails closed, also if a later step throws
                // A stopped engine: another call only wastes time.
                return csb::Answer{got, badRequest || (!got && !reached && csb::NeverConnected(appsecErr))};
            });
        }
        slot.reset();
        const bool appsecBlock = csb::MapStatus(status) == csb::Verdict::Block;
        localReject |= badHeader || badRequest;
        QueryPerformanceCounter(&t1);
        QueryPerformanceFrequency(&freq);
        long long us = (t1.QuadPart - t0.QuadPart) * 1000000 / freq.QuadPart;

        csb::Verdict v = localReject ? csb::Verdict::Block : csb::MapStatus(status);
        if (v == csb::Verdict::Allow && !readFailure) {
            // The rest of a long body reaches the application unseen: say so, or padding a body hides its payload.
            if (capped && !again) {
                InterlockedIncrement64(&g_count.bodyPartial);
                LONG dropped = 0;
                try {
                    if (pol.body_limit != csb::BodyLimit::Pass && ShouldLogBodyLimit(ri.ip, ri.host + rawPath, now, &dropped))
                        Log(EVENTLOG_WARNING_TYPE, kEvBodyLimit,
                            "body longer than max_body_bytes; only the start was inspected, request passed" + Suppressed(dropped) + where() +
                                " inspected_bytes=" + std::to_string(bodyLen) +
                                (contentLength ? " content_length=" + std::to_string(contentLength) : std::string()));
                } catch (...) {
                }
            }
            first_.open = readStop == Stop::None;
            return Pass(ctx, pol, readStop, where, bodyNote, id);
        }

        // From here the verdict is decided: a failure to build a log line must not turn a 403 into a pass.
        std::string detail;
        try {
            detail = where() +
                     (cookedUri.empty() ? std::string() : " cooked_uri=" + csb::LogValue(csb::LogUri(cookedUri, g_cfg.log_query))) +
                     " appsec_status=" + std::to_string(status) +
                     (appsecErr ? " appsec_error=" + std::to_string(appsecErr) : std::string()) +
                     " appsec_us=" + std::to_string(us) + bodyNote;
        } catch (...) {
        }
        if (readFailure && v != csb::Verdict::Block) {
            first_.uninspected = true;
            const auto result = ApplyFailure(ctx, pol, readFailure, detail, appsecBytes, timedOut, id);
            first_.open = result == RQ_NOTIFICATION_CONTINUE && !pol.log_only;
            return result;
        }
        bool block;
        if (v == csb::Verdict::Block) {
            block = !pol.log_only;
            if (!block) InterlockedIncrement64(&g_count.detected);
            // An attack flood must not wrap the event log: bursts of 20, at most 5 a second sustained.
            LONG dropped = 0;
            try {  // the 403 must happen even if building the log line fails
                struct { bool hit; const char* reason; const char* what; } const why[] = {
                    {badCharset, "charset", ": charset AppSec cannot read (Content-Type, x-up-devcap-post-charset or body BOM/XML encoding)"},
                    {badMultipart, "multipart", ": multipart body not in canonical form"},
                    {badEncoding, "encoding", ": Content-Encoding AppSec cannot read"},
                    {badType, "body_type", ": Content-Type is a different body type to classic ASP.NET and ASP.NET Core"},
                    {badStructure, "structured", ": JSON or XML body AppSec cannot parse"},
                    {badCopy, "form_copy", ": form copy for AppSec over its limit (2x max_body_bytes, within 10 MiB)"},
                    {badLimit, "body_limit", ": body longer than max_body_bytes (body_limit_action: block)"},
                    {badPath, "path", ": more handler segments in the path than AppSec is asked about"},
                    {badHeader, "header", ": client sent an X-Crowdsec-Appsec-* header"},
                    {badRequest, "invalid_header", ": appsec request rejected locally (invalid header)"}};
                std::string reasons = appsecBlock ? "appsec" : "", what;
                for (const auto& w : why) {
                    if (!w.hit) continue;
                    if (what.empty()) what = w.what;
                    reasons += (reasons.empty() ? "" : ",") + std::string(w.reason);
                }
                if (ShouldLog(appsecBlock ? &g_verdictLog : &g_localLog, now, 4000, 20, &dropped))
                    Log(EVENTLOG_WARNING_TYPE, block ? kEvBlocked : kEvDetected,
                        std::string(block ? "blocked" : "detected (log_only, not blocked)") + what + " reason=" + reasons +
                            Suppressed(dropped) + detail +
                            (hasBody ? " body_bytes=" + std::to_string(bodyLen) + " content_type=" + csb::LogValue(ct) : std::string()) +
                            (compressed ? " content_encoding=" + csb::LogValue(Known(raw, HttpHeaderContentEncoding)) : std::string()));
            } catch (...) {
            }
        } else {
            block = csb::FailureBlocks(pol, appsecBytes, timedOut);
            first_.open = !block && !pol.log_only && readStop == Stop::None;
            if (first_.uninspected) InterlockedDecrement64(&g_count.uninspected);  // LogFailure counts it: once a request
            first_.uninspected = !block;
            try {  // a throw here would skip Pass() and its 408 for a timed-out body
                LogFailure(block,
                           waited ? "waited for AppSec, other requests in progress"
                           : !block ? "appsec failure"
                           : timedOut ? "appsec timeout (fails closed)"
                           : pol.failure_blocks ? "appsec failure"
                                                : "appsec failure on a request over 16 KiB (fails closed)",
                           detail + " appsec_bytes=" + std::to_string(appsecBytes));
            } catch (...) {
            }
        }
        if (!block) return Pass(ctx, pol, readStop, where, bodyNote, id);
        return SendStatus(ctx, 403, "Forbidden", "Forbidden\r\n", id, readStop != Stop::None);
    }

    // Lets an uninspected-or-allowed request go on, except that in enforce mode a client that did not
    // send its body within the read deadline, or whose read was evicted, gets 408 (its body was only partly
    // inspected). Such a read is logged either way (event 1002, at most once a minute).
    template <class Where>
    static REQUEST_NOTIFICATION_STATUS Pass(IHttpContext* ctx, const csb::Policy& pol, csb::BodyRead::Stop readStop, const Where& where,
                                            const std::string& bodyNote, const std::string& id) {
        if (readStop == csb::BodyRead::Stop::None) return RQ_NOTIFICATION_CONTINUE;
        if (pol.log_only) InterlockedIncrement64(&g_count.bodyPartial);
        LONG dropped = 0;
        try {  // the 408 must happen even if building the log line fails
            if (ShouldLog(&g_slowBodyLog, static_cast<LONG64>(GetTickCount64()), 60000, 1, &dropped))
                Log(EVENTLOG_WARNING_TYPE, kEvFailure,
                    std::string(readStop == csb::BodyRead::Stop::Evicted ? "body read ended early, too many bodies being read"
                                                                         : "body read timed out") +
                        "; partial body inspected; request " +
                        (pol.log_only ? "passed (log_only)" : "answered 408") + Suppressed(dropped) + where() + bodyNote);
        } catch (...) {
        }
        if (pol.log_only) return RQ_NOTIFICATION_CONTINUE;
        return SendStatus(ctx, 408, "Request Timeout", "Request Timeout\r\n", id, true);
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
            g_initFailed = g_initFailed || !g_cfg.api_key.empty();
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
    HRESULT hr = info->SetRequestNotifications(factory, RQ_BEGIN_REQUEST, RQ_BEGIN_REQUEST | RQ_PRE_EXECUTE_REQUEST_HANDLER);
    if (FAILED(hr)) {
        delete factory;
        return hr;
    }
    // Run before URL Rewrite site/app rules, auth and ASP.NET, like ModSecurity's IIS module
    // (URL Rewrite global rules run earlier, in GL_PRE_BEGIN_REQUEST). What those change is asked about in the post events.
    return info->SetPriorityForRequestNotification(RQ_BEGIN_REQUEST, PRIORITY_ALIAS_FIRST);
}
