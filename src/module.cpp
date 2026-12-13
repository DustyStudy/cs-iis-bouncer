// IIS native module: sends every request to the CrowdSec AppSec engine before IIS or ASP.NET
// processes it, and returns 403 when AppSec says ban (unless log_only is set).
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <httpserv.h>

#include <new>
#include <string>

#include "logic.h"

namespace {

const wchar_t kConfigPath[] = L"%ProgramData%\\CrowdSec\\bouncers\\crowdsec-iis-bouncer.yaml";
const wchar_t kUserAgent[] = L"crowdsec-iis-bouncer/v0.1";
const wchar_t kEventSource[] = L"crowdsec-iis-bouncer";

enum EventId : DWORD { kEvBlocked = 1000, kEvDetected = 1001, kEvFailure = 1002, kEvConfig = 1003, kEvStarted = 1004 };

csb::Config g_cfg;
bool g_enabled = false;
HINTERNET g_session = nullptr;
HINTERNET g_connect = nullptr;
std::wstring g_path;
bool g_secure = false;
HANDLE g_eventSource = nullptr;
volatile LONG64 g_lastFailureLog = 0;

// Byte-for-byte widening: raw request bytes must reach AppSec unchanged, not re-encoded.
// shortcut: WinHTTP narrows header chars back to one byte each; non-ASCII raw bytes untested.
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

bool ReadConfigFile(std::string* out) {
    wchar_t path[MAX_PATH];
    if (!ExpandEnvironmentStringsW(kConfigPath, path, MAX_PATH)) return false;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size;
    bool ok = GetFileSizeEx(f, &size) && size.QuadPart < 1024 * 1024;
    if (ok) {
        out->resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        ok = out->empty() || (ReadFile(f, &(*out)[0], static_cast<DWORD>(out->size()), &read, nullptr) &&
                              read == out->size());
    }
    CloseHandle(f);
    return ok;
}

void Init() {
    g_eventSource = RegisterEventSourceW(nullptr, kEventSource);
    std::string text;
    if (!ReadConfigFile(&text)) {
        Log(EVENTLOG_ERROR_TYPE, kEvConfig, "cannot read config file; bouncer disabled, all requests pass");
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
        Log(EVENTLOG_ERROR_TYPE, kEvConfig, "appsec_url is not a valid URL; bouncer disabled");
        return;
    }
    g_path = path[0] ? path : L"/";
    g_secure = uc.nScheme == INTERNET_SCHEME_HTTPS;

    g_session = WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (g_session) g_connect = WinHttpConnect(g_session, host, uc.nPort, 0);
    if (!g_connect) {
        Log(EVENTLOG_ERROR_TYPE, kEvConfig, "WinHTTP init failed (" + std::to_string(GetLastError()) + "); bouncer disabled");
        return;
    }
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
    g_enabled = false;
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

// Sends the request to AppSec; returns its HTTP status, or 0 on timeout / transport error.
unsigned CallAppsec(const std::string& headers, const void* body, DWORD bodyLen) {
    HINTERNET h = WinHttpOpenRequest(g_connect, bodyLen ? L"POST" : L"GET", g_path.c_str(), nullptr,
                                     WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                     g_secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h) return 0;
    // shortcut: WinHTTP timeouts are per phase, so the worst case is a few times appsec_timeout_ms.
    int t = static_cast<int>(g_cfg.appsec_timeout_ms);
    WinHttpSetTimeouts(h, t, t, t, t);
    std::wstring wh = Widen(headers);
    DWORD status = 0, size = sizeof(status);
    bool ok = WinHttpSendRequest(h, wh.c_str(), static_cast<DWORD>(wh.size()), const_cast<void*>(body), bodyLen,
                                 bodyLen, 0) &&
              WinHttpReceiveResponse(h, nullptr) &&
              WinHttpQueryHeaders(h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
    if (ok) {  // drain the small JSON verdict so the keep-alive connection goes back to the pool
        char sink[512];
        DWORD n = 0;
        while (WinHttpReadData(h, sink, sizeof(sink), &n) && n) {}
    }
    WinHttpCloseHandle(h);
    return ok ? status : 0;
}

class BouncerModule : public CHttpModule {
public:
    REQUEST_NOTIFICATION_STATUS OnBeginRequest(IHttpContext* ctx, IHttpEventProvider*) override {
        if (!g_enabled) return RQ_NOTIFICATION_CONTINUE;
        try {
            return Check(ctx);
        } catch (...) {  // never take the site down because of the bouncer
            return RQ_NOTIFICATION_CONTINUE;
        }
    }

private:
    static REQUEST_NOTIFICATION_STATUS Check(IHttpContext* ctx) {
        IHttpRequest* req = ctx->GetRequest();
        const HTTP_REQUEST* raw = req->GetRawHttpRequest();

        csb::RequestInfo ri;
        ri.ip = FormatIp(req->GetRemoteAddress());
        ri.uri = csb::ToOriginForm(std::string(raw->pRawUrl ? raw->pRawUrl : "", raw->RawUrlLength));
        ri.host = Known(raw, HttpHeaderHost);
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

        // Body: inspected only when Content-Length is known and within max_body_bytes. It is read in full,
        // then put back with InsertEntityBody so the application still sees it.
        // shortcut: chunked or oversized bodies are not inspected (headers/URI only); stream them in v0.2.
        void* body = nullptr;
        DWORD bodyLen = 0;
        const char* bodyNote = "";
        std::string cl = Known(raw, HttpHeaderContentLength);
        unsigned long contentLength = cl.empty() ? 0 : strtoul(cl.c_str(), nullptr, 10);
        if (!Known(raw, HttpHeaderTransferEncoding).empty()) {
            bodyNote = " body=not-inspected(chunked)";
        } else if (contentLength > g_cfg.max_body_bytes) {
            bodyNote = " body=not-inspected(too-large)";
        } else if (contentLength > 0) {
            body = ctx->AllocateRequestMemory(contentLength);
            if (!body) return RQ_NOTIFICATION_CONTINUE;
            while (bodyLen < contentLength) {
                DWORD got = 0;
                BOOL pending = FALSE;
                HRESULT hr = req->ReadEntityBody(static_cast<BYTE*>(body) + bodyLen, contentLength - bodyLen, FALSE,
                                                 &got, &pending);
                if (FAILED(hr) || got == 0) break;
                bodyLen += got;
            }
            if (bodyLen && FAILED(req->InsertEntityBody(body, bodyLen))) {
                Log(EVENTLOG_ERROR_TYPE, kEvFailure, "InsertEntityBody failed; request body lost for uri=" + ri.uri);
            }
        }

        LARGE_INTEGER t0, t1, freq;
        QueryPerformanceCounter(&t0);
        unsigned status = CallAppsec(csb::BuildAppsecHeaders(ri, headers, g_cfg.api_key), body, bodyLen);
        QueryPerformanceCounter(&t1);
        QueryPerformanceFrequency(&freq);
        long long us = (t1.QuadPart - t0.QuadPart) * 1000000 / freq.QuadPart;

        csb::Verdict v = csb::MapStatus(status);
        if (v == csb::Verdict::Allow) return RQ_NOTIFICATION_CONTINUE;

        std::string detail = " ip=" + ri.ip + " verb=" + ri.verb + " host=" + ri.host + " uri=" + ri.uri +
                             " appsec_status=" + std::to_string(status) + " appsec_us=" + std::to_string(us) + bodyNote;
        bool block;
        if (v == csb::Verdict::Block) {
            block = !g_cfg.log_only;
            Log(EVENTLOG_WARNING_TYPE, block ? kEvBlocked : kEvDetected,
                std::string(block ? "blocked" : "detected (log_only, not blocked)") + detail);
        } else {
            block = g_cfg.failure_blocks && !g_cfg.log_only;
            // A dead engine fails every request: log at most once a minute.
            LONG64 now = static_cast<LONG64>(GetTickCount64());
            LONG64 last = g_lastFailureLog;
            if (now - last > 60000 && InterlockedCompareExchange64(&g_lastFailureLog, now, last) == last)
                Log(EVENTLOG_ERROR_TYPE, kEvFailure,
                    std::string("appsec failure, request ") + (block ? "blocked" : "passed") + detail);
        }
        if (!block) return RQ_NOTIFICATION_CONTINUE;

        IHttpResponse* resp = ctx->GetResponse();
        resp->Clear();
        resp->SetStatus(403, "Forbidden");
        resp->SetHeader(HttpHeaderContentType, "text/plain", 10, TRUE);
        static char kBody[] = "Forbidden\r\n";
        HTTP_DATA_CHUNK chunk;
        chunk.DataChunkType = HttpDataChunkFromMemory;
        chunk.FromMemory.pBuffer = kBody;
        chunk.FromMemory.BufferLength = sizeof(kBody) - 1;
        DWORD sent = 0;
        resp->WriteEntityChunks(&chunk, 1, FALSE, FALSE, &sent);
        return RQ_NOTIFICATION_FINISH_REQUEST;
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
    Init();
    auto* factory = new (std::nothrow) BouncerFactory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT hr = info->SetRequestNotifications(factory, RQ_BEGIN_REQUEST, 0);
    if (FAILED(hr)) {
        delete factory;
        return hr;
    }
    // Run before URL rewrite, auth and ASP.NET, like ModSecurity's IIS module.
    return info->SetPriorityForRequestNotification(RQ_BEGIN_REQUEST, PRIORITY_ALIAS_FIRST);
}
