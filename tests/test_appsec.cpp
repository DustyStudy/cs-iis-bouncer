// Tests for src/appsec_client.cpp against local stand-ins for a slow, stuck or absent AppSec engine:
// the whole call must end by its deadline (plus kSlackMs) and keep its error classification.
// Also for src/module_logic.h, the parts of module.cpp that need no IIS.
// Build and run with build.cmd; exits non-zero on failure.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <cstdio>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "../src/appsec_client.h"
#include "../src/module_logic.h"

static int g_fails = 0;
#define CHECK(c)                                                          \
    do {                                                                  \
        if (!(c)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);      \
            ++g_fails;                                                    \
        }                                                                 \
    } while (0)

#ifndef CSB_SESSION_FLAGS
#define CSB_SESSION_FLAGS WINHTTP_FLAG_ASYNC
#endif

// Overshoot allowed past the deadline: GetTickCount64 granularity (about 16 ms) plus cancelling.
// Covers scheduler stalls on loaded or instrumented (CodeQL) runners; still far below WinHTTP's own
// fallbacks (2 s SYN retries, 30 s+ default timeouts), which is what the bound catches.
const double kSlackMs = 250;

enum class Mode {
    Fast,          // reads the request, answers 200 at once
    SlowRead,      // reads the body 1 KB per 50 ms (a full socket buffer stalls the sender), then 200
    SlowResponse,  // reads the request, answers after 10 s
    DripResponse,  // reads the request, sends a 200 status line and headers, then 1 body byte per 100 ms
    DripForbidden, // the same with 403
};

struct Server {
    SOCKET listener = INVALID_SOCKET;
    int port = 0;
    Mode mode = Mode::Fast;
    std::atomic<bool> stop{false};
    std::thread acceptor;
    std::vector<std::thread> conns;  // only the acceptor adds, joined after it ends
    bool keepHead = false;  // for a server with one connection: head gets its request line and headers
    std::string head;       // read after Stop
};

// recv that gives up when the server stops; 0 on close, -1 on error or stop.
static int Recv(Server* sv, SOCKET s, char* buf, int len) {
    while (!sv->stop) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        timeval tv = {0, 50000};
        int r = select(0, &fds, nullptr, nullptr, &tv);
        if (r < 0) return -1;
        if (r > 0) return recv(s, buf, len, 0);
    }
    return -1;
}

static bool Pause(Server* sv, SOCKET s, int ms) {  // false when the client closed or the server stops
    for (int waited = 0; waited < ms; waited += 50) {
        if (sv->stop) return false;
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        timeval tv = {0, 50000};
        if (select(0, &fds, nullptr, nullptr, &tv) != 0) return false;  // readable here means closed or reset
    }
    return true;
}

static void Serve(Server* sv, SOCKET s) {
    std::string req;
    std::vector<char> buf(64 * 1024);
    size_t end;
    while ((end = req.find("\r\n\r\n")) == std::string::npos) {
        int n = Recv(sv, s, buf.data(), static_cast<int>(buf.size()));
        if (n <= 0) return (void)closesocket(s);
        req.append(buf.data(), n);
    }
    if (sv->keepHead) sv->head = req.substr(0, end + 2);
    size_t want = 0, cl = req.find("Content-Length: ");
    if (cl != std::string::npos && cl < end) want = strtoul(req.c_str() + cl + 16, nullptr, 10);
    size_t have = req.size() - end - 4;
    while (have < want) {
        if (sv->mode == Mode::SlowRead) Sleep(50);
        int n = Recv(sv, s, buf.data(), sv->mode == Mode::SlowRead ? 1024 : static_cast<int>(buf.size()));
        if (n <= 0) return (void)closesocket(s);
        have += n;
    }
    const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    if (sv->mode == Mode::DripResponse || sv->mode == Mode::DripForbidden) {
        const char* head = sv->mode == Mode::DripResponse ? "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
                                                          : "HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n";
        send(s, head, static_cast<int>(strlen(head)), 0);
        for (int i = 0; i < 100 && Pause(sv, s, 100); ++i) send(s, "x", 1, 0);
    } else if (sv->mode != Mode::SlowResponse || Pause(sv, s, 10000)) {
        send(s, ok, sizeof(ok) - 1, 0);
    }
    closesocket(s);
}

static void Start(Server* sv, Mode mode) {
    sv->mode = mode;
    sv->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int rcvbuf = 4096;  // inherited by accepted sockets: a slow reader stalls the sender sooner
    if (mode == Mode::SlowRead)
        setsockopt(sv->listener, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&rcvbuf), sizeof(rcvbuf));
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof(a);
    bind(sv->listener, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    getsockname(sv->listener, reinterpret_cast<sockaddr*>(&a), &len);
    sv->port = ntohs(a.sin_port);
    listen(sv->listener, 64);
    sv->acceptor = std::thread([sv] {
        while (!sv->stop) {
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(sv->listener, &fds);
            timeval tv = {0, 50000};
            if (select(0, &fds, nullptr, nullptr, &tv) <= 0) continue;
            SOCKET s = accept(sv->listener, nullptr, nullptr);
            if (s != INVALID_SOCKET) sv->conns.emplace_back(Serve, sv, s);
        }
    });
}

static void Stop(Server* sv) {
    sv->stop = true;
    sv->acceptor.join();
    for (auto& t : sv->conns) t.join();
    closesocket(sv->listener);
}

// A port nothing listens on: bound once, then closed.
static int ClosedPort() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof(a);
    bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
    closesocket(s);
    return ntohs(a.sin_port);
}

struct Result {
    unsigned status = 0;
    DWORD err = 0;
    double ms = 0;
};

// One call in a fresh session (no pooled connection), timed from just before the deadline is set.
static Result Call(const char* name, const wchar_t* host, int port, DWORD bodyLen, DWORD timeoutMs,
                   ULONGLONG deadlineOffset = 0, const wchar_t* headers = L"X-Test: 1\r\n") {
    Result r;
    HINTERNET session = WinHttpOpen(L"test", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, CSB_SESSION_FLAGS);
    HINTERNET connect = session ? WinHttpConnect(session, host, static_cast<INTERNET_PORT>(port), 0) : nullptr;
    CHECK(connect != nullptr);
    if (!connect) return r;
    std::string body(bodyLen, 'a');
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    ULONGLONG deadline = GetTickCount64() + timeoutMs - deadlineOffset;
    r.status = csb::CallAppsec(connect, L"/", false, headers, bodyLen ? body.data() : nullptr, bodyLen,
                               deadline, &r.err);
    QueryPerformanceCounter(&t1);
    r.ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    std::printf("%-34s timeout=%5lu ms  status=%3u err=%5lu  took=%8.1f ms\n", name, timeoutMs, r.status, r.err, r.ms);
    return r;
}

static bool InBounds(const Result& r, DWORD timeoutMs) { return r.ms <= timeoutMs + kSlackMs; }
static bool NotEarly(const Result& r, DWORD timeoutMs) { return r.ms >= timeoutMs - 20.0; }

// What module.cpp sends AppSec about the method, and when the Content-Type charset applies.
static void TestRequestReading() {
    // ASP.NET Core and MVC route "post" as POST.
    CHECK(csb::StandardVerb("post") == "POST" && csb::StandardVerb("Get") == "GET" && csb::StandardVerb("pATCH") == "PATCH");
    CHECK(csb::StandardVerb("GET") == "GET" && csb::StandardVerb("DELETE") == "DELETE");
    CHECK(csb::StandardVerb("PROPFIND") == "PROPFIND" && csb::StandardVerb("propfind") == "propfind");
    CHECK(csb::StandardVerb("POSTX") == "POSTX" && csb::StandardVerb("pos") == "pos" && csb::StandardVerb("") == "");
    // Measured with HttpWorkerRequest.HasEntityBody of .NET Framework 4.8.
    CHECK(csb::SystemWebHasBody(true, "00", false) && csb::SystemWebHasBody(true, "+0", false));
    CHECK(csb::SystemWebHasBody(true, "", false) && csb::SystemWebHasBody(true, "5", false));
    CHECK(csb::SystemWebHasBody(false, "", true) && csb::SystemWebHasBody(true, "0", true));
    // A bodyless request may carry any charset: a plain GET, and "Content-Length: 0".
    CHECK(!csb::SystemWebHasBody(false, "", false) && !csb::SystemWebHasBody(true, "0", false));
}

// Headers with an empty value: WinHTTP must take them all (a refusal would block the request) and send them.
static void TestEmptyHeaders() {
    // What BuildAppsecHeaders forwards of http.sys's known headers.
    const char* const names[] = {
        "Cache-Control", "Date", "Pragma", "Via", "Warning", "Allow", "Content-Type", "Content-Encoding", "Content-Language",
        "Content-Location", "Content-MD5", "Content-Range", "Expires", "Last-Modified", "Accept", "Accept-Charset",
        "Accept-Encoding", "Accept-Language", "Authorization", "Cookie", "From", "If-Match", "If-Modified-Since",
        "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards", "Proxy-Authorization", "Referer", "Range",
        "Translate", "X-Internal-Auth"};
    std::wstring headers;
    for (const char* n : names) headers += std::wstring(n, n + strlen(n)) + L": \r\n";
    for (DWORD bodyLen : {0ul, 100ul}) {
        Server sv;
        sv.keepHead = true;
        Start(&sv, Mode::Fast);
        Result r = Call("empty header values", L"127.0.0.1", sv.port, bodyLen, 10000, 0, headers.c_str());
        CHECK(r.status == 200 && r.err == 0);
        Stop(&sv);
        std::string head = "\r\n" + sv.head;
        for (const char* n : names) {
            bool sent = head.find("\r\n" + std::string(n) + ":") != std::string::npos;
            if (!sent) std::printf("not sent: %s\n", n);
            CHECK(sent);
        }
    }
}

static void TestBodySlots() {
    using Result = csb::BodySlots::Result;
    CHECK(csb::SlotKey("192.0.2.1", 8) == "192.0.2.1" && csb::SlotKey("192.0.2.1", 6) == "192.0.2.1");
    CHECK(csb::SlotKey("2001:db8:1:2:3::4", 8) == "2001:db8:1:2::/64" && csb::SlotKey("2001:db8:1:2:3::4", 6) == "2001:db8:1::/48");
    struct Pool {
        csb::BodySlots slots;
        unsigned cap, total;
        Result Take(const std::string& ip) { return slots.Take(csb::SlotKey(ip, 8), csb::SlotKey(ip, 6), cap, total); }
        void Release(const std::string& ip) { slots.Release(csb::SlotKey(ip, 8), csb::SlotKey(ip, 6)); }
        unsigned TakeAll(const std::string& ip) {  // what one client can hold
            unsigned n = 0;
            while (Take(ip) == Result::Taken) ++n;
            return n;
        }
    };
    {
        // Stalled uploads from four addresses took all 32 slots (four times the cap of 8).
        Pool p{{}, 8, 32};
        CHECK(p.TakeAll("192.0.2.1") == 8);  // the documented cap for one client, and a second busy one gets it too
        CHECK(p.TakeAll("192.0.2.2") == 8);
        unsigned held = 16;
        for (const char* ip : {"192.0.2.3", "192.0.2.4"}) held += p.TakeAll(ip);
        CHECK(held < 32);
        CHECK(p.Take("198.51.100.1") == Result::Taken);  // a visitor still gets in
        CHECK(p.Take("192.0.2.1") == Result::ClientFull);
        // Freed slots count again, and nothing is left behind.
        p.Release("198.51.100.1");
        for (int i = 0; i < 8; ++i) p.Release("192.0.2.1");
        CHECK(p.Take("192.0.2.1") == Result::Taken);
    }
    {
        // One IPv6 host with a /48: 65536 /64s, but the slots of two clients.
        Pool p{{}, 8, 32};
        unsigned held = 0;
        for (int i = 0; i < 100; ++i) held += p.TakeAll("2001:db8:1:" + std::to_string(i) + "::1");
        CHECK(held == 16);
        CHECK(p.TakeAll("2001:db8:2::1") == 6);
        CHECK(p.Take("192.0.2.1") == Result::Taken);
    }
    // A client alone reaches any configured cap (sites behind a proxy missing from trusted_proxies set it high).
    for (unsigned cap : {1u, 8u, 16u, 24u, 31u, 32u, 1000u}) {
        Pool p{{}, cap, 32};
        CHECK(p.TakeAll("192.0.2.1") == (cap < 32 ? cap : 32));
        CHECK(p.TakeAll("2001:db8::1") <= 32);
    }
    {
        Pool p{{}, 32, 32};  // no share per client configured: still any mix up to the total
        CHECK(p.TakeAll("192.0.2.1") == 32 && p.Take("192.0.2.2") == Result::Full);
        for (int i = 0; i < 32; ++i) p.Release("192.0.2.1");
        CHECK(p.slots.Keys() == 0);
        CHECK(p.Take("192.0.2.2") == Result::Taken && p.TakeAll("192.0.2.1") == 31);
    }
    {
        Pool p{{}, 1, 1};
        CHECK(p.Take("192.0.2.1") == Result::Taken && p.Take("192.0.2.1") == Result::ClientFull && p.Take("192.0.2.2") == Result::Full);
        p.Release("192.0.2.1");
        CHECK(p.slots.Keys() == 0);
    }
}

static void TestSlowClients() {
    using Outcome = csb::SlowClients::Outcome;
    const int64_t t0 = 1000000, kTimeout = 200, kWindow = csb::SlowClients::kWindowMs;
    // n requests of one client at once, each ending `ms` later: how many AppSec was asked about.
    auto burst = [](csb::SlowClients* s, const char* key, int64_t now, int n, int64_t ms, Outcome o) {
        std::vector<bool> asked;
        for (int i = 0; i < n; ++i) {
            bool counted = false;
            if (s->Admit(key, now, &counted)) asked.push_back(counted);
        }
        for (bool counted : asked) s->Done(key, now + ms, counted, o);
        return static_cast<int>(asked.size());
    };
    {
        // A client whose requests keep timing out: at most 5 calls per 2 s after its first burst.
        csb::SlowClients s;
        CHECK(burst(&s, "slow", t0, 300, kTimeout, Outcome::TimedOut) == 300);
        int asked = 0;
        for (int64_t t = t0 + kTimeout; t < t0 + 10000; t += kTimeout) {
            asked += burst(&s, "slow", t, 60, kTimeout - 1, Outcome::TimedOut);
            CHECK(burst(&s, "visitor", t, 20, 3, Outcome::Answered) == 20);  // others are not limited by it
        }
        CHECK(asked >= 5 && asked <= 30);
        // Quick requests in between do not lift the limit while the others time out.
        asked = 0;
        for (int64_t t = t0 + 10000; t < t0 + 20000; t += kTimeout) {
            burst(&s, "slow", t, 1, 3, Outcome::Answered);
            asked += burst(&s, "slow", t + 3, 60, kTimeout - 4, Outcome::TimedOut);
        }
        CHECK(asked <= 45);
    }
    {
        // One slow request, or a few, never limit a client: a page load right after it is asked about in full.
        csb::SlowClients s;
        CHECK(burst(&s, "a", t0, 4, kTimeout, Outcome::TimedOut) == 4);
        CHECK(burst(&s, "a", t0 + 201, 100, 3, Outcome::Answered) == 100);
        // Five spread over more than a window do not either.
        for (int i = 0; i < 20; ++i) CHECK(burst(&s, "b", t0 + i * 900, 1, kTimeout, Outcome::TimedOut) == 1);
        // Nor do they for many visitors on one address (a proxy missing from trusted_proxies), most of them answered.
        for (int i = 0; i < 100; ++i) {
            CHECK(burst(&s, "proxy", t0 + i * 100, 40, 3, Outcome::Answered) == 40);
            CHECK(burst(&s, "proxy", t0 + i * 100 + 4, i % 2, 90, Outcome::TimedOut) == i % 2);
        }
    }
    {
        // AppSec hangs for 30 s, then recovers. Few calls reach it meanwhile, and visitors behind one address are
        // asked about again within a window: the first five answers open the way for the rest.
        csb::SlowClients s;
        int asked = 0;
        int64_t t = t0;
        for (; t < t0 + 30000; t += kTimeout) asked += burst(&s, "proxy", t, 50, kTimeout, Outcome::TimedOut);
        CHECK(asked <= 50 + 5 * 16);
        CHECK(burst(&s, "someone else", t, 30, 3, Outcome::Answered) == 30);
        int64_t served = 0;
        for (int64_t end = t + 2 * kWindow; t < end; t += 5)
            if (burst(&s, "proxy", t, 10, 3, Outcome::Answered) == 10) {
                served = t;
                break;
            }
        CHECK(served && served - (t0 + 30000) <= kWindow + 100);
        // After one answered window the limit is gone.
        burst(&s, "proxy", t + kWindow, 1, 3, Outcome::Answered);
        CHECK(burst(&s, "proxy", t + kWindow + 4, 200, 3, Outcome::Answered) == 200);
    }
    {
        // A pause of AppSec that 200 waiting requests hit at once: the next ones ask again at once.
        csb::SlowClients s;
        CHECK(burst(&s, "proxy", t0, 200, kTimeout, Outcome::TimedOut) == 200);
        int64_t t = t0 + kTimeout;
        int rounds = 0;
        while (burst(&s, "proxy", t, 20, 3, Outcome::Answered) < 20 && ++rounds < 100) t += 5;
        CHECK(rounds < 20);
    }
    {
        // Failures other than a timeout do not count; a counted call that ends so gives its place back.
        csb::SlowClients s;
        CHECK(burst(&s, "a", t0, 50, 1, Outcome::None) == 50 && s.Clients() == 0);
        burst(&s, "a", t0, 5, kTimeout, Outcome::TimedOut);
        for (int i = 0; i < 10; ++i) CHECK(burst(&s, "a", t0 + 300 + i, 5, 0, Outcome::None) == 5);
        CHECK(burst(&s, "a", t0 + 320, 6, 0, Outcome::None) == 5);
    }
    {
        // Bounded, and forgotten once quiet.
        csb::SlowClients s;
        for (int i = 0; i < 6000; ++i) s.Done(std::to_string(i), t0, false, Outcome::TimedOut);
        CHECK(s.Clients() == csb::SlowClients::kMaxClients);
        bool counted;
        CHECK(s.Admit("new", t0 + 2 * kWindow, &counted) && s.Clients() == 0);
    }
}

static void TestBodyLimitLog() {
    const int64_t t0 = 1000000;
    long dropped = 0;
    {
        // Ten harmless long bodies used the minute's events up; another client's is now logged all the same.
        csb::BodyLimitLog log;
        int logged = 0;
        for (int i = 0; i < 50; ++i) logged += log.ShouldLog("noise", t0 + i, &dropped);
        CHECK(logged == 10);
        CHECK(log.ShouldLog("other", t0 + 60, &dropped) && dropped == 40);
        CHECK(!log.ShouldLog("other", t0 + 61, &dropped));
        // The next minute starts afresh and reports what was dropped.
        CHECK(log.ShouldLog("noise", t0 + 60000, &dropped) && dropped == 1);
    }
    {
        // Many clients cannot flood the log.
        csb::BodyLimitLog log;
        int logged = 0;
        for (int i = 0; i < 10000; ++i) logged += log.ShouldLog(std::to_string(i), t0 + i, &dropped);
        CHECK(logged == 100);
    }
}

int main() {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    const DWORD t = 200;

    TestRequestReading();
    TestEmptyHeaders();
    TestBodySlots();
    TestSlowClients();
    TestBodyLimitLog();
    {
        Server sv;
        Start(&sv, Mode::Fast);
        // Unchecked warm-up: a fresh process's first connect on a CI runner has stalled 0.4-2 s (scan/monitor
        // agents), which no deadline check should measure.
        Call("warm-up", L"127.0.0.1", sv.port, 0, 10000);
        Result r = Call("fast GET", L"127.0.0.1", sv.port, 0, 2000);  // a success test, not a bound test
        CHECK(r.status == 200 && r.err == 0 && InBounds(r, 2000));
        r = Call("fast 1 MB POST", L"127.0.0.1", sv.port, 1 << 20, 2000);
        CHECK(r.status == 200 && r.err == 0);
        // A deadline already gone (the second, cooked-path call after a slow first one) sends nothing.
        r = Call("deadline already passed", L"127.0.0.1", sv.port, 0, t, t + 1);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && r.ms < 20);
        CHECK(!csb::NeverConnected(r.err));
        // A header char WinHTTP cannot narrow is refused locally (the module's local-reject signal).
        r = Call("header WinHTTP cannot narrow", L"127.0.0.1", sv.port, 0, t, 0, L"X-Test: \u0100\r\n");
        CHECK(r.status == 0 && r.err == ERROR_INVALID_PARAMETER);
        // WinHTTP refuses a second copy of a single-value header with ERROR_ALREADY_EXISTS: also a local
        // reject, never an AppSec failure (which passes small requests under passthrough).
        r = Call("duplicate single-value header", L"127.0.0.1", sv.port, 0, t, 0, L"Referer: a\r\nReferer: b\r\n");
        CHECK(r.status == 0 && r.err == ERROR_INVALID_PARAMETER);
        r = Call("duplicate Content-Type, POST", L"127.0.0.1", sv.port, 10, t, 0,
                 L"Content-Type: a/b\r\ncontent-type: c/d\r\n");
        CHECK(r.status == 0 && r.err == ERROR_INVALID_PARAMETER);
        Stop(&sv);
    }
    {
        Server sv;
        Start(&sv, Mode::SlowRead);
        Result r = Call("4 MB body, slow reader", L"127.0.0.1", sv.port, 4 << 20, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && InBounds(r, t) && NotEarly(r, t));
        r = Call("4 MB body, slow reader", L"127.0.0.1", sv.port, 4 << 20, 1000);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && InBounds(r, 1000) && NotEarly(r, 1000));
        Stop(&sv);
    }
    {
        Server sv;
        Start(&sv, Mode::SlowResponse);
        Result r = Call("slow response", L"127.0.0.1", sv.port, 0, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && InBounds(r, t) && NotEarly(r, t));
        r = Call("1 MB body, slow response", L"127.0.0.1", sv.port, 1 << 20, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && InBounds(r, t) && NotEarly(r, t));
        r = Call("1 MB body, slow response", L"127.0.0.1", sv.port, 1 << 20, 5000);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && InBounds(r, 5000) && NotEarly(r, 5000));
        // Two calls on one deadline (the module's raw and cooked-path calls): both together end by it.
        {
            HINTERNET session = WinHttpOpen(L"test", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                            WINHTTP_NO_PROXY_BYPASS, CSB_SESSION_FLAGS);
            HINTERNET connect = WinHttpConnect(session, L"127.0.0.1", static_cast<INTERNET_PORT>(sv.port), 0);
            LARGE_INTEGER f, t0, t1;
            QueryPerformanceFrequency(&f);
            QueryPerformanceCounter(&t0);
            ULONGLONG deadline = GetTickCount64() + t;
            DWORD e1 = 0, e2 = 0;
            unsigned s1 = csb::CallAppsec(connect, L"/", false, L"", nullptr, 0, deadline, &e1);
            unsigned s2 = csb::CallAppsec(connect, L"/", false, L"", nullptr, 0, deadline, &e2);
            QueryPerformanceCounter(&t1);
            Result r2;
            r2.ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
            std::printf("%-34s timeout=%5lu ms  errs=%lu,%lu  took=%8.1f ms\n", "two calls, one deadline", t, e1, e2, r2.ms);
            CHECK(s1 == 0 && s2 == 0 && e1 == ERROR_WINHTTP_TIMEOUT && e2 == ERROR_WINHTTP_TIMEOUT && InBounds(r2, t));
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
        }
        // Many at once: each still ends by its own deadline (the waits do not queue behind each other).
        const int kParallel = 16;
        std::vector<Result> rs(kParallel);
        std::vector<std::thread> ts;
        for (int i = 0; i < kParallel; ++i)
            ts.emplace_back([&, i] { rs[i] = Call("16 parallel, slow response", L"127.0.0.1", sv.port, 64 * 1024, t); });
        for (auto& th : ts) th.join();
        for (const Result& p : rs) CHECK(p.status == 0 && p.err == ERROR_WINHTTP_TIMEOUT && InBounds(p, t));
        Stop(&sv);
    }
    {
        Server sv;
        Start(&sv, Mode::DripResponse);
        // A 200 counts only if the whole answer came by the deadline: a stalled body is a timeout, not an allow.
        Result r = Call("200 then a dripped body", L"127.0.0.1", sv.port, 0, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_TIMEOUT && InBounds(r, t) && NotEarly(r, t));
        Stop(&sv);
    }
    {
        Server sv;
        Start(&sv, Mode::DripForbidden);
        // A 403 blocks even if the rest of its answer is late.
        Result r = Call("403 then a dripped body", L"127.0.0.1", sv.port, 0, t);
        CHECK(r.status == 403 && InBounds(r, t));
        Stop(&sv);
    }
    {
        // Refused (a stopped engine): Windows retries a refused SYN for about 2 s. Still "cannot connect".
        Result r = Call("connection refused", L"127.0.0.1", ClosedPort(), 0, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_CANNOT_CONNECT && InBounds(r, t));
        // The module then skips the follow-up calls: on the used-up deadline they would look like timeouts of an
        // engine that is there, and requests would be refused for 150 s under passthrough.
        CHECK(csb::NeverConnected(r.err));
        r = Call("connection refused, 1 MB body", L"127.0.0.1", ClosedPort(), 1 << 20, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_CANNOT_CONNECT && InBounds(r, t));
        // Unreachable host (TEST-NET-1, RFC 5737): no answer, or an immediate unreachable error.
        r = Call("unreachable host 192.0.2.1", L"192.0.2.1", 7422, 0, t);
        CHECK(r.status == 0 && r.err == ERROR_WINHTTP_CANNOT_CONNECT && InBounds(r, t));
    }

    // Config file (L3-8): refused when owned by a plain user, when admin-owned but writable by others (also via
    // a hard link), and when a symlink; trusted when admin-owned with install.ps1's ACL, and kernel32.dll.
    {
        auto trusted = [](const std::wstring& p) {
            HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                   FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            bool t = h != INVALID_HANDLE_VALUE && csb::TrustedConfigFile(h);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            return t;
        };
        auto setSd = [](const std::wstring& p, SECURITY_INFORMATION si, PSID owner, PACL dacl) {
            // Share everything: a scanner may still hold the file (or a new hard link to it) open.
            // Ask only for the rights this step needs (once Administrators owns the file, WRITE_OWNER may be
            // gone); SetSecurityInfo reads the current descriptor for a DACL change, hence READ_CONTROL.
            DWORD access = READ_CONTROL | (si & OWNER_SECURITY_INFORMATION ? WRITE_OWNER : 0) |
                           (si & DACL_SECURITY_INFORMATION ? WRITE_DAC : 0);
            HANDLE h = CreateFileW(p.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
            DWORD e = h == INVALID_HANDLE_VALUE ? GetLastError()
                                                : SetSecurityInfo(h, SE_FILE_OBJECT, si, owner, nullptr, dacl, nullptr);
            if (e != ERROR_SUCCESS)
                std::printf("setSd %s error %lu (si=0x%lx)\n", h == INVALID_HANDLE_VALUE ? "open" : "set", e, si);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            return e == ERROR_SUCCESS;
        };
        wchar_t dir[MAX_PATH], tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        GetTempFileNameW(dir, L"csb", 0, tmp);
        std::wstring file = tmp, link = file + L".lnk", sym = file + L".sym";
        HANDLE tok = nullptr;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
        alignas(TOKEN_USER) BYTE buf[256];
        DWORD n = 0;
        GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n);
        CloseHandle(tok);
        CHECK(setSd(file, OWNER_SECURITY_INFORMATION, reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, nullptr));
        CHECK(!trusted(file));
        // Elevated (CI) only: a filtered token cannot make Administrators the owner.
        BYTE admins[SECURITY_MAX_SID_SIZE];
        DWORD size = sizeof(admins);
        CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &size);
        bool elevated = setSd(file, OWNER_SECURITY_INFORMATION, admins, nullptr);
        if (elevated) {
            CHECK(!trusted(file));  // still has the temp folder's inherited ACL: this user can write it
            CHECK(CreateHardLinkW(link.c_str(), file.c_str(), nullptr));
            CHECK(!trusted(link));
            PSECURITY_DESCRIPTOR sd = nullptr;
            PACL dacl = nullptr;
            BOOL present = FALSE, defaulted = FALSE;
            CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;IS)",
                                                                       SDDL_REVISION_1, &sd, nullptr) &&
                  GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted));
            CHECK(setSd(file, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, dacl));
            LocalFree(sd);
            CHECK(trusted(file));
            DeleteFileW(link.c_str());
        }
        wchar_t sys[MAX_PATH];
        GetSystemDirectoryW(sys, MAX_PATH);
        std::wstring k32 = std::wstring(sys) + L"\\kernel32.dll";
        CHECK(trusted(k32));
        // A symlink needs the privilege (elevated) or Developer Mode; skipped without either.
        bool symlink = CreateSymbolicLinkW(sym.c_str(), k32.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
        if (symlink) {
            CHECK(!trusted(sym));
            DeleteFileW(sym.c_str());
        }
        DeleteFileW(file.c_str());
        std::printf("config file: user-owned refused, kernel32.dll trusted%s%s\n",
                    elevated ? ", admin-owned writable/hard link refused, locked ACL trusted"
                             : " (not elevated: admin-owned cases skipped)",
                    symlink ? ", symlink refused" : " (no symlink privilege: skipped)");
    }

    WSACleanup();
    if (g_fails) {
        std::printf("%d check(s) failed\n", g_fails);
        return 1;
    }
    std::printf("all appsec client tests passed\n");
    return 0;
}
