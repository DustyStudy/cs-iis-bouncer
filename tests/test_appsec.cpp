// Tests for src/appsec_client.cpp against local stand-ins for a slow, stuck or absent AppSec engine:
// the whole call must end by its deadline (plus kSlackMs) and keep its error classification.
// Also for src/module_logic.h, the parts of module.cpp that need no IIS.
// Build and run with build.cmd; exits non-zero on failure.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <winioctl.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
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
    Delay,         // reads the request, answers after X-Cost ms and keeps the connection, as AppSec does
    Engine,        // CrowdSec's AppSec, see Evaluate
    Logon,         // reads the request, answers 401 and asks for a Windows logon (scheme), and keeps the connection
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
    std::atomic<int> requests{0};
    const char* scheme = "";  // Mode::Logon
    HANDLE runners = nullptr, cpus = nullptr, stopped = nullptr;  // Mode::Engine: semaphores, and an event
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
        timeval tv = {0, ((std::min)(ms - waited, 50)) * 1000};
        if (select(0, &fds, nullptr, nullptr, &tv) != 0) return false;  // readable here means closed or reset
    }
    return true;
}

static bool Get(Server* sv, HANDLE semaphore) {  // one wait, so that requests are served in turn
    const HANDLE h[] = {sv->stopped, semaphore};
    return WaitForMultipleObjects(2, h, FALSE, INFINITE) == WAIT_OBJECT_0 + 1;
}

// What CrowdSec does with a request it has read: it waits for one of the runners, whether or not the client is still
// there, then takes its time (X-Cost slices of about 16 ms), in which the running requests share the CPUs. X-Cost 0:
// ProcessInBandRules failed, the runner is free again but no answer ever comes.
static bool Evaluate(Server* sv, int cost) {
    if (!cost) {
        WaitForSingleObject(sv->stopped, INFINITE);
        return false;
    }
    if (!Get(sv, sv->runners)) return false;
    for (int i = 0; i < cost && Get(sv, sv->cpus); ++i) {
        Sleep(15);
        ReleaseSemaphore(sv->cpus, 1, nullptr);
    }
    ReleaseSemaphore(sv->runners, 1, nullptr);
    return !sv->stop;
}

static bool ServeOne(Server* sv, SOCKET s) {  // false: close the connection
    std::string req;
    std::vector<char> buf(64 * 1024);
    size_t end;
    while ((end = req.find("\r\n\r\n")) == std::string::npos) {
        int n = Recv(sv, s, buf.data(), static_cast<int>(buf.size()));
        if (n <= 0) return false;
        req.append(buf.data(), n);
    }
    ++sv->requests;
    if (sv->keepHead) sv->head = req.substr(0, end + 2);
    size_t want = 0, cl = req.find("Content-Length: ");
    if (cl != std::string::npos && cl < end) want = strtoul(req.c_str() + cl + 16, nullptr, 10);
    size_t have = req.size() - end - 4;
    while (have < want) {
        if (sv->mode == Mode::SlowRead) Sleep(50);
        int n = Recv(sv, s, buf.data(), sv->mode == Mode::SlowRead ? 1024 : static_cast<int>(buf.size()));
        if (n <= 0) return false;
        have += n;
    }
    const char ok[] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";
    if (sv->mode == Mode::Logon) {
        const std::string ask = std::string("HTTP/1.1 401 x\r\nWWW-Authenticate: ") + sv->scheme + "\r\nContent-Length: 0\r\n\r\n";
        send(s, ask.c_str(), static_cast<int>(ask.size()), 0);
        return true;
    }
    if (sv->mode == Mode::DripResponse || sv->mode == Mode::DripForbidden) {
        const char* head = sv->mode == Mode::DripResponse ? "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
                                                          : "HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n";
        send(s, head, static_cast<int>(strlen(head)), 0);
        for (int i = 0; i < 100 && Pause(sv, s, 100); ++i) send(s, "x", 1, 0);
    } else if (sv->mode == Mode::Delay || sv->mode == Mode::Engine) {
        const size_t at = req.find("X-Cost: ");
        const int cost = at < end ? atoi(req.c_str() + at + 8) : 1;
        if (sv->mode == Mode::Engine) {
            if (Evaluate(sv, cost)) send(s, ok, sizeof(ok) - 1, 0);
        } else if (Pause(sv, s, cost)) {
            const char keep[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
            send(s, keep, sizeof(keep) - 1, 0);
            return true;
        }
    } else if (sv->mode != Mode::SlowResponse || Pause(sv, s, 10000)) {
        send(s, ok, sizeof(ok) - 1, 0);
    }
    return false;
}

static void Serve(Server* sv, SOCKET s) {
    while (ServeOne(sv, s)) {}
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

// Whoever answers on AppSec's port with a 401 must not get a Windows logon with the worker's identity. Without a body WinHTTP
// would log on by itself and return the answer to that, with one it would fail the call.
static void TestNoLogon() {
    for (const char* scheme : {"NTLM", "Negotiate"})
        for (DWORD bodyLen : {0ul, 100ul}) {
            Server sv;
            sv.keepHead = true;
            sv.scheme = scheme;
            Start(&sv, Mode::Logon);
            Result r = Call("401 that asks for a logon", L"127.0.0.1", sv.port, bodyLen, 10000);
            CHECK(r.status == 401 && r.err == 0);
            Stop(&sv);
            CHECK(sv.requests == 1 && sv.head.find("Authorization:") == std::string::npos);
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
    {
        // Unrelated customers of one mobile carrier or campus share a /48: all served while most slots are free.
        Pool p{{}, 8, 1000};
        for (int i = 0; i < 100; ++i) CHECK(p.Take("2001:db8:1:" + std::to_string(i) + "::1") == Result::Taken);
        // One host rotating its /64s still leaves half of the slots to others.
        unsigned held = 100;
        for (int i = 100; i < 1000; ++i) held += p.TakeAll("2001:db8:1:" + std::to_string(i) + "::1");
        CHECK(held == 500);
        CHECK(p.TakeAll("192.0.2.1") == 8);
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

static void TestBodyRead() {
    using Stop = csb::BodyRead::Stop;
    using Cancel = csb::BodyRead::Cancel;
    const HRESULT eof = HRESULT_FROM_WIN32(ERROR_HANDLE_EOF), aborted = HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED);
    const unsigned kMax = 64 * 1024;
    {
        // Content-Length: only the first max_body_bytes, in a buffer that doubles and keeps what is there.
        csb::BodyRead r(1000000, false, kMax, 0);
        std::string sizes;
        while (!r.Done()) {
            if (r.len == r.size) {
                r.Grow(r.NextSize());
                sizes += std::to_string(r.size / 1024) + " ";
            }
            const DWORD n = r.size - r.len < 5000 ? r.size - r.len : 5000;
            for (DWORD i = 0; i < n; ++i) r.buf[r.len + i] = static_cast<BYTE>((r.len + i) * 7);
            r.Took(S_OK, n);
        }
        bool same = true;
        for (DWORD i = 0; i < r.len; ++i) same &= r.buf[i] == static_cast<BYTE>(i * 7);
        CHECK(sizes == "16 32 64 " && r.len == kMax && same && !r.failure && r.stopped == Stop::None);
    }
    for (unsigned max : {1u, 20000u, 65535u, 65536u, 65537u, 10000000u, 16777216u}) {
        csb::BodyRead r(0, true, max, 0);
        size_t peak = 0;
        for (DWORD next = 0; r.size < r.cap; r.size = next) {
            next = r.NextSize();
            CHECK(next > r.size && next <= r.cap && (r.size || next < 2 * csb::BodyRead::kStart));
            peak = std::max<size_t>(peak, size_t{r.size} + next);
        }
        CHECK(peak <= size_t{r.cap} + r.cap / 2);  // what BodyReads::Budget counts for one upload
    }
    {
        csb::BodyRead r(5, false, kMax, 0);  // a small body: no more than its length is allocated
        CHECK(r.NextSize() == 5);
        r.Took(S_OK, 5);
        CHECK(r.Done() && !r.failure);
        csb::BodyRead cut(10, false, kMax, 0);
        cut.Took(S_OK, 4);
        CHECK(!cut.Done());
        cut.Took(eof, 0);
        CHECK(cut.Done() && cut.failure && cut.len == 4);  // ended before Content-Length
    }
    for (HRESULT end : {eof, S_OK}) {  // unknown length: one byte more than max_body_bytes tells a longer body
        csb::BodyRead r(0, false, 10, 0);
        CHECK(r.cap == 11 && !r.known);
        r.Took(S_OK, 10);
        CHECK(!r.Done());
        r.Took(end, 0);
        CHECK(r.Done() && !r.failure && r.stopped == Stop::None);
        csb::BodyRead both(5, true, 10, 0);  // chunked wins over Content-Length
        CHECK(!both.known && both.cap == 11);
    }
    {
        csb::BodyRead gone(10, false, kMax, 0);  // the client left: not a stop
        gone.Took(aborted, 0);
        CHECK(gone.Done() && gone.failure && gone.hr && gone.stopped == Stop::None);
        csb::BodyRead odd(10, false, kMax, 0);
        odd.Took(S_FALSE, 0);
        CHECK(odd.Done() && odd.failure);
    }
    {
        // The deadline: cancel, keep cancelling, then reset the connection once.
        csb::BodyRead r(10, false, kMax, 0);
        r.pending = r.mayReset = true;
        CHECK(r.StopRead(Stop::Deadline, 10000) == Cancel::Io && r.StopRead(Stop::Evicted, 10500) == Cancel::Io);
        CHECK(r.StopRead(Stop::Deadline, 12000) == Cancel::Connection && r.StopRead(Stop::Deadline, 12500) == Cancel::Io);
        r.pending = false;
        CHECK(r.StopRead(Stop::Deadline, 13000) == Cancel::Nothing);  // completed: ctx may be gone
        r.Took(aborted, 0);
        CHECK(r.Done() && r.stopped == Stop::Deadline && !r.failure);
        // log_only and HTTP/2: never a reset.
        csb::BodyRead kept(10, false, kMax, 0);
        kept.pending = true;
        CHECK(kept.StopRead(Stop::Evicted, 1) == Cancel::Io && kept.StopRead(Stop::Evicted, 100000) == Cancel::Io);
    }
    {
        // Races with the cancel. A chunked body whose cancelled read reports success without bytes is not complete.
        csb::BodyRead r(0, true, kMax, 0);
        r.Took(S_OK, 3);
        r.StopRead(Stop::Evicted, 1);
        r.Took(S_OK, 0);
        CHECK(r.stopped == Stop::Evicted && r.len == 3);
        // Its real end counts, as do the last bytes of a body with a length.
        csb::BodyRead whole(0, true, kMax, 0);
        whole.StopRead(Stop::Deadline, 1);
        whole.Took(eof, 0);
        CHECK(whole.Done() && whole.stopped == Stop::None && !whole.failure);
        csb::BodyRead last(3, false, kMax, 0);
        last.StopRead(Stop::Deadline, 1);
        last.Took(S_OK, 3);
        CHECK(last.Done() && last.stopped == Stop::None && last.len == 3);
    }
}

static void TestBodyReads() {
    using Reads = csb::BodyReads;
    std::vector<std::shared_ptr<csb::BodyRead>> all;
    auto add = [&all](Reads* reads, const std::string& ip, size_t bytes, ULONGLONG now = 0) {
        auto r = std::make_shared<csb::BodyRead>(1000, false, 1000, now);
        r->client = csb::SlotKey(ip, 6);
        reads->Add(r);
        reads->Hold(*r, bytes);
        all.push_back(r);
        return r;
    };
    auto clear = [&all](Reads* reads) {
        for (auto& r : all) reads->Remove(*r);
        all.clear();
        CHECK(reads->Empty() && reads->Clients() == 0 && !reads->Evict(0));
    };
    Reads reads;
    {
        // One client opening stalled posts without end: only its own oldest are ended, others are always admitted.
        auto honest = add(&reads, "198.51.100.1", 16384);
        for (size_t i = 0; i < Reads::kMaxReads - 1; ++i) add(&reads, "192.0.2.1", 1);
        CHECK(!reads.Evict(0));  // at the limit, not over it
        for (int i = 0; i < 100; ++i) {
            add(&reads, i % 2 ? "192.0.2.1" : "198.51.100." + std::to_string(i + 2), 1);
            CHECK(reads.Evict(0) == all[1 + i] && !reads.Evict(0));
        }
        CHECK(honest->holder);
        std::vector<std::shared_ptr<csb::BodyRead>> due;
        reads.Due(0, &due);  // evicted ones stay due until their request ends them
        CHECK(due.size() == 100 && due[0] == all[1]);
        clear(&reads);
    }
    {
        // The /64s of one IPv6 /48 count together.
        add(&reads, "192.0.2.1", 1);
        for (size_t i = 0; i < Reads::kMaxReads; ++i) add(&reads, "2001:db8:1:" + std::to_string(i % 9999) + "::1", 1);
        CHECK(reads.Clients() == 2 && reads.Evict(0) == all[1]);
        clear(&reads);
    }
    {
        // Every client stalls once: the oldest goes.
        for (size_t i = 0; i <= Reads::kMaxReads; ++i) add(&reads, "10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256), 1);
        CHECK(reads.Evict(0) == all[0] && !reads.Evict(0));
        clear(&reads);
    }
    {
        // Memory: the client that holds the most bytes, whatever its number of reads.
        const size_t mb = 1024 * 1024;
        for (int i = 0; i < 100; ++i) add(&reads, "198.51.100.1", 16384);
        for (int i = 0; i < 4; ++i) add(&reads, "192.0.2.1", 15 * mb);
        CHECK(!reads.Evict(0));
        auto newcomer = add(&reads, "203.0.113.1", 0);
        reads.Hold(*newcomer, 6 * mb);
        CHECK(reads.Evict(0) == all[100] && !reads.Evict(0));
        reads.Hold(*all[100], 0);  // an evicted read's memory is counted once only
        reads.Hold(*newcomer, 24 * mb);
        CHECK(reads.Evict(0) == all[101] && !reads.Evict(0));
        clear(&reads);
        // One request over the whole limit ends itself; the largest legal body, while its buffer grows, does not.
        add(&reads, "192.0.2.1", Reads::kMinBudget + 1);
        CHECK(reads.Evict(0) == all[0] && !reads.Evict(0));
        clear(&reads);
        csb::BodyRead largest(0, true, 16 * 1024 * 1024, 0);
        CHECK(largest.cap + size_t{largest.cap} / 2 <= Reads::kMinBudget);
    }
    {
        // As many clients as 0.4.0 had slots (32, or a higher max_concurrent_bodies) upload the largest body at once, each
        // while its buffer grows for the last time: nobody is ended.
        const unsigned mb = 1024 * 1024;
        const uint64_t gb = 1024 * mb;
        const struct { unsigned largest, bodies, clients; } sites[] = {
            {16 * mb, 32, 32}, {16 * mb, 1, 32}, {10 * mb, 32, 32}, {4 * mb, 100, 100}, {8 * mb + 1, 32, 32}, {64 * 1024, 1000, 1000}};
        for (const auto& site : sites) {
            reads.SetBudget(Reads::Budget(site.largest, site.bodies, 16 * gb));
            for (unsigned i = 0; i < site.clients; ++i) {
                auto r = add(&reads, "10.1." + std::to_string(i / 256) + "." + std::to_string(i % 256), 0);
                csb::BodyRead sizes(0, true, site.largest, 0);
                size_t peak = 0;
                while (sizes.size < sizes.cap) {
                    peak = std::max<size_t>(peak, size_t{sizes.size} + sizes.NextSize());
                    sizes.size = sizes.NextSize();
                }
                reads.Hold(*r, peak);
            }
            CHECK(!reads.Evict(0));
            clear(&reads);
        }
        // Never less than before, and never over a quarter of the memory: a 32-bit process has 2 or 4 GB.
        CHECK(Reads::Budget(64 * 1024, 32, 16 * gb) == Reads::kMinBudget && Reads::Budget(16 * mb, 1000, 0) == Reads::kMinBudget);
        CHECK(Reads::Budget(16 * mb, 1000, 2 * gb) == 512 * mb && Reads::Budget(16 * mb, 1000, 4 * gb) == gb);
        reads.SetBudget(Reads::kMinBudget);
    }
    {
        // Two clients stall with a little less than an honest upload holds: their reads end, not the upload. Both began
        // after it, and one still sends a byte now and then.
        const DWORD mb = 1024 * 1024;
        auto feed = [](csb::BodyRead& r, DWORD bytes, ULONGLONG now) {  // what Pump does, without the buffer
            r.len += bytes;
            r.Progress(now);
        };
        auto honest = add(&reads, "198.51.100.1", 24 * mb);
        honest->size = 16 * mb;
        for (const char* ip : {"192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.2"}) {
            auto r = add(&reads, ip, 11 * mb);
            r->size = 11 * mb;
            feed(*r, 6 * mb, 0);
        }
        for (ULONGLONG t = 100; t <= 1500; t += 100) {
            feed(*honest, mb / 4, t);
            feed(*all[1], 1, t);
        }
        CHECK(!honest->Stalled(1500) && all[1]->Stalled(1500) && all[4]->Stalled(1500));
        auto newcomer = add(&reads, "203.0.113.1", 0, 1500);
        CHECK(reads.Evict(1500) == all[1] && !reads.Evict(1500));
        reads.Hold(*newcomer, 24 * mb);
        CHECK(reads.Evict(1500) == all[3] && reads.Evict(1500) == all[2] && !reads.Evict(1500));
        reads.Hold(*newcomer, 30 * mb);
        CHECK(reads.Evict(1500) == all[4] && !reads.Evict(1500));
        clear(&reads);
        // Stalled reads too small to be the cause stay: clients that keep sending cannot end the short pauses of visitors.
        for (int i = 0; i < 20; ++i) add(&reads, "198.51.100." + std::to_string(i), 65537);
        for (int i = 0; i < 9; ++i) add(&reads, "192.0.2." + std::to_string(i % 3), 7 * mb, 5000);
        CHECK(all[0]->Stalled(5000) && !all[20]->Stalled(5000));
        CHECK(reads.Evict(5000) == all[20] && !reads.Evict(5000));
        clear(&reads);
        // One client that opens reads faster than they stall ends its own, not a larger one that pauses.
        auto paused = add(&reads, "198.51.100.1", 16 * mb);
        for (int i = 0; i < 13; ++i) add(&reads, "192.0.2.1", 4 * mb, 5000);
        CHECK(paused->Stalled(5000) && reads.Evict(5000) == all[1] && !reads.Evict(5000));
        clear(&reads);
        // Nor can three clients under half of all bytes end the uploads of a visitor that pauses: with parked reads too
        // small to go first, or with large ones that keep moving. Also where memory limits the budget (512 MB).
        const struct { size_t budget; int uploads; size_t bytes; int parked, moving; size_t movingBytes; } floods[] = {
            {64 * mb, 1, mb, 960, 9, mb}, {64 * mb, 1, mb, 0, 66, mb}, {64 * mb, 4, mb * 3 / 2, 0, 66, mb}, {512 * mb, 1, 16 * mb + 1, 0, 33, 16 * mb}};
        for (const auto& f : floods) {
            reads.SetBudget(f.budget);
            for (int i = 0; i < f.uploads; ++i) add(&reads, "198.51.100.1", f.bytes);
            for (int i = 0; i < f.parked; ++i) add(&reads, "192.0.2." + std::to_string(i % 3), 65536);
            for (int i = 0; i < f.moving; ++i) add(&reads, "192.0.2." + std::to_string(i % 3), f.movingBytes, 5000);
            CHECK(all[0]->Stalled(5000) && reads.Evict(5000));
            while (reads.Evict(5000)) {}
            for (int i = 0; i < f.uploads; ++i) CHECK(all[i]->holder);
            clear(&reads);
        }
        reads.SetBudget(Reads::kMinBudget);
    }
    {
        std::vector<std::shared_ptr<csb::BodyRead>> due;
        add(&reads, "192.0.2.1", 1, 1000);
        add(&reads, "192.0.2.1", 1, 2000);
        reads.Due(1000 + csb::BodyRead::kMaxMs - 1, &due);
        CHECK(due.empty());
        reads.Due(1000 + csb::BodyRead::kMaxMs, &due);
        CHECK(due.size() == 1 && due[0] == all[0]);
        clear(&reads);
    }
}

static void TestAskAll() {
    // Runs the calls with the given answers ("reading.uri" => status, 200 otherwise) and returns "status: calls".
    struct Reply {
        const char* call;
        unsigned status;
        bool stop;
    };
    std::vector<ULONGLONG> deadlines;
    auto run = [&deadlines](size_t readings, size_t uris, size_t firstUri, std::vector<Reply> replies) {
        std::string calls;
        deadlines.clear();
        const unsigned status = csb::AskAll(readings, uris, firstUri, 200, [&](size_t r, size_t u, ULONGLONG deadline, bool) {
            const std::string call = std::to_string(r) + "." + std::to_string(u);
            calls += " " + call;
            deadlines.push_back(deadline);
            Sleep(20);
            for (const Reply& x : replies)
                if (call == x.call) return csb::Answer{x.status, x.stop};
            return csb::Answer{200, false};
        });
        return std::to_string(status) + ":" + calls;
    };
    CHECK(run(0, 1, 0, {}) == "200: 0.0");  // an ordinary request: one call
    // A reading takes each spelling the application may run, not the raw path when that is another one.
    CHECK(run(2, 3, 1, {}) == "200: 0.0 0.1 0.2 1.1 1.2 2.1 2.2");
    // One deadline for the spellings of one reading, a fresh one for the next reading.
    CHECK(deadlines[0] == deadlines[2] && deadlines[3] == deadlines[4] && deadlines[3] > deadlines[2] && deadlines[5] > deadlines[4]);
    // Any block wins and ends the calls, also after a failure.
    CHECK(run(2, 2, 0, {{"1.1", 403, false}}) == "403: 0.0 0.1 1.0 1.1");
    CHECK(run(1, 2, 0, {{"0.0", 500, false}, {"1.0", 431, false}}) == "431: 0.0 0.1 1.0");
    // Then any failure, whatever the later calls say.
    CHECK(run(1, 2, 0, {{"0.0", 500, false}}) == "500: 0.0 0.1 1.0 1.1");
    CHECK(run(2, 1, 0, {{"1.0", 500, false}}) == "500: 0.0 1.0 2.0");
    // Without an answer the other spellings are still asked (a client may have made this one fail), but no reading.
    CHECK(run(2, 2, 0, {{"0.0", 0, false}}) == "0: 0.0 0.1");
    CHECK(run(2, 2, 0, {{"0.0", 0, false}, {"0.1", 403, false}}) == "403: 0.0 0.1");
    CHECK(run(2, 1, 0, {{"1.0", 0, false}}) == "0: 0.0 1.0");
    // A refused request or a stopped engine ends them.
    CHECK(run(2, 2, 0, {{"0.0", 0, true}}) == "0: 0.0");
    CHECK(run(2, 2, 0, {{"0.1", 0, true}}) == "0: 0.0 0.1");
}

static void TestSecondLook() {
    csb::Look first;
    first.paths = {"/shop/x.aspx/1", "/shop/x.aspx"};
    first.raw_path = "/shop/x.aspx/1";
    first.query = "q=1";
    first.headers = {{"Host", "h"}, {"X-Foo", "1"}};
    csb::Look now = first;
    now.paths = {"/shop/x.aspx/1"};
    CHECK(!csb::NeedsSecondLook(first, now, true));  // not rewritten
    now.paths = {"/shop/x.aspx"};                    // the first look asked about it too
    CHECK(!csb::NeedsSecondLook(first, now, true));
    now.paths = {"/product.aspx"};
    CHECK(csb::NeedsSecondLook(first, now, true));
    now.paths = {"/shop/x.aspx/1", "/other"};
    CHECK(csb::NeedsSecondLook(first, now, true));
    now = first;
    now.query = "q=2";
    CHECK(csb::NeedsSecondLook(first, now, true));
    now = first;
    now.raw_path = "/other";  // what ASP.NET Core reads
    CHECK(csb::NeedsSecondLook(first, now, true));
    now = first;
    now.headers[1].second = "2";
    CHECK(csb::NeedsSecondLook(first, now, true) && !csb::NeedsSecondLook(first, now, false));
    now = first;
    now.headers.push_back({"x-original-url", "/shop"});
    CHECK(csb::WithoutOriginalUrl(now.headers) == first.headers);
    now = first;
    now.script = csb::kScriptPhp;
    CHECK(csb::NeedsSecondLook(first, now, false) && !csb::NeedsSecondLook(now, first, false));
    // Path data that became the query: joined, path and query are the same text.
    first = now = csb::Look();
    first.paths = {"/a?id=1"};
    first.raw_path = now.raw_path = "/a%3Fid=1";
    now.paths = {"/a"};
    now.query = "id=1";
    CHECK(csb::NeedsSecondLook(first, now, true));
}

static void TestQueryBytes() {
    // As http.sys cooks a query: one character for each byte.
    auto widen = [](const std::string& s) {
        std::wstring w;
        for (unsigned char c : s) w += static_cast<wchar_t>(c);
        return w;
    };
    std::string every;
    for (int c = 1; c < 256; ++c) every += static_cast<char>(c);
    for (const std::string& sent : {std::string("q=\xC3\xA9"), std::string("q=\xE9&r=\xF0\x9F\x98\x80&s=\xE9"), std::string("a=%C3%A9"), std::string(), every})
        CHECK(csb::QueryBytes(widen(sent), sent) == sent);  // nobody rewrote it: not another query
    // A rule that keeps the client's query, or parts of it in another order, next to its own text.
    const std::string sent = "q=\xC3\xA9&r=\xEF\xBC\x9Cscript";
    CHECK(csb::QueryBytes(L"id=42&" + widen(sent), sent) == "id=42&" + sent);
    CHECK(csb::QueryBytes(L"x=" + widen("\xEF\xBC\x9Cscript") + L"&y=" + widen("\xC3\xA9"), sent) == "x=\xEF\xBC\x9Cscript&y=\xC3\xA9");
    // Text the client did not send as bytes, a decoded path for example, is UTF-8.
    CHECK(csb::QueryBytes(L"name=caf\x00E9&t=\x20AC\xD83D\xDE00", "q=1") == "name=caf\xC3\xA9&t=\xE2\x82\xAC\xF0\x9F\x98\x80");
    CHECK(csb::QueryBytes(L"name=\x00E9&" + widen(sent), sent) == "name=\xC3\xA9&" + sent);
}

static void TestConfigCopy() {
    const std::wstring name = L"Software\\csb-test-" + std::to_wstring(GetCurrentProcessId());
    HKEY root = nullptr, key = nullptr;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, nullptr, REG_OPTION_VOLATILE, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &root,
                          nullptr) == ERROR_SUCCESS);
    std::string got = "unchanged";
    CHECK(!csb::ReadConfigCopy(root, &got));  // no key
    CHECK(RegCreateKeyExW(root, L"SOFTWARE\\CrowdSec IIS Bouncer", 0, nullptr, REG_OPTION_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr,
                          &key, nullptr) == ERROR_SUCCESS);
    auto read = [&](DWORD type, const std::string& bytes) {
        CHECK(RegSetValueExW(key, L"Config", 0, type, reinterpret_cast<const BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size())) ==
              ERROR_SUCCESS);
        return csb::ReadConfigCopy(root, &got);
    };
    CHECK(!csb::ReadConfigCopy(root, &got));  // no value
    CHECK(!read(REG_BINARY, ""));
    CHECK(!read(REG_SZ, std::string("a\0b\0\0\0", 6)));
    CHECK(!read(REG_BINARY, std::string(1024 * 1024, 'x')));
    CHECK(got == "unchanged");
    const std::string config("\xEF\xBB\xBF" "api_key: k\r\n# \0\xC3\xA9\n", 19);  // the exact bytes
    CHECK(read(REG_BINARY, config) && got == config);
    const std::string largest(1024 * 1024 - 1, 'x');
    CHECK(read(REG_BINARY, largest) && got == largest);
    RegCloseKey(key);
    RegDeleteTreeW(root, nullptr);
    RegCloseKey(root);
    RegDeleteKeyExW(HKEY_CURRENT_USER, name.c_str(), KEY_WOW64_64KEY, 0);
}

using GateResult = csb::AppsecGate::Result;

static GateResult Enter(csb::AppsecGate& gate, const std::string& ip, DWORD ms, std::unique_ptr<csb::AppsecPlace>* place) {
    return gate.Enter(csb::SlotKey(ip, 8), csb::SlotKey(ip, 6), GetTickCount64() + ms, place);
}

static bool Drained(csb::AppsecGate& gate, DWORD ms) {
    for (const ULONGLONG end = GetTickCount64() + ms; gate.Size() && GetTickCount64() < end;) Sleep(5);
    return gate.Size() == 0;
}

static void TestAppsecGate() {
    CHECK(csb::AppsecGate::Cap(1, 8) == 1 && csb::AppsecGate::Cap(4, 8) == 2 && csb::AppsecGate::Cap(8, 2) == 1 && csb::AppsecGate::Cap(8, 4) == 2);
    CHECK(csb::AppsecGate::Cap(32, 4) == 2 && csb::AppsecGate::Cap(32, 24) == 12 && csb::AppsecGate::Cap(8, 1) == 1 && csb::AppsecGate::Cap(32, 0) == 8);
    using Places = std::vector<std::unique_ptr<csb::AppsecPlace>>;
    auto takeAll = [](csb::AppsecGate& gate, const std::string& ip, Places* held) {
        unsigned n = 0;
        std::unique_ptr<csb::AppsecPlace> p;
        while (Enter(gate, ip, 20, &p) == GateResult::Entered) {
            p->reached = 1;
            held->push_back(std::move(p));
            ++n;
        }
        return n;
    };
    {
        // One, two and three clients that take all they can leave a place to the next.
        csb::AppsecGate gate(8, 2);
        Places held;
        CHECK(takeAll(gate, "192.0.2.1", &held) == 2);
        CHECK(takeAll(gate, "192.0.2.2", &held) == 2);
        CHECK(takeAll(gate, "192.0.2.3", &held) <= 2 && held.size() < 8);
        CHECK(takeAll(gate, "198.51.100.1", &held) >= 1);
        // Never more than there are, whoever asks.
        for (int i = 0; i < 20; ++i) takeAll(gate, "203.0.113." + std::to_string(i), &held);
        CHECK(held.size() == 8 && gate.Size() == 8);
        std::unique_ptr<csb::AppsecPlace> p;
        CHECK(Enter(gate, "203.0.113.99", 20, &p) == GateResult::Late && !p);
        held.clear();
        CHECK(gate.Size() == 0);
    }
    {
        // One IPv6 host with a /48 is not many clients.
        csb::AppsecGate gate(32, 8);
        Places held;
        for (int i = 0; i < 40; ++i) takeAll(gate, "2001:db8:1:" + std::to_string(i) + "::1", &held);
        CHECK(held.size() == 16);
        CHECK(takeAll(gate, "192.0.2.1", &held) >= 1);
    }
    for (unsigned routines : {4u, 8u, 32u}) {  // also where one client may take half of the places
        csb::AppsecGate gate(routines, csb::AppsecGate::Cap(routines, routines));
        Places held;
        for (int i = 0; i < 40; ++i) takeAll(gate, "2001:db8:1:" + std::to_string(i) + "::1", &held);
        CHECK(held.size() == routines / 2);
        CHECK(takeAll(gate, "192.0.2.1", &held) >= 1);
    }
    {
        // Calls that wait hold a thread each: past the limit one client's are refused at once, another's still wait.
        csb::AppsecGate gate(1, 1);
        Places held;
        CHECK(takeAll(gate, "2001:db8:1::1", &held) == 1);
        std::vector<std::thread> waiters;
        for (int i = 0; i < csb::AppsecGate::kMaxWaiting; ++i)
            waiters.emplace_back([&gate, i] {
                std::unique_ptr<csb::AppsecPlace> p;
                CHECK(Enter(gate, "2001:db8:1:" + std::to_string(i) + "::1", 60000, &p) == GateResult::Unreachable);
            });
        while (gate.Size() != 1 + waiters.size()) Sleep(1);
        std::unique_ptr<csb::AppsecPlace> p;
        ULONGLONG t0 = GetTickCount64();
        CHECK(Enter(gate, "2001:db8:1:99::1", 20000, &p) == GateResult::Late && GetTickCount64() - t0 < 10000);
        t0 = GetTickCount64();
        CHECK(Enter(gate, "192.0.2.1", 200, &p) == GateResult::Late && GetTickCount64() - t0 >= 150);
        gate.Abandon();
        for (auto& t : waiters) t.join();
        CHECK(gate.Size() == 1);
    }
    {
        // A free place goes to the client that holds the fewest, then to the one that waited longest.
        csb::AppsecGate gate(2, 2);
        Places held;
        CHECK(takeAll(gate, "192.0.2.1", &held) == 2);
        std::string order;
        std::vector<std::thread> waiters;
        std::vector<HANDLE> in, out;
        for (const char* ip : {"192.0.2.1", "198.51.100.1", "198.51.100.2"}) {
            in.push_back(CreateEventW(nullptr, FALSE, FALSE, nullptr));
            out.push_back(CreateEventW(nullptr, FALSE, FALSE, nullptr));
            waiters.emplace_back([&gate, ip, i = in.back(), o = out.back()] {
                std::unique_ptr<csb::AppsecPlace> p;
                CHECK(Enter(gate, ip, 20000, &p) == GateResult::Entered);
                SetEvent(i);
                WaitForSingleObject(o, INFINITE);
            });
            for (const size_t n = 2 + waiters.size(); gate.Size() != n;) Sleep(1);
        }
        for (int left : {1, 0}) {  // the places the first client still holds
            held.pop_back();
            const DWORD who = WaitForMultipleObjects(3, in.data(), FALSE, 10000);
            order += std::to_string(who - WAIT_OBJECT_0);
            CHECK(static_cast<int>(held.size()) == left);
        }
        CHECK(order == "10");
        SetEvent(out[1]);
        CHECK(WaitForSingleObject(in[2], 10000) == WAIT_OBJECT_0);
        SetEvent(out[0]);
        SetEvent(out[2]);
        for (auto& t : waiters) t.join();
        for (HANDLE h : in) CloseHandle(h);
        for (HANDLE h : out) CloseHandle(h);
        CHECK(gate.Size() == 0);
    }
    {
        // A stopped engine is no slow one: only when no call reached it during the whole wait.
        csb::AppsecGate gate(1, 1);
        std::unique_ptr<csb::AppsecPlace> first, p;
        CHECK(Enter(gate, "192.0.2.1", 1000, &first) == GateResult::Entered);
        CHECK(Enter(gate, "192.0.2.2", 30, &p) == GateResult::Unreachable && gate.Size() == 1);
        first->reached = 1;
        CHECK(Enter(gate, "192.0.2.2", 30, &p) == GateResult::Late && gate.Size() == 1);
        // A call that had reached it left, and the next one is still connecting when the wait ends.
        std::unique_ptr<csb::AppsecPlace> second;
        std::thread next([&] { CHECK(Enter(gate, "192.0.2.3", 20000, &second) == GateResult::Entered); });
        while (gate.Size() != 2) Sleep(1);
        std::thread last([&] {
            std::unique_ptr<csb::AppsecPlace> q;
            CHECK(Enter(gate, "192.0.2.4", 200, &q) == GateResult::Late);
        });
        while (gate.Size() != 3) Sleep(1);
        first.reset();
        next.join();
        last.join();
        second.reset();
        // The circuit breaker opened: nobody waits on.
        CHECK(Enter(gate, "192.0.2.1", 1000, &first) == GateResult::Entered);
        first->reached = 1;
        std::thread waits([&] {
            std::unique_ptr<csb::AppsecPlace> q;
            const ULONGLONG t0 = GetTickCount64();
            CHECK(Enter(gate, "192.0.2.2", 20000, &q) == GateResult::Unreachable && GetTickCount64() - t0 < 10000);
        });
        while (gate.Size() != 2) Sleep(1);
        gate.Abandon();
        waits.join();
        CHECK(gate.Size() == 1);
    }
}

#ifndef CSB_RACES
#define CSB_RACES 2000  // answers around the deadline, in TestAbandonedCalls
#endif

// One session for many calls, as in the module.
struct Client {
    HINTERNET session = WinHttpOpen(L"test", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS,
                                    CSB_SESSION_FLAGS);
    HINTERNET connect;
    explicit Client(int port) : connect(WinHttpConnect(session, L"127.0.0.1", static_cast<INTERNET_PORT>(port), 0)) {}
    ~Client() {
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
    }
    // As CallAndTrack in module.cpp: false when the call got no 200 by its deadline.
    bool Ask(csb::AppsecGate* gate, const std::string& ip, int cost, DWORD ms, DWORD* err, DWORD bodyLen = 0) const {
        const ULONGLONG deadline = GetTickCount64() + ms;
        std::unique_ptr<csb::AppsecPlace> place;
        const GateResult r = gate ? gate->Enter(csb::SlotKey(ip, 8), csb::SlotKey(ip, 6), deadline, &place) : GateResult::Entered;
        *err = r == GateResult::Late ? ERROR_WINHTTP_TIMEOUT : ERROR_WINHTTP_CANNOT_CONNECT;
        const std::string body(bodyLen, 'a');
        return r == GateResult::Entered && csb::CallAppsec(connect, L"/", false, L"X-Cost: " + std::to_wstring(cost) + L"\r\n",
                                                           body.data(), bodyLen, deadline, err, std::move(place)) == 200;
    }
};

// A call past its deadline keeps its place until AppSec is done with it, and gives it back once.
static void TestAbandonedCalls() {
    csb::AppsecGate gate(64, 64);
    DWORD err = 0;
    {
        Server sv;
        Start(&sv, Mode::Delay);
        Client c(sv.port);
        CHECK(c.Ask(&gate, "192.0.2.1", 0, 10000, &err) && Drained(gate, 1000));
        for (DWORD bodyLen : {0ul, 100000ul}) {
            const ULONGLONG t0 = GetTickCount64();
            CHECK(!c.Ask(&gate, "192.0.2.1", 1500, 200, &err, bodyLen) && err == ERROR_WINHTTP_TIMEOUT);
            CHECK(GetTickCount64() - t0 <= 200 + kSlackMs && gate.Size() == 1);
            CHECK(!Drained(gate, 500));
            CHECK(Drained(gate, 5000));
        }
        {
            // On a pooled connection, which WinHTTP does not report as connected: AppSec is there, only slow.
            csb::AppsecGate one(1, 1);
            std::unique_ptr<csb::AppsecPlace> p;
            CHECK(c.Ask(&one, "192.0.2.1", 0, 10000, &err) && Drained(one, 1000));
            CHECK(!c.Ask(&one, "192.0.2.1", 1000, 200, &err) && err == ERROR_WINHTTP_TIMEOUT);
            CHECK(Enter(one, "192.0.2.2", 30, &p) == GateResult::Late);
            CHECK(Enter(one, "192.0.2.2", 5000, &p) == GateResult::Entered && !p->unseen);
        }
        {
            // The module's Shutdown while such a call is open.
            Client gone(sv.port);
            CHECK(!gone.Ask(&gate, "192.0.2.1", 1000, 100, &err) && gate.Size() == 1);
        }
        CHECK(Drained(gate, 5000));
        // Answers right around the deadline: whoever is second closes the handle, never both and never nobody.
        std::atomic<int> made{0}, answered{0}, late{0};
        std::vector<std::thread> ts;
        for (int t = 0; t < 32; ++t)
            ts.emplace_back([&, t] {
                for (int i = 0; made++ < CSB_RACES; ++i) {
                    DWORD e = 0;
                    if (c.Ask(&gate, "192.0.2.1", 20 + (i * 7 + t) % 60, 60, &e, i % 2 ? 100 : 0)) ++answered;
                    else if (e == ERROR_WINHTTP_TIMEOUT) ++late;
                }
            });
        for (auto& t : ts) t.join();
        CHECK(Drained(gate, 5000));
        std::printf("answers around the deadline: %d in time, %d late, of %d\n", answered.load(), late.load(), CSB_RACES);
        CHECK(answered > 0 && late > 0);
        Stop(&sv);
    }
    {
        // AppSec stops: the connection ends, and with it the call.
        Server sv;
        Start(&sv, Mode::SlowResponse);
        Client c(sv.port);
        CHECK(!c.Ask(&gate, "192.0.2.1", 0, 100, &err) && gate.Size() == 1);
        Stop(&sv);
        CHECK(Drained(gate, 5000));
    }
    {
        // A request AppSec never got whole is not evaluated: its place is free at once.
        Server sv;
        Start(&sv, Mode::SlowRead);
        Client c(sv.port);
        CHECK(!c.Ask(&gate, "192.0.2.1", 0, 200, &err, 4 << 20) && err == ERROR_WINHTTP_TIMEOUT && Drained(gate, 1000));
        Stop(&sv);
    }
    {
        // A stopped engine and more requests than places: "cannot connect" for all, or passthrough would refuse them.
        csb::AppsecGate two(2, 1);
        Client c(ClosedPort());
        std::vector<std::thread> ts;
        for (int i = 0; i < 20; ++i)
            ts.emplace_back([&, i] {
                DWORD e = 0;
                CHECK(!c.Ask(&two, "192.0.2." + std::to_string(i % 5), 1, 200, &e) && e == ERROR_WINHTTP_CANNOT_CONNECT);
            });
        for (auto& t : ts) t.join();
        CHECK(Drained(two, 1000));
    }
}

struct Load {
    int asked = 0, late = 0;
    double Late() const { return asked ? 100.0 * late / asked : 100; }
};

// An engine with 8 runners on 2 CPUs. `attackers` addresses keep 16 requests of `cost` slices open each, for 3 s;
// meanwhile `visitors` threads, of one address or of one each, send a small request every `pause` ms. The deadline is
// 1 s. Returns the visitors' requests.
static Load Attack(const char* name, bool gated, int attackers, int cost, int visitors, bool oneAddress, DWORD pause) {
    Server sv;
    sv.runners = CreateSemaphoreW(nullptr, 8, 8, nullptr);
    sv.cpus = CreateSemaphoreW(nullptr, 2, 2, nullptr);
    sv.stopped = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Start(&sv, Mode::Engine);
    csb::AppsecGate gate(8, csb::AppsecGate::Cap(8, 2));
    std::atomic<bool> stop{false};
    std::atomic<int> asked{0}, late{0};
    std::vector<std::thread> ts;
    {
        Client c(sv.port);
        for (int i = 0; i < attackers * 16; ++i)
            ts.emplace_back([&, i] {
                DWORD e = 0;
                while (!stop) c.Ask(gated ? &gate : nullptr, "192.0.2." + std::to_string(i % attackers), cost, 1000, &e);
            });
        if (attackers) Sleep(500);
        for (int i = 0; i < visitors; ++i)
            ts.emplace_back([&, i] {
                DWORD e = 0;
                Sleep(pause * i / visitors);
                while (!stop) {
                    const bool ok = c.Ask(gated ? &gate : nullptr, "198.51.100." + std::to_string(oneAddress ? 0 : i), 1 + i % 2, 1000, &e);
                    ++asked;
                    if (!ok) ++late;
                    Sleep(pause);
                }
            });
        Sleep(3000);
        stop = true;
        for (auto& t : ts) t.join();
        SetEvent(sv.stopped);
        Stop(&sv);  // ends the abandoned calls
        CHECK(Drained(gate, 5000));
    }
    CloseHandle(sv.runners);
    CloseHandle(sv.cpus);
    CloseHandle(sv.stopped);
    Load l;
    l.asked = asked;
    l.late = late;
    std::printf("%-46s %s: %4d visitor requests, %5.1f%% late\n", name, gated ? "gate   " : "no gate", l.asked, l.Late());
    return l;
}

static void TestAttacks() {
    // What the gate is for: without it one address is enough (the control: it must fail, or the test shows nothing).
    CHECK(Attack("1 address, slow requests", false, 1, 60, 4, false, 100).Late() > 50);
    CHECK(Attack("1 address, slow requests", true, 1, 60, 4, false, 100).Late() <= 5);
    CHECK(Attack("2 addresses, slow requests", true, 2, 60, 4, false, 100).Late() <= 5);
    CHECK(Attack("3 addresses, slow requests", true, 3, 60, 4, false, 100).Late() <= 5);
    CHECK(Attack("1 address, many cheap requests", true, 1, 4, 4, false, 100).Late() <= 5);
    // Its calls are never answered: it holds its own share only.
    CHECK(Attack("1 address, calls never answered", true, 1, 0, 4, false, 100).Late() <= 5);
    Attack("8 addresses, slow requests (stays open)", true, 8, 60, 4, false, 100);
    // Ordinary traffic: 64 visitors behind one address (NAT) are refused no more often than without the gate. They keep
    // this engine, which takes about ten times as long as AppSec for a small request, busy for half of its one place.
    const double before = Attack("64 visitors behind 1 address", false, 0, 0, 64, true, 3000).Late();
    CHECK(Attack("64 visitors behind 1 address", true, 0, 0, 64, true, 3000).Late() <= before + 2);
}

static void TestBodyLimitLog() {
    const int64_t t0 = 1000000;
    long dropped = 0;
    {
        // Ten harmless long bodies used the minute's events up; another client's is now logged all the same.
        csb::BodyLimitLog log;
        int logged = 0;
        for (int i = 0; i < 50; ++i) logged += log.ShouldLog("noise", "a/x", t0 + i, &dropped);
        CHECK(logged == 10);
        CHECK(log.ShouldLog("other", "a/x", t0 + 60, &dropped) && dropped == 40);
        CHECK(!log.ShouldLog("other", "a/x", t0 + 61, &dropped));
        // So is the same client's body for another path or host (its padded payload).
        CHECK(log.ShouldLog("noise", "a/login", t0 + 62, &dropped) && dropped == 1);
        CHECK(log.ShouldLog("noise", "b/x", t0 + 63, &dropped));
        CHECK(!log.ShouldLog("noise", "a/login", t0 + 64, &dropped));
        // The next minute starts afresh and reports what was dropped.
        CHECK(log.ShouldLog("noise", "a/x", t0 + 60000, &dropped) && dropped == 1);
    }
    {
        // One client with many paths does not use up the others' events.
        csb::BodyLimitLog log;
        int logged = 0;
        for (int i = 0; i < 1000; ++i) logged += log.ShouldLog("noise", std::to_string(i), t0 + i, &dropped);
        CHECK(logged == 10);
        CHECK(log.ShouldLog("other", "a/x", t0 + 2000, &dropped));
    }
    {
        // Many clients cannot flood the log.
        csb::BodyLimitLog log;
        int logged = 0;
        for (int i = 0; i < 10000; ++i) logged += log.ShouldLog(std::to_string(i), "a/x", t0 + i, &dropped);
        CHECK(logged == 100);
    }
}

int main() {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    const DWORD t = 200;

    TestRequestReading();
    TestEmptyHeaders();
    TestNoLogon();
    TestBodySlots();
    TestBodyRead();
    TestBodyReads();
    TestAskAll();
    TestSecondLook();
    TestQueryBytes();
    TestConfigCopy();
    TestBodyLimitLog();
    TestAppsecGate();
    TestAbandonedCalls();
    TestAttacks();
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
            CHECK(s1 == 0 && s2 == 0 && e1 == ERROR_WINHTTP_TIMEOUT && InBounds(r2, t));
            // With a few ms left the second call may start to connect; the module takes that as a timeout too.
            CHECK(e2 == ERROR_WINHTTP_TIMEOUT || e2 == ERROR_WINHTTP_CANNOT_CONNECT);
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

    // IoLimit: an open that waits for another handle's oplock ends; one that waits for nothing works; nothing is cancelled later.
    {
        wchar_t dir[MAX_PATH], tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        GetTempFileNameW(dir, L"csb", 0, tmp);
        const DWORD all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        auto open = [&](DWORD flags) { return CreateFileW(tmp, GENERIC_READ, all, nullptr, OPEN_EXISTING, flags, nullptr); };
        HANDLE holder = open(FILE_FLAG_OVERLAPPED);
        OVERLAPPED ov = {};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        DWORD n = 0;
        // Pending means granted. A scanner that has the new file open can refuse it for a moment.
        bool granted = false;
        for (int i = 0; i < 50 && !granted; ++i) {
            granted = !DeviceIoControl(holder, FSCTL_REQUEST_BATCH_OPLOCK, nullptr, 0, nullptr, 0, &n, &ov) && GetLastError() == ERROR_IO_PENDING;
            if (!granted) Sleep(100);
        }
        CHECK(granted);
        if (granted) {
            const ULONGLONG start = GetTickCount64();
            HANDLE h;
            DWORD e;
            {
                csb::IoLimit limit(300);
                h = open(FILE_FLAG_OPEN_REPARSE_POINT);
                e = GetLastError();
            }
            const ULONGLONG took = GetTickCount64() - start;
            std::printf("open behind an oplock, 300 ms limit: error %lu after %llu ms\n", h == INVALID_HANDLE_VALUE ? e : 0, took);
            CHECK(h == INVALID_HANDLE_VALUE && e == ERROR_OPERATION_ABORTED && took >= 250 && took < 5000);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        CloseHandle(holder);
        WaitForSingleObject(ov.hEvent, 5000);
        CloseHandle(ov.hEvent);
        {
            csb::IoLimit limit(10000);
            HANDLE h = open(FILE_FLAG_OPEN_REPARSE_POINT);
            CHECK(h != INVALID_HANDLE_VALUE);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        DeleteFileW(tmp);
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
