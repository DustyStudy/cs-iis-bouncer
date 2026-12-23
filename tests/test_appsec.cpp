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
        CHECK(reads->Empty() && reads->Clients() == 0 && !reads->Evict());
    };
    Reads reads;
    {
        // One client opening stalled posts without end: only its own oldest are ended, others are always admitted.
        auto honest = add(&reads, "198.51.100.1", 16384);
        for (size_t i = 0; i < Reads::kMaxReads - 1; ++i) add(&reads, "192.0.2.1", 1);
        CHECK(!reads.Evict());  // at the limit, not over it
        for (int i = 0; i < 100; ++i) {
            add(&reads, i % 2 ? "192.0.2.1" : "198.51.100." + std::to_string(i + 2), 1);
            CHECK(reads.Evict() == all[1 + i] && !reads.Evict());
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
        CHECK(reads.Clients() == 2 && reads.Evict() == all[1]);
        clear(&reads);
    }
    {
        // Every client stalls once: the oldest goes.
        for (size_t i = 0; i <= Reads::kMaxReads; ++i) add(&reads, "10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256), 1);
        CHECK(reads.Evict() == all[0] && !reads.Evict());
        clear(&reads);
    }
    {
        // Memory: the client that holds the most bytes, whatever its number of reads.
        const size_t mb = 1024 * 1024;
        for (int i = 0; i < 100; ++i) add(&reads, "198.51.100.1", 16384);
        for (int i = 0; i < 4; ++i) add(&reads, "192.0.2.1", 15 * mb);
        CHECK(!reads.Evict());
        auto newcomer = add(&reads, "203.0.113.1", 0);
        reads.Hold(*newcomer, 6 * mb);
        CHECK(reads.Evict() == all[100] && !reads.Evict());
        reads.Hold(*all[100], 0);  // an evicted read's memory is counted once only
        reads.Hold(*newcomer, 24 * mb);
        CHECK(reads.Evict() == all[101] && !reads.Evict());
        clear(&reads);
        // One request over the whole limit ends itself; the largest legal body, while its buffer grows, does not.
        add(&reads, "192.0.2.1", Reads::kMaxBytes + 1);
        CHECK(reads.Evict() == all[0] && !reads.Evict());
        clear(&reads);
        csb::BodyRead largest(0, true, 16 * 1024 * 1024, 0);
        CHECK(largest.cap + size_t{largest.cap} / 2 <= Reads::kMaxBytes);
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
    TestBodySlots();
    TestBodyRead();
    TestBodyReads();
    TestAskAll();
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
