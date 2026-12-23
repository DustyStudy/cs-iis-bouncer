// The parts of module.cpp that need no IIS, so tests/test_appsec.cpp can drive them with its own clock.
// The classes do no locking, AppsecGate aside: module.cpp holds a lock around every call.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <list>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "appsec_client.h"
#include "logic.h"

class IHttpContext;

namespace csb {

struct SrwExclusive {
    SRWLOCK* lock;
    explicit SrwExclusive(SRWLOCK* l) : lock(l) { AcquireSRWLockExclusive(lock); }
    ~SrwExclusive() { ReleaseSRWLockExclusive(lock); }
    SrwExclusive(const SrwExclusive&) = delete;
    SrwExclusive& operator=(const SrwExclusive&) = delete;
};

// The method in upper case when it is a standard one in another letter case: ASP.NET Core and MVC route "post" as
// POST, while AppSec's METHOD rules compare exactly. Any other method unchanged.
inline std::string StandardVerb(const std::string& verb) {
    for (const char* s : {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT"})
        if (_stricmp(verb.c_str(), s) == 0) return s;
    return verb;
}

// System.Web's HttpWorkerRequest.HasEntityBody: a Content-Length whose text is not exactly "0" ("00", "+0", empty)
// or any Transfer-Encoding. It then decodes the query string with the Content-Type charset, body or not.
inline bool SystemWebHasBody(bool hasLength, std::string_view length, bool hasTransferEncoding) {
    return (hasLength && length != "0") || hasTransferEncoding;
}

// Per-client key: the IPv4 address, or the first `bytes` bytes of an IPv6 one (one host usually holds a whole
// /64 and could otherwise count as many clients).
inline std::string SlotKey(const std::string& ip, unsigned bytes) {
    in6_addr a;
    if (inet_pton(AF_INET6, ip.c_str(), &a) != 1) return ip;
    memset(&a.u.Byte[bytes], 0, sizeof(a) - bytes);
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, &a, buf, sizeof(buf));
    return std::string(buf) + "/" + std::to_string(bytes * 8);
}

// The body of one request while it is read asynchronously (Pump in module.cpp): the first max_body_bytes, or one byte
// more for a body of unknown length (chunked, or HTTP/2 without Content-Length), which tells a body of exactly
// max_body_bytes from a longer one. Shared by the request, BodyReads and the timer, so it outlives a request that
// ends while another thread still releases `lock`.
struct BodyRead {
    static constexpr DWORD kStart = 16 * 1024;   // first buffer
    static constexpr ULONGLONG kMaxMs = 10000;   // wall-clock budget for reading one body
    static constexpr ULONGLONG kResetMs = 2000;  // a cancelled read still pending after this: reset the connection
    enum class Stop { None, Deadline, Evicted };
    enum class Cancel { Nothing, Io, Connection };

    // Only for the thread that runs the request's notification, and while nothing is pending.
    const unsigned long contentLength;
    const bool chunked;
    const bool known;  // the length
    const DWORD cap;
    std::unique_ptr<BYTE[]> buf;
    DWORD size = 0, len = 0;
    bool ended = false;             // EOF
    Stop stopped = Stop::None;      // cut short by the deadline or an eviction: inspect what arrived, then 408
    const char* failure = nullptr;  // cannot be read in full: inspect what arrived, then the failure action
    unsigned long hr = 0;

    // Guarded by lock. Another thread may use ctx only under it and while pending is true: the notification cannot
    // end before its completion got the lock.
    SRWLOCK lock = SRWLOCK_INIT;
    IHttpContext* ctx = nullptr;
    bool pending = false;
    bool mayReset = false;  // enforce mode and HTTP/1.x: an HTTP/2 connection carries other streams
    Stop stop = Stop::None;
    ULONGLONG stopAt = 0;
    const ULONGLONG deadline;

    // Owned by BodyReads.
    struct Holder {
        size_t reads = 0, bytes = 0;
    };
    std::string client;
    Holder* holder = nullptr;  // null: not counted (evicted)
    size_t held = 0;           // bytes
    std::list<std::shared_ptr<BodyRead>>::iterator self;

    BodyRead(unsigned long length, bool isChunked, unsigned maxBody, ULONGLONG now)
        : contentLength(length), chunked(isChunked), known(length > 0 && !isChunked),
          cap(known ? (std::min)(static_cast<unsigned long>(maxBody), length) : maxBody + 1), deadline(now + kMaxMs) {}

    bool Done() const { return ended || failure || stopped != Stop::None || len >= cap; }

    // The buffer starts small and doubles as bytes arrive, so a request that claims (Content-Length) or may send a
    // large body but sends nothing does not cost max_body_bytes. It never moves while a read is pending.
    DWORD NextSize() const {
        if (!size) return cap < kStart ? cap : kStart;
        return size > cap / 2 ? cap : size * 2;
    }
    void Grow(DWORD bigger) {
        std::unique_ptr<BYTE[]> grown(new (std::nothrow) BYTE[bigger]);
        if (!grown) {  // the URI and headers are still inspected
            failure = size ? "cannot grow the body buffer" : "cannot allocate the body buffer";
            return;
        }
        if (len) memcpy(grown.get(), buf.get(), len);
        buf = std::move(grown);
        size = bigger;
    }

    // The result of one read, finished at once or later. Under lock.
    void Took(HRESULT result, DWORD got) {
        const bool eof = result == HRESULT_FROM_WIN32(ERROR_HANDLE_EOF);
        if (stop != Stop::None && !eof && (FAILED(result) || got == 0)) {
            stopped = stop;  // the cancelled read: never an EOF, which would pass a part of a body as all of it
        } else if (eof || (result == S_OK && got == 0)) {
            // A part of a body must not be inspected as if it were all of it.
            if (PrematureEof(contentLength, chunked, len)) failure = "request body ended before Content-Length";
            ended = true;
        } else if (FAILED(result) || got == 0) {  // another success code with no bytes is not a known EOF
            failure = FAILED(result) ? "cannot read the request body" : "unexpected empty body read";
            hr = static_cast<unsigned long>(result);
        } else {
            len += got;
        }
    }

    // Ends the read for `why` (the first reason counts); called again until it is over. Under lock. Returns what to do
    // with ctx now. CancelIo sometimes does not end a read (Microsoft's WebSocket handler resets the connection then).
    Cancel StopRead(Stop why, ULONGLONG now) {
        if (stop == Stop::None) {
            stop = why;
            stopAt = now;
        }
        if (!pending) return Cancel::Nothing;  // the request's own thread sees stop before its next read
        if (!mayReset || now - stopAt < kResetMs) return Cancel::Io;
        mayReset = false;
        return Cancel::Connection;
    }
};

// Every body being read. A stalled one holds no thread and no slot, but memory and one of the application's concurrent
// requests (appConcurrentRequestLimit, 5000 by default), so both are limited, by ending the oldest read of the client
// that holds the most: a newcomer is never refused.
// shortcut: over kMaxReads clients stalling at once can end an honest slow upload, limit them in front of IIS if it happens.
class BodyReads {
public:
    static constexpr size_t kMaxReads = 1000;
    static constexpr size_t kMaxBytes = 64 * 1024 * 1024;  // of buffers; one body of 16 MiB, the largest, needs 24

    void Add(const std::shared_ptr<BodyRead>& r) {
        std::list<std::shared_ptr<BodyRead>> node(1, r);  // this and the next line may throw; nothing is counted then
        r->holder = &holders_[r->client];
        r->self = node.begin();
        list_.splice(list_.end(), node);
        ++r->holder->reads;
        ++reads_;
    }

    void Remove(BodyRead& r) {
        Uncount(r);
        list_.erase(r.self);
    }

    // The buffer bytes r holds now (old and new while it grows).
    void Hold(BodyRead& r, size_t bytes) {
        if (r.holder) {
            r.holder->bytes += bytes - r.held;
            bytes_ += bytes - r.held;
        }
        r.held = bytes;
    }

    // Over a limit: the read to end, no longer counted (its memory goes when the cancelled read completes). Else null.
    std::shared_ptr<BodyRead> Evict() {
        const bool many = reads_ > kMaxReads;
        if (!many && bytes_ <= kMaxBytes) return nullptr;
        auto share = [many](const BodyRead::Holder& h) { return many ? h.reads : h.bytes; };
        size_t most = 0;
        for (const auto& h : holders_) most = (std::max)(most, share(h.second));
        for (const auto& r : list_) {
            if (!r->holder || share(*r->holder) != most || (!many && !r->held)) continue;
            Uncount(*r);
            return r;
        }
        return nullptr;
    }

    // The reads the timer must end: past their deadline, or evicted.
    void Due(ULONGLONG now, std::vector<std::shared_ptr<BodyRead>>* out) const {
        for (const auto& r : list_)
            if (!r->holder || now >= r->deadline) out->push_back(r);
    }

    bool Empty() const { return list_.empty(); }
    size_t Clients() const { return holders_.size(); }

private:
    void Uncount(BodyRead& r) {
        if (!r.holder) return;
        --reads_;
        bytes_ -= r.held;
        r.holder->bytes -= r.held;
        if (--r.holder->reads == 0) holders_.erase(r.client);
        r.holder = nullptr;
    }

    std::list<std::shared_ptr<BodyRead>> list_;  // oldest first
    std::unordered_map<std::string, BodyRead::Holder> holders_;
    size_t reads_ = 0, bytes_ = 0;
};

// One AppSec call: its status (0 = no answer), and whether further calls are pointless (request refused, no engine).
struct Answer {
    unsigned status;
    bool stop;
};

// Every AppSec call of a request, one after the other: ask(reading, uri, deadline, reached) for the request as sent
// (reading 0), then for each other reading of it, with each of the `uris` spellings of its path (a reading starts at
// firstUri). A block (403, 431) from any call blocks and ends it; otherwise a failure of any call is a failure (a
// client may have made it fail on purpose); otherwise the request is allowed.
// The spellings of one reading share a deadline of timeoutMs. The next reading gets a fresh one, so an ordinary request
// is not refused because it needs more calls, and starts only when every earlier call got an answer, so a hung engine
// costs one timeoutMs.
template <class Ask>
unsigned AskAll(size_t readings, size_t uris, size_t firstUri, ULONGLONG timeoutMs, const Ask& ask) {
    unsigned status = 200;
    bool reached = false, all = true;
    for (size_t r = 0; r <= readings && all; ++r) {
        const ULONGLONG deadline = GetTickCount64() + timeoutMs;
        for (size_t u = r ? firstUri : 0; u < uris; ++u) {
            const Answer a = ask(r, u, deadline, reached);
            const bool block = MapStatus(a.status) == Verdict::Block;
            if (block || MapStatus(status) == Verdict::Allow) status = a.status;
            if (block || a.stop) return status;
            reached |= a.status != 0;
            all &= a.status != 0;
        }
    }
    return status;
}

// The URL, script kinds and headers of a request at one moment.
struct Look {
    std::vector<std::string> paths;  // decoded: those AppSec was asked about, or those the application may run now
    std::string rawPath, query;      // query with its '?'
    unsigned script = 0;             // Script bits
    Headers headers;                 // WithoutOriginalUrl
};

// URL Rewrite adds X-Original-URL to every request it rewrites, and a rule on its presence (CVE-2018-14773) would refuse
// them all. One the client sent is in the first look.
inline Headers WithoutOriginalUrl(Headers h) {
    h.erase(std::remove_if(h.begin(), h.end(), [](const auto& x) { return _stricmp(x.first.c_str(), "X-Original-URL") == 0; }), h.end());
    return h;
}

// True when the application gets something AppSec was not asked about, as URL Rewrite, ARR or HttpContext.RewritePath
// changed it. Path and query are compared apart: "/a%3Fid=1" has the decoded path "/a?id=1", and a rule that emits that
// makes it "/a" with ?id=1. withHeaders: a rule can build a header from the path; only before the application's own
// modules run, as those add headers to ordinary requests.
inline bool NeedsSecondLook(const Look& seen, const Look& now, bool withHeaders) {
    for (const std::string& p : now.paths)
        if (std::find(seen.paths.begin(), seen.paths.end(), p) == seen.paths.end()) return true;
    auto bare = [](const std::string& q) { return q == "?" ? std::string() : q; };  // http.sys may drop a lone '?'
    return now.rawPath != seen.rawPath || bare(now.query) != bare(seen.query) || (now.script & ~seen.script) ||
           (withHeaders && now.headers != seen.headers);
}

// The Script bits of a handler mapping's scriptProcessor ("C:\PHP\php-cgi.exe|arguments", "...\inetsrv\asp.dll").
// shortcut: goes by the file name, rules for a PHP or ASP engine under another name need .php or .asp in the URL.
inline unsigned ScriptOfProcessor(std::wstring_view p) {
    p = p.substr(0, p.find(L'|'));
    while (!p.empty() && p.back() == L'"') p.remove_suffix(1);
    const std::wstring name(p.substr(p.find_last_of(L"\\/\"") + 1));  // none: npos + 1 is 0
    return (_wcsnicmp(name.c_str(), L"php", 3) == 0 ? kScriptPhp : 0u) | (_wcsicmp(name.c_str(), L"asp.dll") == 0 ? kScriptAsp : 0u);
}

// The body slots: `total` at once, at most `cap` for one client (key). Once half of them are taken, at most 2 * cap
// for an IPv6 /48 (wide; equal to key for IPv4): one host may hold a whole /48, or many customers share it. As slots
// run out a client's share shrinks with them, so a few clients at their cap cannot hold every slot; one that holds
// none may take any free slot, and one alone always reaches its cap.
class BodySlots {
public:
    enum class Result { Taken, ClientFull, Full };

    Result Take(const std::string& key, const std::string& wide, unsigned cap, unsigned total) {
        const Result r = Try(key, wide, cap, total);
        if (r != Result::Taken) return r;
        unsigned& own = counts_[key];  // may throw; nothing is counted then
        if (wide != key) ++counts_[wide];
        ++own;
        ++used_;
        return r;
    }

    // What Take would return.
    Result Try(const std::string& key, const std::string& wide, unsigned cap, unsigned total) const {
        const bool scarce = (int64_t{total} - used_) * 2 <= total;
        if (!Fits(Held(key), cap, total) || (wide != key && scarce && !Fits(Held(wide), 2 * int64_t{cap}, total)))
            return Result::ClientFull;
        return used_ < total ? Result::Taken : Result::Full;
    }

    unsigned Held(const std::string& key) const {
        auto it = counts_.find(key);
        return it == counts_.end() ? 0 : it->second;
    }

    void Release(const std::string& key, const std::string& wide) {
        --used_;
        Drop(key);
        if (wide != key) Drop(wide);
    }

    size_t Keys() const { return counts_.size(); }

private:
    bool Fits(int64_t own, int64_t cap, int64_t total) const {
        const int64_t left = total - used_;
        if (own >= cap) return false;
        // Less than half of the free slots, or more where the configured cap is a larger part of the total.
        return own == 0 || left <= 0 || own * 2 < left || own * (total - cap + 1) < cap * left;
    }
    void Drop(const std::string& key) {
        auto it = counts_.find(key);
        if (it != counts_.end() && --it->second == 0) counts_.erase(it);
    }

    std::unordered_map<std::string, unsigned> counts_;
    unsigned used_ = 0;
};

// At most appsec_routines calls in AppSec at once, shared among the clients as the body slots are. AppSec evaluates
// that many requests at a time and queues the rest unseen, also those nobody waits for any more, so without this one
// client's slow requests make every other client's wait there past its deadline.
// The others wait here, inside their own deadline. A free place goes to the client that holds the fewest, then to the
// one that waited longest.
// shortcut: about routines/2 clients sending slow requests at once can still fill it, and every worker process has its
// own, limit those in front of IIS if it happens.
class AppsecGate {
public:
    enum class Result { Entered, Late, Unreachable };

    AppsecGate(unsigned routines, unsigned cap) : routines_(routines), cap_(cap) {}

    // The most places of one client: a quarter, or with AppSec on this machine as many as it has CPUs (cpus, 0 for
    // another machine), so that one address many visitors share can use them all, within half of the places.
    static unsigned Cap(unsigned routines, unsigned cpus) {
        return (std::max)({1u, routines / 4, (std::min)(cpus, routines / 2)});
    }

    // Late: no place by the deadline. Unreachable: neither, but no call reached AppSec meanwhile, or Abandon was called.
    Result Enter(const std::string& key, const std::string& wide, ULONGLONG deadline, std::unique_ptr<AppsecPlace>* place) {
        auto p = std::make_unique<Place>();  // outlives the guard: its destructor takes the lock
        p->key = key;
        p->wide = wide;
        std::list<Place*> node(1, p.get());
        p->self = node.begin();
        SrwExclusive guard(&lock_);
        bool waited = false;
        // Whoever waits does not fit now (see Admit), so this passes nobody that could go.
        if (slots_.Take(key, wide, cap_, routines_) == BodySlots::Result::Taken) {  // may throw; in no list yet
            inside_.splice(inside_.end(), node);
            p->gate = this;
        } else {
            waiting_.splice(waiting_.end(), node);
            waited = true;
        }
        const uint64_t left = reachedLeft_, abandoned = abandoned_;
        ULONGLONG now = GetTickCount64();
        for (; !p->gate && abandoned == abandoned_ && now < deadline; now = GetTickCount64())
            SleepConditionVariableSRW(&p->go, &lock_, static_cast<DWORD>((std::min)(deadline - now, ULONGLONG{INFINITE - 1})), 0);
        bool reached = left != reachedLeft_;
        for (const Place* i : inside_) reached |= i->reached != 0;
        if (p->gate && now < deadline) {
            p->unseen = waited && !reached;
            *place = std::move(p);
            return Result::Entered;
        }
        if (!p->gate) waiting_.erase(p->self);  // else the place came too late: it goes to the next one
        return reached && abandoned == abandoned_ ? Result::Late : Result::Unreachable;
    }

    // Ends every wait: the engine is not there.
    void Abandon() {
        SrwExclusive guard(&lock_);
        ++abandoned_;
        for (Place* p : waiting_) WakeConditionVariable(&p->go);
    }

    // Calls in AppSec and waiting.
    size_t Size() {
        SrwExclusive guard(&lock_);
        return inside_.size() + waiting_.size();
    }

private:
    struct Place : AppsecPlace {
        AppsecGate* gate = nullptr;  // set while it is taken
        std::string key, wide;
        CONDITION_VARIABLE go = CONDITION_VARIABLE_INIT;
        std::list<Place*>::iterator self;
        ~Place() override {
            if (gate) gate->Leave(*this);
        }
    };

    // Runs in WinHTTP's callbacks too: never throws.
    void Leave(Place& p) {
        SrwExclusive guard(&lock_);
        if (p.reached) ++reachedLeft_;
        inside_.erase(p.self);
        slots_.Release(p.key, p.wide);
        Admit();
    }

    // Gives the free places away, until nobody who waits fits.
    void Admit() {
        while (inside_.size() < routines_) {
            auto best = waiting_.end();
            unsigned fewest = 0;
            for (auto it = waiting_.begin(); it != waiting_.end(); ++it) {
                const unsigned held = slots_.Held((*it)->key);
                if ((best != waiting_.end() && held >= fewest) ||
                    slots_.Try((*it)->key, (*it)->wide, cap_, routines_) != BodySlots::Result::Taken)
                    continue;
                best = it;
                fewest = held;
            }
            if (best == waiting_.end()) return;
            Place* p = *best;
            try {
                slots_.Take(p->key, p->wide, cap_, routines_);
            } catch (const std::bad_alloc&) {  // the next place that frees tries again
                return;
            }
            inside_.splice(inside_.end(), waiting_, best);
            p->gate = this;
            WakeConditionVariable(&p->go);
        }
    }

    const unsigned routines_, cap_;
    SRWLOCK lock_ = SRWLOCK_INIT;  // guards everything below, and Place::gate
    BodySlots slots_;
    std::list<Place*> inside_, waiting_;  // waiting_: oldest first
    uint64_t reachedLeft_ = 0;            // places given back by calls that had reached AppSec
    uint64_t abandoned_ = 0;
};

// Event 1006: the first kAny of a minute, then only the first of each client and path (host and path), up to kAny
// paths of one client and kTotal in all, so harmless long bodies cannot hide another client's or another path's.
// shortcut: a client that uses kAny paths first still hides its next one, body_limit_action block refuses it.
class BodyLimitLog {
public:
    static constexpr int64_t kWindowMs = 60000;
    static constexpr unsigned kAny = 10, kTotal = 100;

    bool ShouldLog(const std::string& client, const std::string& path, int64_t now, long* suppressed) {
        *suppressed = 0;
        if (now - start_ >= kWindowMs) {
            start_ = now;
            logged_ = 0;
            paths_.clear();
        }
        if (logged_ >= kTotal || (logged_ >= kAny && (paths_[client].size() >= kAny || paths_[client].count(path)))) {
            ++suppressed_;
            return false;
        }
        paths_[client].insert(path);  // at most kTotal
        ++logged_;
        *suppressed = suppressed_;
        suppressed_ = 0;
        return true;
    }

private:
    std::unordered_map<std::string, std::unordered_set<std::string>> paths_;  // by client
    int64_t start_ = 0;
    unsigned logged_ = 0;
    long suppressed_ = 0;
};

}  // namespace csb
