// The parts of module.cpp that need no IIS, so tests/test_appsec.cpp can drive them with its own clock.
// The classes do no locking, AppsecGate aside: module.cpp holds a lock around every call.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <list>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <tuple>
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

inline std::string Utf8(const wchar_t* w, int chars) {
    if (chars <= 0) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, chars, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, w, chars, &out[0], n, nullptr, nullptr) != n) return std::string();
    return out;
}

// The bytes of a cooked query string. http.sys widens each raw byte of the client's query (sent) to one character, and a
// rewrite may keep all of it or a part: characters 80 to FF that are in `sent` as bytes become those again. The rest is
// UTF-8.
inline std::string QueryBytes(std::wstring_view cooked, std::string_view sent) {
    auto high = [](wchar_t c) { return c >= 0x80 && c <= 0xFF; };
    std::string out;
    size_t at = 0;  // in sent, after the last part found: a kept query is in order, so the search stays linear
    for (size_t i = 0, end = 0; i < cooked.size(); i = end) {
        while (end < cooked.size() && high(cooked[end]) == high(cooked[i])) ++end;
        if (high(cooked[i])) {
            std::string bytes;
            for (size_t k = i; k < end; ++k) bytes += static_cast<char>(cooked[k]);
            size_t hit = sent.find(bytes, at);
            if (hit == std::string_view::npos) hit = sent.find(bytes);
            if (hit != std::string_view::npos) {
                out += bytes;
                at = hit + bytes.size();
                continue;
            }
        }
        out += Utf8(cooked.data() + i, static_cast<int>(end - i));
    }
    return out;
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
    static constexpr DWORD kStart = 16 * 1024;   // the smallest first buffer of a longer body
    static constexpr ULONGLONG kMaxMs = 10000;   // wall-clock budget for reading one body
    static constexpr ULONGLONG kStallMs = 1000;  // no progress for this long: stalled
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
    DWORD counted = 0;               // len at movedAt
    std::atomic<ULONGLONG> movedAt;  // the last progress; BodyReads reads it from any thread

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
          cap(known ? (std::min)(static_cast<unsigned long>(maxBody), length) : maxBody + 1), movedAt(now),
          deadline(now + kMaxMs) {}

    bool Done() const { return ended || failure || stopped != Stop::None || len >= cap; }

    // The buffer starts small and doubles as bytes arrive, so a request that claims (Content-Length) or may send a
    // large body but sends nothing does not cost max_body_bytes. It never moves while a read is pending.
    // The sizes are cap halved again and again, so while it grows both buffers take at most 1.5 * cap (see Budget).
    DWORD NextSize() const {
        DWORD n = cap;
        while (n / 2 > size && n / 2 >= kStart) n /= 2;
        return n;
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

    // Called after every read. Less than a sixteenth of the buffer in kStallMs is no progress: a full-size body would miss
    // its deadline at that pace, and a byte now and then must not protect a large buffer from Evict.
    void Progress(ULONGLONG now) {
        if (len - counted <= size / 16) return;
        counted = len;
        movedAt = now;
    }
    bool Stalled(ULONGLONG now) const { return now > movedAt + kStallMs; }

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
// requests (appConcurrentRequestLimit, 5000 by default), so both are limited, by ending other reads (Evict): a newcomer is
// never refused.
// shortcut: over kMaxReads clients stalling at once can end an honest slow upload, limit them in front of IIS if it happens.
class BodyReads {
public:
    static constexpr size_t kMaxReads = 1000;
    static constexpr size_t kMinBudget = 64 * 1024 * 1024;  // one body of 16 MiB, the largest, needs 24
    static constexpr unsigned kMinBodies = 32;              // the default of max_concurrent_bodies

    // The bytes of all buffers: enough for `bodies` clients that upload `largest` bytes (the largest max_body_bytes) at
    // once, all growing, but at most a quarter of the memory this process can have (bytes).
    static size_t Budget(unsigned largest, unsigned bodies, uint64_t memory) {
        const uint64_t one = (uint64_t{largest} + 1) * 3 / 2 + 1;
        return static_cast<size_t>((std::max)(uint64_t{kMinBudget}, (std::min)(one * (std::max)(bodies, kMinBodies), memory / 4)));
    }
    void SetBudget(size_t bytes) { budget_ = bytes; }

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
    // Too many reads: the oldest of the client with the most. Too many bytes: the same, but a stalled read goes before one
    // that makes progress, or a few clients that stall with a little less each could end an honest upload. Three exceptions:
    // - A read with less than its part of the budget: kMaxReads of them fit, so a visitor's short pause is not the cause.
    // - A client with at most an eighth of the budget: a few others, each under half, could end its uploads whenever they
    //   pause. By share those others go first; to have less each, an attacker needs seven addresses or more.
    // - A client with over half of all bytes comes first: it could open new reads faster than they count as stalled.
    std::shared_ptr<BodyRead> Evict(ULONGLONG now) {
        const bool many = reads_ > kMaxReads;
        if (!many && bytes_ <= budget_) return nullptr;
        std::shared_ptr<BodyRead> victim;
        std::tuple<bool, bool, size_t, bool> most;
        for (const auto& r : list_) {
            if (!r->holder || (!many && !r->held)) continue;
            const bool stalled = r->Stalled(now);
            const auto rank = many ? std::make_tuple(false, false, r->holder->reads, stalled)
                                   : std::make_tuple(r->holder->bytes > budget_ / 2,
                                                     stalled && r->held > budget_ / kMaxReads && r->holder->bytes > budget_ / 8,
                                                     r->holder->bytes, stalled);
            if (victim && rank <= most) continue;
            victim = r;
            most = rank;
        }
        if (victim) Uncount(*victim);
        return victim;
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
    size_t reads_ = 0, bytes_ = 0, budget_ = kMinBudget;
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

// URL Rewrite adds X-Original-URL to every request it rewrites, and a rule on its presence (CVE-2018-14773) would refuse
// them all. One the client sent is in the first look.
inline Headers WithoutOriginalUrl(Headers h) {
    h.erase(std::remove_if(h.begin(), h.end(), [](const auto& x) { return _stricmp(x.first.c_str(), "X-Original-URL") == 0; }), h.end());
    return h;
}

// The body slots: `total` at once, at most `cap` for one client (key). Once half of them are taken, at most 2 * cap
// but not over half of the slots (or cap, if that is more) for an IPv6 /48 (wide; equal to key for IPv4): one host may
// hold a whole /48, or many customers share it. As slots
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
        const int64_t wideCap = (std::min)(2 * int64_t{cap}, int64_t{(std::max)(cap, total / 2)});
        if (!Fits(Held(key), cap, total) || (wide != key && scarce && !Fits(Held(wide), wideCap, total)))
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
// The others wait here, inside their own deadline, at most kMaxWaiting of one client. A free place goes to the client that holds the fewest, then to the
// one that waited longest.
// shortcut: about routines/2 clients sending slow requests at once can still fill it, and every worker process has its
// own, limit those in front of IIS if it happens.
class AppsecGate {
public:
    enum class Result { Entered, Late, Unreachable };

    // Each waiting call holds an IIS thread, so without a limit one client's cheap requests could hold them all.
    static constexpr ptrdiff_t kMaxWaiting = 64;  // of an IPv4 address or IPv6 /48

    AppsecGate(unsigned routines, unsigned cap) : routines_(routines), cap_(cap) {}

    // The most places of one client: a quarter, or with AppSec on this machine half as many as it has CPUs (cpus, 0 for
    // another machine), within half of the places. A slow call keeps a CPU busy, and near 100% CPU IIS adds no threads
    // to its pool: the few it has then all wait for AppSec, and every other request waits for one of them (measured).
    static unsigned Cap(unsigned routines, unsigned cpus) {
        return (std::max)(1u, cpus ? (std::min)(cpus, routines) / 2 : routines / 4);
    }

    // Late: no place by the deadline, or too many calls of the client wait already. Unreachable: neither, but no call reached AppSec meanwhile, or Abandon was called.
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
        } else if (std::count_if(waiting_.begin(), waiting_.end(), [&](const Place* w) { return w->wide == wide; }) >= kMaxWaiting) {
            return Result::Late;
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
