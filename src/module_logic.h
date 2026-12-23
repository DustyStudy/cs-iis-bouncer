// The parts of module.cpp that need no IIS, so tests/test_appsec.cpp can drive them with its own clock.
// The classes do no locking: module.cpp holds a lock around every call.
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

#include "logic.h"

class IHttpContext;

namespace csb {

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

// The body slots: `total` at once, at most `cap` for one client (key). Once half of them are taken, at most 2 * cap
// for an IPv6 /48 (wide; equal to key for IPv4): one host may hold a whole /48, or many customers share it. As slots
// run out a client's share shrinks with them, so a few clients at their cap cannot hold every slot; one that holds
// none may take any free slot, and one alone always reaches its cap.
class BodySlots {
public:
    enum class Result { Taken, ClientFull, Full };

    Result Take(const std::string& key, const std::string& wide, unsigned cap, unsigned total) {
        unsigned& own = counts_[key];  // may throw; nothing is counted then
        unsigned* group = wide == key ? nullptr : &counts_[wide];
        const bool scarce = (int64_t{total} - used_) * 2 <= total;
        const bool share = Fits(own, cap, total) && (!group || !scarce || Fits(*group, 2 * int64_t{cap}, total));
        if (share && used_ < total) {
            ++own;
            if (group) ++*group;
            ++used_;
            return Result::Taken;
        }
        if (group && !*group) counts_.erase(wide);
        if (!own) counts_.erase(key);
        return share ? Result::Full : Result::ClientFull;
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
