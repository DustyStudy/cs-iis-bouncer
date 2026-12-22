// The parts of module.cpp that need no IIS, so tests/test_appsec.cpp can drive them with its own clock.
// The classes do no locking: module.cpp holds a lock around every call.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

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

// The body slots: `total` at once, at most `cap` for one client (key) and 2 * cap for an IPv6 /48 (wide; equal to
// key for IPv4). As slots run out a client's share shrinks with them, so a few clients at their cap cannot hold
// every slot; one that holds none may take any free slot, and one alone always reaches its cap.
class BodySlots {
public:
    enum class Result { Taken, ClientFull, Full };

    Result Take(const std::string& key, const std::string& wide, unsigned cap, unsigned total) {
        unsigned& own = counts_[key];  // may throw; nothing is counted then
        unsigned* group = wide == key ? nullptr : &counts_[wide];
        const bool share = Fits(own, cap, total) && (!group || Fits(*group, 2 * int64_t{cap}, total));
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

// Clients whose requests keep timing out in AppSec. AppSec goes on working on a request the module gave up on, so
// such a client is limited: per kWindowMs, kSeveral calls that are waiting or timed out, plus one for every four
// answered. The rest get the timeout result without a call. The first calls find out when AppSec has recovered, and
// each answer lets more through, so visitors that share an address are served again at once; a window whose calls
// are answered ends the limit. A client that did not time out several times is never limited.
// shortcut: a client's first burst of calls is not bounded, cap its waiting calls when bursts still swamp AppSec.
class SlowClients {
public:
    enum class Outcome { None, Answered, TimedOut };  // Answered: also an error status or a stopped AppSec
    static constexpr int64_t kWindowMs = 2000;
    static constexpr unsigned kSeveral = 5;
    static constexpr size_t kMaxClients = 4096;  // more are not tracked, so not limited

    // False: answer as a timeout without asking AppSec. *counted goes back to Done.
    bool Admit(const std::string& key, int64_t now, bool* counted) {
        *counted = false;
        Purge(now);
        auto it = clients_.find(key);
        if (it == clients_.end()) return true;
        Client& c = it->second;
        Roll(&c, now);
        if (!c.limited) return true;
        if (c.waiting + c.timeouts >= kSeveral + c.answers / 4) return false;
        ++c.waiting;
        *counted = true;
        return true;
    }

    void Done(const std::string& key, int64_t now, bool counted, Outcome outcome) {
        auto it = clients_.find(key);
        if (it == clients_.end()) {
            if (outcome != Outcome::TimedOut) return;
            Purge(now);
            if (clients_.size() >= kMaxClients) return;
            it = clients_.emplace(key, Client{}).first;
            it->second.start = now;
        }
        Client& c = it->second;
        Roll(&c, now);
        if (counted && c.waiting) --c.waiting;
        if (c.limited && !counted) return;  // a call from before the limit says nothing about AppSec now
        if (outcome == Outcome::Answered) ++c.answers;
        if (outcome != Outcome::TimedOut) return;
        ++c.timeouts;
        if (!c.limited && c.timeouts >= kSeveral && c.timeouts > c.answers / 4) {
            c.limited = true;
            Restart(&c, now);  // kSeveral calls may test at once whether AppSec has recovered
        }
    }

    size_t Clients() const { return clients_.size(); }

private:
    struct Client {
        int64_t start = 0;  // of the current window
        unsigned timeouts = 0, answers = 0;
        unsigned waiting = 0;  // calls admitted while limited and not done
        bool limited = false;
    };
    static void Restart(Client* c, int64_t now) {
        c->start = now;
        c->timeouts = c->answers = 0;
    }
    static void Roll(Client* c, int64_t now) {
        if (now - c->start < kWindowMs) return;
        if ((c->answers && c->timeouts <= c->answers / 4) || Idle(*c, now)) c->limited = false;
        Restart(c, now);
    }
    static bool Idle(const Client& c, int64_t now) { return !c.waiting && now - c.start >= 2 * kWindowMs; }
    void Purge(int64_t now) {
        if (now - purged_ < kWindowMs) return;  // one pass over at most kMaxClients per window
        purged_ = now;
        for (auto it = clients_.begin(); it != clients_.end();) it = Idle(it->second, now) ? clients_.erase(it) : ++it;
    }

    std::unordered_map<std::string, Client> clients_;
    int64_t purged_ = 0;
};

// Event 1006: the first kAny of a minute, then only the first of each client, up to kTotal, so one client's
// harmless long bodies cannot hide another client's.
class BodyLimitLog {
public:
    static constexpr int64_t kWindowMs = 60000;
    static constexpr unsigned kAny = 10, kTotal = 100;

    bool ShouldLog(const std::string& key, int64_t now, long* suppressed) {
        *suppressed = 0;
        if (now - start_ >= kWindowMs) {
            start_ = now;
            logged_ = 0;
            clients_.clear();
        }
        if (logged_ >= kAny && (logged_ >= kTotal || clients_.count(key))) {
            ++suppressed_;
            return false;
        }
        clients_.insert(key);  // at most kTotal
        ++logged_;
        *suppressed = suppressed_;
        suppressed_ = 0;
        return true;
    }

private:
    std::unordered_set<std::string> clients_;
    int64_t start_ = 0;
    unsigned logged_ = 0;
    long suppressed_ = 0;
};

}  // namespace csb
