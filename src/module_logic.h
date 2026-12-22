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
