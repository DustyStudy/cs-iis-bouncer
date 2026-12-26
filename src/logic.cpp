#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>  // and windows.h: MultiByteToWideChar, LCMapStringEx
#include <ws2tcpip.h>  // inet_pton, inet_ntop
#pragma comment(lib, "ws2_32.lib")

#include "logic.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <map>
#include <random>
#include <set>
#include <sstream>

namespace csb {
namespace {

// Defined with the other argument helpers below.
std::string QueryCopy(std::string_view raw, const Headers& headers, unsigned script, std::vector<Reading>* rest,
                      size_t* jarBytes, bool* spent);
std::string GoLower(std::string_view s);
std::string OrdinalUpper(std::string_view s);
bool UnicodeWs(std::string_view s);

std::string Trim(const std::string& s) {
    const char* ws = " \t\r\n";
    size_t b = s.find_first_not_of(ws);
    if (b == std::string::npos) return "";
    return s.substr(b, s.find_last_not_of(ws) - b + 1);
}

std::string Lower(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

bool StartsWithI(const std::string& s, const char* prefix) {
    std::string p(prefix);
    return s.size() >= p.size() && Lower(s.substr(0, p.size())) == p;
}

bool EndsWith(const std::string& s, std::string_view end) {
    return s.size() >= end.size() && s.compare(s.size() - end.size(), end.size(), end) == 0;
}

bool ParseBool(const std::string& v, bool* out) {
    std::string l = Lower(v);
    if (l == "true" || l == "yes" || l == "1") { *out = true; return true; }
    if (l == "false" || l == "no" || l == "0") { *out = false; return true; }
    return false;
}

bool ParseUInt(const std::string& v, unsigned lo, unsigned hi, unsigned* out) {
    if (v.empty() || v.find_first_not_of("0123456789") != std::string::npos || v.size() > 9) return false;
    unsigned long n = std::strtoul(v.c_str(), nullptr, 10);
    if (n < lo || n > hi) return false;
    *out = static_cast<unsigned>(n);
    return true;
}

// C0 controls except tab, and DEL: they can end a header line, and Go's net/http (AppSec) rejects them.
bool IsCtl(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return (u < 0x20 && c != '\t') || u == 0x7F;
}

bool HasCtl(const std::string& s) {
    for (char c : s)
        if (IsCtl(c)) return true;
    return false;
}

// Values go into an HTTP header block: a space for each control byte (dropped, "union\vselect" would reach AppSec as
// one word), and send bytes >= 0x80 as %XX so the
// block is 7-bit ASCII (WinHTTP narrows it through the ANSI code page and fails the whole request
// on a char that code page cannot hold, which a client could use to skip inspection).
std::string HeaderValue(const std::string& s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (char c : s) {
        unsigned char u = static_cast<unsigned char>(c);
        if (IsCtl(c)) {
            out += ' ';
        } else if (u >= 0x80) {
            out += '%';
            out += hex[u >> 4];
            out += hex[u & 0x0F];
        } else {
            out += c;
        }
    }
    return out;
}

int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool IsAlnum(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); }

bool IsTokenChar(char c) {
    return IsAlnum(c) || std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos;
}

// True when every item of a hop-by-hop header's value is one that clients and proxies send.
bool OrdinaryHopValue(const std::string& v) {
    static const char* const kUsual[] = {"keep-alive", "close", "upgrade", "websocket", "h2c", "http2-settings", "te",
                                         "trailers", "gzip", "deflate", "chunked", "100-continue"};
    for (size_t b = 0; b <= v.size();) {
        size_t e = std::min(v.find(',', b), v.size());
        std::string item = Lower(Trim(v.substr(b, e - b)));
        b = e + 1;
        if (!item.empty() && std::find(std::begin(kUsual), std::end(kUsual), item) == std::end(kUsual)) return false;
    }
    return true;
}

// RFC 7230 token (tchar): what a header field name may contain.
bool IsToken(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s)
        if (!IsTokenChar(c)) return false;
    return true;
}

// CrowdSec's base-config turns on AppSec's JSON and XML body parsers with case-sensitive "^application/json",
// "^application/xml" and "^text/xml"; any other media type leaves json.* and XML fields empty. ASP.NET reads
// JSON from application/json, text/json and */*+json and XML from application/xml, text/xml and */*+xml, in
// any case and with whitespace around '/'. ASP.NET Core MVC's MediaType reads only the first type and subtype
// tokens and ignores what follows ("text/json, x" and "text/json (c)" are JSON to it), and the suffix after the
// last '+' wins ("application/xml+json" is JSON). The media type ASP.NET sees goes to AppSec as
// application/json or application/xml (the rest kept), so AppSec parses the body as the application does.
// Classic ASP.NET MVC's JsonValueProviderFactory reads JSON from any Content-Type starting with
// "application/json" in any case ("Application/JSONx"): that prefix goes to AppSec in lower case.
// WCF webHttp reads text/html as XML (TextMessageEncoder, MessageVersion.None). ASP.NET Core and Web API 2
// read "application / x-www-form-urlencoded" as a form (MediaTypeHeaderValue skips the spaces), where
// AppSec would see a raw body: it goes out as application/x-www-form-urlencoded.
std::string AppsecContentType(const std::string& ct) {
    auto skip = [&ct](size_t i, bool token) {
        while (i < ct.size() && (token ? IsTokenChar(ct[i]) : ct[i] == ' ' || ct[i] == '\t')) ++i;
        return i;
    };
    size_t tb = skip(0, false), te = skip(tb, true), slash = skip(te, false);
    if (te == tb || slash == ct.size() || ct[slash] != '/') return ct;
    size_t sb = skip(slash + 1, false), se = skip(sb, true);
    if (se == sb) return ct;
    std::string type = Lower(ct.substr(tb, te - tb)), sub = Lower(ct.substr(sb, se - sb));
    auto suffix = [&sub](const std::string& s) { return sub.size() >= s.size() && sub.compare(sub.size() - s.size(), s.size(), s) == 0; };
    bool plain = type == "application" || type == "text";
    const char* canon = (plain && sub == "json") || suffix("+json") ? "application/json"
                        : (plain && sub == "xml") || suffix("+xml") || (type == "text" && sub == "html")
                            ? "application/xml"
                        : type == "application" && sub == "x-www-form-urlencoded" ? "application/x-www-form-urlencoded"
                                                                                  : nullptr;
    if (canon) return canon + ct.substr(se);
    if (StartsWithI(ct.substr(tb), "application/json")) return "application/json" + ct.substr(tb + 16);
    return ct;
}

bool ParseFailureAction(const std::string& v, bool* blocks) {
    std::string l = Lower(v);
    if (l != "passthrough" && l != "ban") return false;
    *blocks = l == "ban";
    return true;
}

bool ParseBodyLimit(const std::string& v, BodyLimit* out) {
    std::string l = Lower(v);
    if (l == "pass") *out = BodyLimit::Pass;
    else if (l == "log") *out = BodyLimit::Log;
    else if (l == "block") *out = BodyLimit::Block;
    else return false;
    return true;
}

// The trimmed, non-empty items of a list.
std::vector<std::string> SplitList(const std::string& s, char sep) {
    std::vector<std::string> out;
    for (size_t b = 0; b <= s.size();) {
        size_t e = std::min(s.find(sep, b), s.size());
        std::string item = Trim(s.substr(b, e - b));
        if (!item.empty()) out.push_back(item);
        b = e + 1;
    }
    return out;
}

bool ParseCidr(const std::string& s, Cidr* out) {
    size_t slash = s.find('/');
    std::string ip = s.substr(0, slash);
    bool v6 = ip.find(':') != std::string::npos;
    if (ip.find('[') != std::string::npos || std::count(ip.begin(), ip.end(), ':') == 1) return false;  // no port here
    if (!ParseIp(ip, out->addr)) return false;
    unsigned max = v6 ? 128 : 32, bits = max;
    if (slash != std::string::npos && !ParseUInt(s.substr(slash + 1), 0, max, &bits)) return false;
    out->bits = v6 ? bits : bits + 96;
    return true;
}

// "site=Default Web Site; path=/api; log_only=true": at least one of site and path, and one setting.
bool ParseOverride(const std::string& s, Override* out) {
    static const struct { const char* name; unsigned bit; } kChecks[] = {
        {"charset", kCheckCharset}, {"multipart", kCheckMultipart}, {"encoding", kCheckEncoding},
        {"body_type", kCheckBodyType}, {"structured", kCheckStructured}, {"form_copy", kCheckFormCopy},
        {"header", kCheckHeader}};
    Override o;
    std::set<std::string> seen;
    for (const std::string& item : SplitList(s, ';')) {
        size_t eq = item.find('=');
        if (eq == std::string::npos) return false;
        std::string k = Lower(Trim(item.substr(0, eq))), v = Trim(item.substr(eq + 1));
        if (!seen.insert(k).second) return false;  // "site=A; site=B" would silently cover only B
        if (k == "site") {
            if (v.empty()) return false;
            o.site = OrdinalUpper(v);
        } else if (k == "path") {
            if (v.empty() || v[0] != '/') return false;
            while (v.size() > 1 && v.back() == '/') v.pop_back();
            o.path = OrdinalUpper(v);
        } else if (k == "off") {
            if (!ParseBool(v, &o.set.off)) return false;
            o.has_off = true;
        } else if (k == "log_only") {
            if (!ParseBool(v, &o.set.log_only)) return false;
            o.has_log_only = true;
        } else if (k == "appsec_failure_action") {
            if (!ParseFailureAction(v, &o.set.failure_blocks)) return false;
            o.has_failure = true;
        } else if (k == "max_body_bytes") {
            if (!ParseUInt(v, 0, 16 * 1024 * 1024, &o.set.max_body_bytes)) return false;
            o.has_max_body = true;
        } else if (k == "body_limit_action") {
            if (!ParseBodyLimit(v, &o.set.body_limit)) return false;
            o.has_body_limit = true;
        } else if (k == "allow") {
            for (const std::string& name : SplitList(v, ',')) {
                unsigned bit = 0;
                for (const auto& c : kChecks)
                    if (Lower(name) == c.name) bit = c.bit;
                if (!bit) return false;
                o.set.allow |= bit;
            }
            if (!o.set.allow) return false;
        } else {
            return false;
        }
    }
    if ((o.site.empty() && o.path.empty()) ||
        !(o.has_off || o.has_log_only || o.has_failure || o.has_max_body || o.has_body_limit || o.set.allow))
        return false;
    *out = o;
    return true;
}

}  // namespace

Config ParseConfig(const std::string& textIn, std::vector<std::string>* errors) {
    Config c;
    std::string text = textIn;
    if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) text.erase(0, 3);
    // A lone CR ends a line too, as in install.ps1's ReadAllLines; otherwise the two would disagree.
    for (size_t i = 0; i < text.size(); ++i)
        if (text[i] == '\r' && (i + 1 == text.size() || text[i + 1] != '\n')) text[i] = '\n';
    std::istringstream in(text);
    std::string line;
    int n = 0;
    std::set<std::string> seen;
    bool bad = false;
    auto err = [&](const std::string& m) {
        bad = true;
        if (errors) errors->push_back("line " + std::to_string(n) + ": " + m);
    };
    while (std::getline(in, line)) {
        ++n;
        bad = false;
        line = Trim(line);
        if (line.empty() || line[0] == '#') continue;
        size_t colon = line.find(':');
        if (colon == std::string::npos) { err("expected 'key: value'"); continue; }
        std::string key = Lower(Trim(line.substr(0, colon)));
        std::string val = Trim(line.substr(colon + 1));
        if (!val.empty() && (val[0] == '"' || val[0] == '\'')) {
            // Quoted, with YAML's '' (single) and \" or \\ (double) escapes; only whitespace and a '#'
            // comment may follow the closing quote. Other backslash escapes are kept as written.
            char q = val[0];
            std::string out;
            size_t i = 1;
            bool closed = false;
            for (; i < val.size(); ++i) {
                char ch = val[i];
                if (q == '\'' && ch == '\'' && i + 1 < val.size() && val[i + 1] == '\'') {
                    out += ch;
                    ++i;
                } else if (q == '"' && ch == '\\' && i + 1 < val.size() && (val[i + 1] == '"' || val[i + 1] == '\\')) {
                    out += val[++i];
                } else if (ch == q) {
                    closed = true;
                    break;
                } else {
                    out += ch;
                }
            }
            std::string rest = closed ? Trim(val.substr(i + 1)) : "x";
            if (!rest.empty() && rest[0] != '#') {
                err("bad quoting for '" + key + "'");
                continue;
            }
            val = out;
        } else {
            // A comment starts at a '#' that begins the value or follows a space or tab.
            size_t hash = val.find('#');
            while (hash != std::string::npos && hash > 0 && val[hash - 1] != ' ' && val[hash - 1] != '\t')
                hash = val.find('#', hash + 1);
            if (hash != std::string::npos) val = Trim(val.substr(0, hash));
        }

        if (key == "appsec_url") {
            if (StartsWithI(val, "http://") || StartsWithI(val, "https://")) c.appsec_url = val;
            else err("appsec_url must start with http:// or https://");
        } else if (key == "api_key") {
            if (HasCtl(val)) err("api_key contains control characters");
            else c.api_key = val;
        } else if (key == "appsec_timeout_ms") {
            if (!ParseUInt(val, 10, 60000, &c.appsec_timeout_ms)) err("appsec_timeout_ms must be 10-60000");
        } else if (key == "appsec_routines") {
            if (!ParseUInt(val, 0, 1024, &c.appsec_routines)) err("appsec_routines must be 0-1024");
        } else if (key == "appsec_failure_action") {
            if (!ParseFailureAction(val, &c.failure_blocks)) err("appsec_failure_action must be passthrough or ban");
        } else if (key == "log_only") {
            if (!ParseBool(val, &c.log_only)) err("log_only must be true or false");
        } else if (key == "max_body_bytes") {
            if (!ParseUInt(val, 0, 16 * 1024 * 1024, &c.max_body_bytes)) err("max_body_bytes must be 0-16777216");
        } else if (key == "body_limit_action") {
            if (!ParseBodyLimit(val, &c.body_limit)) err("body_limit_action must be pass, log or block");
        } else if (key == "log_query") {
            std::string l = Lower(val);
            if (l == "full") c.log_query = LogQuery::Full;
            else if (l == "names") c.log_query = LogQuery::Names;
            else if (l == "none") c.log_query = LogQuery::None;
            else err("log_query must be full, names or none");
        } else if (key == "trusted_proxies") {
            // All or nothing: with one entry dropped, that proxy's clients would share its address.
            std::vector<Cidr> list;
            bool ok = true;
            for (const std::string& item : SplitList(val, ',')) {
                Cidr r;
                if (!ParseCidr(item, &r)) ok = false;
                else list.push_back(r);
            }
            if (ok) c.trusted_proxies = list;
            else err("trusted_proxies must be a comma-separated list of IP addresses or CIDR ranges");
        } else if (key == "client_ip_header") {
            if (IsToken(val)) c.client_ip_header = val;
            else err("client_ip_header must be a header name");
        } else if (key == "max_concurrent_bodies") {
            if (!ParseUInt(val, 1, 1000, &c.max_concurrent_bodies)) err("max_concurrent_bodies must be 1-1000");
        } else if (key == "max_concurrent_bodies_per_client") {
            if (!ParseUInt(val, 1, 1000, &c.max_concurrent_bodies_per_client))
                err("max_concurrent_bodies_per_client must be 1-1000");
        } else if (key == "override") {
            Override o;
            if (ParseOverride(val, &o)) c.overrides.push_back(o);
            else err("override must be 'site=...; path=/...; setting=value' with at least a site or path and one setting");
        } else {
            err("unknown key '" + key + "'");
        }
        if (!bad && key != "override" && !seen.insert(key).second) err("'" + key + "' is set twice; the last valid line counts");
    }
    return c;
}

// The path without its cookieless groups, "/(" letter(value)... ")": "/a/(S(x))/b" is "/a/b", and "/upl/(S(x))oad"
// "/upload", as System.Web's RemoveAppPathModifier reads them (without the 2023 updates also inside a name).
static std::string WithoutCookieless(const std::string& path) {
    std::string out;
    for (size_t i = 0; i < path.size();) {
        size_t j = i + 2;  // past the "/(", then past each letter(value)
        for (size_t e; path.compare(i, 2, "/(") == 0 && j + 1 < path.size() && path[j + 1] == '('; j = e + 1) {
            e = path.find_first_of("()/", j + 2);
            if (e == std::string::npos || path[e] != ')' || !((path[j] | 0x20) >= 'a' && (path[j] | 0x20) <= 'z')) break;
        }
        if (j > i + 2 && j < path.size() && path[j] == ')') i = j + 1;
        else out += path[i++];
    }
    return out;
}

// The path without empty segments and cookieless ones ("/(S(x))/a"): System.Web serves "//admin/x" and
// "/(S(x))/admin/x" as "/admin/x".
static std::string PlainPath(const std::string& cooked) {
    const std::string path = WithoutCookieless(cooked);
    std::string out;
    for (size_t b = 0; b < path.size();) {
        size_t e = std::min(path.find('/', b), path.size());
        std::string seg = path.substr(b, e - b);
        if (!seg.empty() && !(seg.front() == '(' && seg.back() == ')')) out += "/" + seg;
        b = e + 1;
    }
    return out.empty() ? "/" : out;
}

Policy PolicyFor(const Config& c, const std::string& site, const std::string& cookedPath, bool pathAmbiguous,
                 const std::vector<std::string>& readings) {
    const std::string s = OrdinalUpper(site), cooked = OrdinalUpper(cookedPath);
    auto resolve = [&](auto pathMatches) {
        Policy p = c;
        for (const Override& o : c.overrides) {
            if (!o.site.empty() && o.site != s) continue;
            if (!o.path.empty() && !pathMatches(o)) continue;
            if (o.has_off) p.off = o.set.off;
            if (o.has_failure) p.failure_blocks = o.set.failure_blocks;
            if (o.has_log_only) p.log_only = o.set.log_only;
            if (o.has_max_body) p.max_body_bytes = o.set.max_body_bytes;
            if (o.has_body_limit) p.body_limit = o.set.body_limit;
            p.allow |= o.set.allow;
        }
        return p;
    };
    auto under = [](const std::string& path) {
        return [&path](const Override& o) {
            return path.compare(0, o.path.size(), o.path) == 0 &&
                   (o.path == "/" || path.size() == o.path.size() || path[o.path.size()] == '/');
        };
    };
    Policy p = resolve(under(cooked));
    auto stricter = [&p](const Policy& q) {
        p.off = p.off && q.off;
        p.failure_blocks = p.failure_blocks || q.failure_blocks;
        p.log_only = p.log_only && q.log_only;
        p.max_body_bytes = std::max(p.max_body_bytes, q.max_body_bytes);
        p.body_limit = std::max(p.body_limit, q.body_limit);
        p.allow &= q.allow;
    };
    auto alsoAs = [&](const std::string& path) {
        const std::string plain = PlainPath(path);
        if (path != cooked) stricter(resolve(under(path)));
        if (plain != path) stricter(resolve(under(plain)));
    };
    alsoAs(cooked);
    for (const std::string& r : readings) alsoAs(OrdinalUpper(r));
    if (pathAmbiguous) {
        // ASP.NET Core routes "/admin/x\..\..\public" (cooked: /public) under /admin: any path override may be meant.
        stricter(resolve([](const Override&) { return false; }));
        for (const Override& o : c.overrides) {  // one pass: a client can send such paths at will
            if (o.path.empty() || (!o.site.empty() && o.site != s)) continue;
            if (o.has_off) p.off = p.off && o.set.off;
            if (o.has_failure) p.failure_blocks = p.failure_blocks || o.set.failure_blocks;
            if (o.has_log_only) p.log_only = p.log_only && o.set.log_only;
            if (o.has_max_body) p.max_body_bytes = std::max(p.max_body_bytes, o.set.max_body_bytes);
            if (o.has_body_limit) p.body_limit = std::max(p.body_limit, o.set.body_limit);
        }
    }
    return p;
}

bool ParseIp(std::string_view t, unsigned char addr[16]) {
    if (!t.empty() && t[0] == '[') {  // [v6] or [v6]:port
        size_t close = t.find(']');
        if (close == std::string_view::npos) return false;
        std::string_view rest = t.substr(close + 1);
        if (!rest.empty() && (rest.size() < 2 || rest[0] != ':' || rest.find_first_not_of("0123456789", 1) != std::string_view::npos))
            return false;
        t = t.substr(1, close - 1);
        if (t.find(':') == std::string_view::npos) return false;
    } else if (std::count(t.begin(), t.end(), ':') == 1) {  // v4:port
        size_t colon = t.find(':');
        if (colon + 1 == t.size() || t.find_first_not_of("0123456789", colon + 1) != std::string_view::npos) return false;
        t = t.substr(0, colon);
    }
    if (t.empty() || t.size() > 45 || t.find('\0') != std::string_view::npos) return false;
    const std::string s(t);
    if (s.find(':') != std::string::npos) return inet_pton(AF_INET6, s.c_str(), addr) == 1;
    memset(addr, 0, 10);
    addr[10] = addr[11] = 0xFF;
    return inet_pton(AF_INET, s.c_str(), addr + 12) == 1;
}

bool IsLoopbackHost(const std::string& host) {
    static const unsigned char v6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const unsigned char v4[13] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127};
    unsigned char a[16];
    return Lower(host) == "localhost" || (ParseIp(host, a) && (memcmp(a, v6, 16) == 0 || memcmp(a, v4, 13) == 0));
}

std::string ClientIp(const std::string& peer, const Config& c, const Headers& headers) {
    unsigned char a[16];
    auto trusted = [&c](const unsigned char* ip) {
        for (const Cidr& r : c.trusted_proxies) {
            unsigned full = r.bits / 8, rest = r.bits % 8;
            if (memcmp(ip, r.addr, full) == 0 &&
                (rest == 0 || ((ip[full] ^ r.addr[full]) & (0xFF00 >> rest) & 0xFF) == 0))
                return true;
        }
        return false;
    };
    if (c.trusted_proxies.empty() || !ParseIp(peer, a) || !trusted(a)) return peer;
    std::string list;  // several header lines are one list, in order (RFC 9110 5.3)
    const std::string name = Lower(c.client_ip_header);
    for (const auto& h : headers)
        if (Lower(h.first) == name) list += (list.empty() ? "" : ",") + h.second;
    std::string ip = peer;
    for (size_t end = list.size(); !list.empty();) {
        size_t comma = end ? list.rfind(',', end - 1) : std::string::npos;
        size_t b = comma == std::string::npos ? 0 : comma + 1;
        if (!ParseIp(Trim(list.substr(b, end - b)), a)) break;
        char buf[INET6_ADDRSTRLEN] = {};
        static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (memcmp(a, mapped, 12) == 0) inet_ntop(AF_INET, a + 12, buf, sizeof(buf));
        else inet_ntop(AF_INET6, a, buf, sizeof(buf));
        ip = buf;
        if (b == 0 || !trusted(a)) break;
        end = comma;
    }
    return ip;
}

std::string LogValue(const std::string& s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out = "\"";
    size_t i = 0;
    for (; i < s.size() && out.size() <= 512; ++i) {  // the escaped length: an event holds about 4000 characters
        unsigned char u = static_cast<unsigned char>(s[i]);
        if (u == '"' || u == '\\') {
            out += '\\';
            out += s[i];
        } else if (u < 0x20 || u >= 0x7F) {  // 0x80-0x9F too: U+0085 is a line break to some log tools
            out += "\\x";
            out += hex[u >> 4];
            out += hex[u & 0x0F];
        } else {
            out += s[i];
        }
    }
    return out + (i < s.size() ? "...\"" : "\"");
}

std::string LogUri(const std::string& uri, LogQuery mode) {
    size_t q = uri.find('?');
    if (mode == LogQuery::Full || q == std::string::npos) return uri;
    std::string out = uri.substr(0, q + 1);
    if (mode == LogQuery::None) return out + "...";
    for (size_t b = q + 1; b <= uri.size();) {
        size_t e = std::min(uri.find('&', b), uri.size());
        std::string_view pair = std::string_view(uri).substr(b, e - b);
        size_t eq = pair.find('=');
        if (b > q + 1) out += '&';
        // Nothing but '=' after the first '=' is base64 padding: the "name" is a bare token.
        if (eq != std::string_view::npos && pair.find_first_not_of('=', eq) != std::string_view::npos) out += pair.substr(0, eq + 1);
        if (e > b) out += "...";
        b = e + 1;
    }
    return out;
}

std::string ToOriginForm(const std::string& raw) {
    if (raw.empty()) return "/";
    if (StartsWithI(raw, "http://") || StartsWithI(raw, "https://")) {
        size_t end = raw.find_first_of("/?#", raw.find("//") + 2);  // end of the authority
        if (end == std::string::npos) return "/";
        return raw[end] == '/' ? raw.substr(end) : "/" + raw.substr(end);
    }
    return raw;
}

std::string BuildAppsecHeaders(const RequestInfo& r, const Headers& original, const std::string& apiKey,
                               const Reading& reading, size_t* cookieBytes) {
    std::string b;
    auto add = [&b](const char* name, const std::string& value) {
        b += name;
        b += ": ";
        b += HeaderValue(value);
        b += "\r\n";
    };
    add("X-Crowdsec-Appsec-Ip", r.ip);
    // Go's url.Parse reads a target starting with "//" as authority form: collapse leading slashes.
    std::string uri = r.uri;
    size_t slashes = uri.find_first_not_of('/');
    if (slashes == std::string::npos) slashes = uri.size();
    if (slashes > 1) uri.erase(0, slashes - 1);
    const size_t q = std::min(uri.find('?'), uri.size());
    std::vector<Reading> rest;  // ExtraReadings has them
    size_t jar = reading.cookies;
    bool spent = false;
    const std::string query = reading.query.empty() ? QueryCopy(std::string_view(uri).substr(std::min(q + 1, uri.size())), original, r.script, &rest, &jar, &spent)
                                                    : reading.query;
    if (cookieBytes) *cookieBytes = jar;
    uri = EscapeStrayPercent(uri.substr(0, q)) + (q < uri.size() || !query.empty() ? "?" : "") + query;
    add("X-Crowdsec-Appsec-Uri", uri);
    add("X-Crowdsec-Appsec-Host", r.host);
    add("X-Crowdsec-Appsec-Verb", r.verb);
    add("X-Crowdsec-Appsec-Api-Key", apiKey);
    add("X-Crowdsec-Appsec-User-Agent", r.user_agent);
    add("X-Crowdsec-Appsec-Http-Version", std::to_string(r.http_version));

    // Host and User-Agent travel in the X-Crowdsec-Appsec-* headers; WinHTTP sets its own
    // Host/Content-Length; hop-by-hop headers must not reach the AppSec connection, but the application reads
    // them, so AppSec gets an unusual value as X-Client-<name>.
    static const char* const skip[] = {"host", "user-agent", "content-length"};
    static const char* const hop[] = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
                                      "expect", "proxy-connection"};
    for (const auto& h : original) {
        std::string name = Lower(h.first);
        if (!IsToken(h.first)) continue;
        if (StartsWithI(name, "x-crowdsec-appsec-")) continue;  // client must not set our verdict inputs
        bool skipped = !reading.type.empty() && name == "content-type";
        for (const char* s : skip) skipped |= (name == s);
        if (skipped) continue;
        if (std::find(std::begin(hop), std::end(hop), name) != std::end(hop)) {
            if (!OrdinaryHopValue(h.second)) b += "X-Client-" + h.first + ": " + HeaderValue(h.second) + "\r\n";
            continue;
        }
        // Never drop a header for its value: IIS and ASP.NET still use it (ASP.NET prefix-matches
        // Content-Type), so AppSec must see it too, with spaces for the control bytes AppSec would reject.
        b += h.first + ": " + HeaderValue(name == "content-type" ? AppsecContentType(h.second) : h.second) + "\r\n";
    }
    if (!reading.type.empty()) add("Content-Type", reading.type);
    return b;
}

namespace {

// Value of the 4 hex digits at s[i], or -1.
long Hex4(std::string_view s, size_t i) {
    if (i + 4 > s.size()) return -1;
    long v = 0;
    for (size_t k = i; k < i + 4; ++k) {
        int d = HexVal(s[k]);
        if (d < 0) return -1;
        v = v * 16 + d;
    }
    return v;
}

// Appends the UTF-8 bytes of code point cp, each as %XX.
void AppendPctUtf8(std::string* out, unsigned long cp) {
    static const char hex[] = "0123456789ABCDEF";
    unsigned char b[4] = {};
    size_t n = 0;
    if (cp < 0x80) {
        b[n++] = static_cast<unsigned char>(cp);
    } else if (cp < 0x800) {
        b[n++] = static_cast<unsigned char>(0xC0 | (cp >> 6));
        b[n++] = static_cast<unsigned char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        b[n++] = static_cast<unsigned char>(0xE0 | (cp >> 12));
        b[n++] = static_cast<unsigned char>(0x80 | ((cp >> 6) & 0x3F));
        b[n++] = static_cast<unsigned char>(0x80 | (cp & 0x3F));
    } else {
        b[n++] = static_cast<unsigned char>(0xF0 | (cp >> 18));
        b[n++] = static_cast<unsigned char>(0x80 | ((cp >> 12) & 0x3F));
        b[n++] = static_cast<unsigned char>(0x80 | ((cp >> 6) & 0x3F));
        b[n++] = static_cast<unsigned char>(0x80 | (cp & 0x3F));
    }
    for (size_t k = 0; k < n; ++k) {
        *out += '%';
        *out += hex[b[k] >> 4];
        *out += hex[b[k] & 0x0F];
    }
}

// The code page asp.dll converts %uXXXX to when the site sets none.
// shortcut: a page can set another (IIS's codePage, @CODEPAGE, Session.CodePage), whose best fit differs; see docs/limits.md.
unsigned AspCodePage() {
    const unsigned acp = GetACP();
    return acp == CP_UTF8 ? 1252 : acp;
}

}  // namespace

std::string EscapeStrayPercent(std::string_view uri, bool escapeHash, unsigned aspCodePage) {
    // Reserve an upper bound (at most 3x) up front: growing by += would hold old and new buffers at once.
    size_t extra = 0;
    for (size_t i = 0; i < uri.size(); ++i) {
        if (uri[i] == '%') extra += i + 1 < uri.size() && uri[i + 1] == 'u' ? 3 : 2;  // %uXXXX: 6 -> 9 bytes
        else if (uri[i] == '#' && escapeHash) extra += 2;
    }
    std::string out;
    out.reserve(uri.size() + extra);
    for (size_t i = 0; i < uri.size(); ++i) {
        char c = uri[i];
        // Skipped here and not before: "%\n41" is "41" to asp.dll, not "A".
        if (aspCodePage && (c == ' ' || (c >= '\t' && c <= '\r'))) continue;
        if (c == '#' && escapeHash) {  // Go would put the rest in Fragment, which AppSec does not inspect
            out += "%23";
            continue;
        }
        if (c != '%' || (i + 2 < uri.size() && HexVal(uri[i + 1]) >= 0 && HexVal(uri[i + 2]) >= 0)) {
            out += c;
            continue;
        }
        // ASP.NET's UrlDecode reads %uXXXX (lowercase u) as a UTF-16 unit: send its UTF-8 bytes.
        long cp = (i + 1 < uri.size() && uri[i + 1] == 'u') ? Hex4(uri, i + 2) : -1;
        size_t used = 6;
        const long lone = aspCodePage ? '?' : -1;  // no ANSI code page has a surrogate: Windows gives '?' for each unit
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            long lo = (i + 7 < uri.size() && uri[i + 6] == '%' && uri[i + 7] == 'u') ? Hex4(uri, i + 8) : -1;
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                used = 12;
            } else {
                cp = lone;
            }
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            cp = lone;  // low surrogate
        }
        if (cp < 0) {
            if (!aspCodePage) out += "%25";
            continue;
        }
        if (aspCodePage && used == 6) {
            const wchar_t unit = static_cast<wchar_t>(cp);
            char fit[8] = {};
            if (WideCharToMultiByte(aspCodePage, 0, &unit, 1, fit, static_cast<int>(sizeof(fit)), nullptr, nullptr) == 1 && static_cast<unsigned char>(fit[0]) < 0x80)
                cp = fit[0];
        }
        if (aspCodePage && used == 12) out += "%3F%3F";
        else AppendPctUtf8(&out, static_cast<unsigned long>(cp));
        i += used - 1;
    }
    return out;
}

std::string PercentEncodePath(const std::string& utf8) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (char c : utf8) {
        unsigned char u = static_cast<unsigned char>(c);
        bool keep = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '-' ||
                    u == '.' || u == '_' || u == '~' || u == '/';
        if (keep) {
            out += c;
        } else {
            out += '%';
            out += hex[u >> 4];
            out += hex[u & 0x0F];
        }
    }
    return out;
}

// True for a lower-case path segment that System.Web runs.
static bool NetHandler(const std::string& seg) {
    static const char* const kExt[] = {".aspx", ".asmx", ".ashx", ".axd", ".svc", ".cshtml", ".vbhtml", ".rem", ".soap",
                                         ".cshtm", ".vbhtm", ".xamlx", ".xoml", ".rules"};  // Web Pages, WF/WCF activation
    return std::any_of(std::begin(kExt), std::end(kExt), [&seg](const char* x) { return EndsWith(seg, x); });
}

bool PathSpellings(const std::string& cooked, std::vector<std::string>* out) {
    static const char* const kExt[] = {".php", ".asp",    // PHP over FastCGI, classic ASP: same PATH_INFO split
                                         ".dll", ".exe", ".cfm", ".cfc", ".cfml"};  // ISAPI, CGI, ColdFusion
    const size_t kMax = 5;  // each one is an AppSec call
    const std::string plain = WithoutCookieless(cooked);
    out->assign(1, cooked);
    if (plain != cooked) out->push_back(plain);
    for (const std::string* p : {&cooked, &plain}) {
        if (p == &plain && plain == cooked) break;
        // The last segment has nothing after it.
        for (size_t b = 0, e; (e = p->find('/', b)) != std::string::npos; b = e + 1) {
            const std::string seg = Lower(p->substr(b, e - b));
            if (!NetHandler(seg) && std::none_of(std::begin(kExt), std::end(kExt), [&seg](const char* x) { return EndsWith(seg, x); })) continue;
            const std::string cut = p->substr(0, e);
            if (std::find(out->begin(), out->end(), cut) != out->end()) continue;
            if (out->size() == kMax) return false;
            out->push_back(cut);
        }
    }
    return true;
}

unsigned ScriptOf(const std::string& cooked, const std::string& processor) {
    const std::string exe = Lower(processor.substr(0, processor.find('|')));
    const std::string file = Trim(exe.substr(exe.find_last_of("\\/") + 1));
    unsigned script = (file.compare(0, 3, "php") == 0 ? kScriptPhp : 0) | (file.compare(0, 7, "asp.dll") == 0 ? kScriptAsp : 0) |
                      (file.compare(0, 16, "aspnet_isapi.dll") == 0 ? kScriptNet : 0);
    for (size_t b = 0, e; b < cooked.size(); b = e + 1) {
        e = std::min(cooked.find('/', b), cooked.size());
        const std::string seg = Lower(cooked.substr(b, e - b));
        script |= (EndsWith(seg, ".asp") ? kScriptAsp : 0) | (EndsWith(seg, ".php") ? kScriptPhp : 0) |
                  (NetHandler(seg) ? kScriptNet : 0);
    }
    return script;
}

// The path with its %XX decoded; keepSlash: but %2F, as ASP.NET Core does.
static std::string DecodePath(const std::string& rawPath, bool keepSlash) {
    std::string d;
    for (size_t i = 0; i < rawPath.size(); ++i) {
        char c = rawPath[i];
        if (c == '%' && i + 2 < rawPath.size() && HexVal(rawPath[i + 1]) >= 0 && HexVal(rawPath[i + 2]) >= 0) {
            c = static_cast<char>(HexVal(rawPath[i + 1]) * 16 + HexVal(rawPath[i + 2]));
            i += 2;
            if (c == '/' && keepSlash) d += "%2F";
            else d += c;
        } else {
            d += c;  // a backslash stays: http.sys reads it as '/', so it needs the cooked check
        }
    }
    return d;
}

bool NeedsCookedCheck(const std::string& rawPath, const std::string& cookedUtf8) {
    return DecodePath(rawPath, false) != cookedUtf8;
}

bool AmbiguousPath(const std::string& rawPath, const std::string& cookedUtf8, std::vector<std::string>* readings) {
    if (NeedsCookedCheck(rawPath, cookedUtf8) || OrdinalUpper(GoLower(cookedUtf8)) != OrdinalUpper(cookedUtf8)) return true;
    const std::string slashKept = DecodePath(rawPath, true);
    if (slashKept == cookedUtf8 && cookedUtf8.find(';') == std::string::npos) return false;
    auto noParams = [](const std::string& path) {
        std::string out;
        for (size_t b = 0; b < path.size();) {
            const size_t e = std::min(path.find(';', b), path.size());
            out.append(path, b, e - b);
            b = std::min(path.find('/', e), path.size());
        }
        return out;
    };
    const std::string raw = noParams(rawPath);  // Tomcat drops the parameters before it decodes
    std::vector<std::string> all = {cookedUtf8, slashKept, noParams(cookedUtf8), DecodePath(raw, false), DecodePath(raw, true)};
    for (const std::string& path : all)
        for (size_t b = 0, e; b < path.size(); b = e + 1) {
            e = std::min(path.find('/', b), path.size());
            if (path.compare(b, e - b, ".") == 0 || path.compare(b, e - b, "..") == 0) return true;
        }
    *readings = std::move(all);
    return false;
}

Verdict MapStatus(unsigned status) {
    if (status == 200) return Verdict::Allow;
    // 431: AppSec's Go server got over 1 MB of headers; only the client's own headers grow that large.
    if (status == 403 || status == 431) return Verdict::Block;
    return Verdict::Failure;  // 401 bad key, 500 engine error, 0 timeout/unreachable, anything unexpected
}

bool IsFormUrlencoded(const std::string& contentType) {
    // What AppSec parses as a form: System.Web prefix-matches, and AppsecContentType adds the spaced spellings.
    return StartsWithI(Trim(AppsecContentType(contentType)), "application/x-www-form-urlencoded");
}

bool AmbiguousBodyType(const std::string& contentType, unsigned script) {
    if ((script & kScriptAsp) && !IsFormUrlencoded(contentType) &&
        Lower(contentType).find("application/x-www-form-urlencoded") != std::string::npos)
        return true;
    std::string sent = AppsecContentType(contentType);
    if (StartsWithI(Trim(contentType), "application/x-www-form-urlencoded"))  // a form to System.Web
        return !StartsWithI(sent, "application/x-www-form-urlencoded");
    return StartsWithI(Trim(contentType), "application/json") && sent.compare(0, 15, "application/xml") == 0;
}

namespace {
// Go's unicode.ToLower, which strings.ToLower applies to each rune: lower = r + delta for every step-th rune of
// [lo, hi], else r. Coraza lowercases argument names with it. Generated from Go's tables (go1.25, Unicode 15).
struct LowerRange {
    unsigned lo, hi;
    int delta;
    unsigned step;
};
const LowerRange kGoLower[] = {
    {0xC0, 0xD6, 32, 1}, {0xD8, 0xDE, 32, 1}, {0x100, 0x12E, 1, 2}, {0x130, 0x130, -199, 1}, {0x132, 0x136, 1, 2},
    {0x139, 0x147, 1, 2}, {0x14A, 0x176, 1, 2}, {0x178, 0x178, -121, 1}, {0x179, 0x17D, 1, 2}, {0x181, 0x181, 210, 1},
    {0x182, 0x184, 1, 2}, {0x186, 0x186, 206, 1}, {0x187, 0x187, 1, 1}, {0x189, 0x18A, 205, 1}, {0x18B, 0x18B, 1, 1},
    {0x18E, 0x18E, 79, 1}, {0x18F, 0x18F, 202, 1}, {0x190, 0x190, 203, 1}, {0x191, 0x191, 1, 1}, {0x193, 0x193, 205, 1},
    {0x194, 0x194, 207, 1}, {0x196, 0x196, 211, 1}, {0x197, 0x197, 209, 1}, {0x198, 0x198, 1, 1}, {0x19C, 0x19C, 211, 1},
    {0x19D, 0x19D, 213, 1}, {0x19F, 0x19F, 214, 1}, {0x1A0, 0x1A4, 1, 2}, {0x1A6, 0x1A6, 218, 1}, {0x1A7, 0x1A7, 1, 1},
    {0x1A9, 0x1A9, 218, 1}, {0x1AC, 0x1AC, 1, 1}, {0x1AE, 0x1AE, 218, 1}, {0x1AF, 0x1AF, 1, 1}, {0x1B1, 0x1B2, 217, 1},
    {0x1B3, 0x1B5, 1, 2}, {0x1B7, 0x1B7, 219, 1}, {0x1B8, 0x1B8, 1, 1}, {0x1BC, 0x1BC, 1, 1}, {0x1C4, 0x1C4, 2, 1},
    {0x1C5, 0x1C5, 1, 1}, {0x1C7, 0x1C7, 2, 1}, {0x1C8, 0x1C8, 1, 1}, {0x1CA, 0x1CA, 2, 1}, {0x1CB, 0x1DB, 1, 2},
    {0x1DE, 0x1EE, 1, 2}, {0x1F1, 0x1F1, 2, 1}, {0x1F2, 0x1F4, 1, 2}, {0x1F6, 0x1F6, -97, 1}, {0x1F7, 0x1F7, -56, 1},
    {0x1F8, 0x21E, 1, 2}, {0x220, 0x220, -130, 1}, {0x222, 0x232, 1, 2}, {0x23A, 0x23A, 10795, 1}, {0x23B, 0x23B, 1, 1},
    {0x23D, 0x23D, -163, 1}, {0x23E, 0x23E, 10792, 1}, {0x241, 0x241, 1, 1}, {0x243, 0x243, -195, 1}, {0x244, 0x244, 69, 1},
    {0x245, 0x245, 71, 1}, {0x246, 0x24E, 1, 2}, {0x370, 0x372, 1, 2}, {0x376, 0x376, 1, 1}, {0x37F, 0x37F, 116, 1},
    {0x386, 0x386, 38, 1}, {0x388, 0x38A, 37, 1}, {0x38C, 0x38C, 64, 1}, {0x38E, 0x38F, 63, 1}, {0x391, 0x3A1, 32, 1},
    {0x3A3, 0x3AB, 32, 1}, {0x3CF, 0x3CF, 8, 1}, {0x3D8, 0x3EE, 1, 2}, {0x3F4, 0x3F4, -60, 1}, {0x3F7, 0x3F7, 1, 1},
    {0x3F9, 0x3F9, -7, 1}, {0x3FA, 0x3FA, 1, 1}, {0x3FD, 0x3FF, -130, 1}, {0x400, 0x40F, 80, 1}, {0x410, 0x42F, 32, 1},
    {0x460, 0x480, 1, 2}, {0x48A, 0x4BE, 1, 2}, {0x4C0, 0x4C0, 15, 1}, {0x4C1, 0x4CD, 1, 2}, {0x4D0, 0x52E, 1, 2},
    {0x531, 0x556, 48, 1}, {0x10A0, 0x10C5, 7264, 1}, {0x10C7, 0x10C7, 7264, 1}, {0x10CD, 0x10CD, 7264, 1}, {0x13A0, 0x13EF, 38864, 1},
    {0x13F0, 0x13F5, 8, 1}, {0x1C89, 0x1C89, 1, 1}, {0x1C90, 0x1CBA, -3008, 1}, {0x1CBD, 0x1CBF, -3008, 1}, {0x1E00, 0x1E94, 1, 2},
    {0x1E9E, 0x1E9E, -7615, 1}, {0x1EA0, 0x1EFE, 1, 2}, {0x1F08, 0x1F0F, -8, 1}, {0x1F18, 0x1F1D, -8, 1}, {0x1F28, 0x1F2F, -8, 1},
    {0x1F38, 0x1F3F, -8, 1}, {0x1F48, 0x1F4D, -8, 1}, {0x1F59, 0x1F5F, -8, 2}, {0x1F68, 0x1F6F, -8, 1}, {0x1F88, 0x1F8F, -8, 1},
    {0x1F98, 0x1F9F, -8, 1}, {0x1FA8, 0x1FAF, -8, 1}, {0x1FB8, 0x1FB9, -8, 1}, {0x1FBA, 0x1FBB, -74, 1}, {0x1FBC, 0x1FBC, -9, 1},
    {0x1FC8, 0x1FCB, -86, 1}, {0x1FCC, 0x1FCC, -9, 1}, {0x1FD8, 0x1FD9, -8, 1}, {0x1FDA, 0x1FDB, -100, 1}, {0x1FE8, 0x1FE9, -8, 1},
    {0x1FEA, 0x1FEB, -112, 1}, {0x1FEC, 0x1FEC, -7, 1}, {0x1FF8, 0x1FF9, -128, 1}, {0x1FFA, 0x1FFB, -126, 1}, {0x1FFC, 0x1FFC, -9, 1},
    {0x2126, 0x2126, -7517, 1}, {0x212A, 0x212A, -8383, 1}, {0x212B, 0x212B, -8262, 1}, {0x2132, 0x2132, 28, 1}, {0x2160, 0x216F, 16, 1},
    {0x2183, 0x2183, 1, 1}, {0x24B6, 0x24CF, 26, 1}, {0x2C00, 0x2C2F, 48, 1}, {0x2C60, 0x2C60, 1, 1}, {0x2C62, 0x2C62, -10743, 1},
    {0x2C63, 0x2C63, -3814, 1}, {0x2C64, 0x2C64, -10727, 1}, {0x2C67, 0x2C6B, 1, 2}, {0x2C6D, 0x2C6D, -10780, 1}, {0x2C6E, 0x2C6E, -10749, 1},
    {0x2C6F, 0x2C6F, -10783, 1}, {0x2C70, 0x2C70, -10782, 1}, {0x2C72, 0x2C72, 1, 1}, {0x2C75, 0x2C75, 1, 1}, {0x2C7E, 0x2C7F, -10815, 1},
    {0x2C80, 0x2CE2, 1, 2}, {0x2CEB, 0x2CED, 1, 2}, {0x2CF2, 0x2CF2, 1, 1}, {0xA640, 0xA66C, 1, 2}, {0xA680, 0xA69A, 1, 2},
    {0xA722, 0xA72E, 1, 2}, {0xA732, 0xA76E, 1, 2}, {0xA779, 0xA77B, 1, 2}, {0xA77D, 0xA77D, -35332, 1}, {0xA77E, 0xA786, 1, 2},
    {0xA78B, 0xA78B, 1, 1}, {0xA78D, 0xA78D, -42280, 1}, {0xA790, 0xA792, 1, 2}, {0xA796, 0xA7A8, 1, 2}, {0xA7AA, 0xA7AA, -42308, 1},
    {0xA7AB, 0xA7AB, -42319, 1}, {0xA7AC, 0xA7AC, -42315, 1}, {0xA7AD, 0xA7AD, -42305, 1}, {0xA7AE, 0xA7AE, -42308, 1}, {0xA7B0, 0xA7B0, -42258, 1},
    {0xA7B1, 0xA7B1, -42282, 1}, {0xA7B2, 0xA7B2, -42261, 1}, {0xA7B3, 0xA7B3, 928, 1}, {0xA7B4, 0xA7C2, 1, 2}, {0xA7C4, 0xA7C4, -48, 1},
    {0xA7C5, 0xA7C5, -42307, 1}, {0xA7C6, 0xA7C6, -35384, 1}, {0xA7C7, 0xA7C9, 1, 2}, {0xA7CB, 0xA7CB, -42343, 1}, {0xA7CC, 0xA7DA, 1, 2},
    {0xA7DC, 0xA7DC, -42561, 1}, {0xA7F5, 0xA7F5, 1, 1}, {0xFF21, 0xFF3A, 32, 1}, {0x10400, 0x10427, 40, 1}, {0x104B0, 0x104D3, 40, 1},
    {0x10570, 0x1057A, 39, 1}, {0x1057C, 0x1058A, 39, 1}, {0x1058C, 0x10592, 39, 1}, {0x10594, 0x10595, 39, 1}, {0x10C80, 0x10CB2, 64, 1},
    {0x10D50, 0x10D65, 32, 1}, {0x118A0, 0x118BF, 32, 1}, {0x16E40, 0x16E5F, 32, 1}, {0x16EA0, 0x16EB8, 27, 1}, {0x1E900, 0x1E921, 34, 1},
};

// strings.ToLower of a name's bytes, as Go does it: an invalid UTF-8 byte becomes U+FFFD.
std::string GoLower(std::string_view s) {
    std::string out;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            out += static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
            ++i;
            continue;
        }
        size_t len = c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        unsigned long cp = c & (0x7F >> len);
        for (size_t k = 1; len && k < len; ++k) {
            unsigned char t = i + k < s.size() ? static_cast<unsigned char>(s[i + k]) : 0;
            if ((t & 0xC0) != 0x80) len = 0;
            cp = cp << 6 | (t & 0x3F);
        }
        if (len && ((len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) || cp > 0x10FFFF ||
                    (cp >= 0xD800 && cp <= 0xDFFF)))
            len = 0;
        if (!len) {
            cp = 0xFFFD;
            len = 1;
        }
        for (const LowerRange& r : kGoLower)
            if (cp >= r.lo && cp <= r.hi && (cp - r.lo) % r.step == 0) {
                cp = static_cast<unsigned long>(static_cast<long>(cp) + r.delta);
                break;
            }
        // UTF-8 bytes of cp (the Kelvin sign and U+0130 lower to ASCII).
        int n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        static const unsigned char lead[] = {0, 0, 0xC0, 0xE0, 0xF0};
        out += static_cast<char>(n == 1 ? cp : lead[n] | (cp >> (6 * (n - 1))));
        for (int k = n - 2; k >= 0; --k) out += static_cast<char>(0x80 | ((cp >> (6 * k)) & 0x3F));
        i += len;
    }
    return out;
}

// UTF-8 text in the upper case that .NET's OrdinalIgnoreCase, NTFS and IIS compare names in: Windows' own table, a
// UTF-16 unit at a time. Unlike Go's it keeps U+0130 and the Kelvin sign apart from 'i' and 'k'.
std::string OrdinalUpper(std::string_view s) {
    std::string out(s);
    if (std::none_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; })) {
        for (char& c : out)
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
        return out;
    }
    std::wstring w(s.size(), L'\0');  // invalid UTF-8 becomes U+FFFD, as in .NET
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], static_cast<int>(w.size()));
    LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, w.data(), n, &w[0], n, nullptr, nullptr, 0);  // in place
    out.resize(3 * static_cast<size_t>(n));
    out.resize(WideCharToMultiByte(CP_UTF8, 0, w.data(), n, &out[0], static_cast<int>(out.size()), nullptr, nullptr));
    return out;
}

// One UTF-8 character at s[i] as Go decodes it (no overlong form, surrogate or code point over U+10FFFF): its
// length, 0 when it is not one.
size_t Utf8Char(std::string_view s, size_t i, unsigned long* cp) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    size_t len = c < 0x80 ? 1 : c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
    if (!len || i + len > s.size()) return 0;
    *cp = len == 1 ? c : c & (0x7F >> len);
    for (size_t k = 1; k < len; ++k) {
        unsigned char t = static_cast<unsigned char>(s[i + k]);
        if ((t & 0xC0) != 0x80) return 0;
        *cp = *cp << 6 | (t & 0x3F);
    }
    if ((len == 3 && *cp < 0x800) || (len == 4 && *cp < 0x10000) || *cp > 0x10FFFF || (*cp >= 0xD800 && *cp <= 0xDFFF)) return 0;
    return len;
}

// An argument name decoded as both sides decode names: '+' and %XX.
std::string DecodeName(std::string_view raw) {
    std::string key;
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '%' && i + 2 < raw.size() && HexVal(raw[i + 1]) >= 0 && HexVal(raw[i + 2]) >= 0) {
            c = static_cast<char>(HexVal(raw[i + 1]) * 16 + HexVal(raw[i + 2]));
            i += 2;
        } else if (c == '+') {
            c = ' ';
        }
        key += c;
    }
    return key;
}

// Bytes outside [A-Za-z0-9-._~] as %XX.
void PctEncode(std::string* out, std::string_view s) {
    static const char hex[] = "0123456789ABCDEF";
    for (unsigned char c : s) {
        if ((c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z') || c == '-' || c == '.' || c == '_' ||
            c == '~') {
            *out += static_cast<char>(c);
            continue;
        }
        *out += '%';
        *out += hex[c >> 4];
        *out += hex[c & 0x0F];
    }
}

// One pair of an argument string.
struct Arg {
    std::string_view name, value;
    bool named;  // no '=': all value, under a null name, to System.Web; all name to Coraza
};

// The pair at args[b], up to the next '&'.
Arg ArgAt(std::string_view args, size_t b) {
    std::string_view pair = args.substr(b, args.find('&', b) - b);
    size_t eq = pair.find('=');
    if (eq == std::string_view::npos) return {{}, pair, false};
    return {pair.substr(0, eq), pair.substr(eq + 1), true};
}

// Seeded, so that nobody can craft collisions.
unsigned long long Hash(std::string_view s) {
    static const unsigned seed = std::random_device{}();
    unsigned long long h = seed;
    for (unsigned char c : s) {
        h = (h ^ c) * 0x9E3779B97F4A7C15ull;
        h ^= h >> 32;
    }
    return h;
}

// Calls use(count, nth) for each key that at least min pairs of the parts have, in the order the keys first occur;
// nth(i) is the i-th of those pairs and the index of its part. A client can send a name every 3 bytes, so a pair costs
// 8 bytes here: half a hash of its key and its offset, sorted.
template <class Key, class Use>
void EachRepeated(const std::vector<std::string_view>& parts, size_t min, Key key, Use use) {
    auto arg = [&parts](unsigned long long entry) {
        size_t at = static_cast<unsigned>(entry);  // in the parts laid end to end, a byte apart
        unsigned part = 0;
        while (at > parts[part].size()) at -= parts[part++].size() + 1;
        return std::make_pair(ArgAt(parts[part], at), part);
    };
    std::vector<unsigned long long> index;
    size_t base = 0;
    for (std::string_view args : parts) {
        for (size_t b = 0; !args.empty() && b <= args.size(); b = std::min(args.find('&', b), args.size()) + 1) {
            index.push_back(Hash(key(ArgAt(args, b))) << 32 | (base + b));
        }
        base += args.size() + 1;
    }
    std::sort(index.begin(), index.end());
    struct Group {
        unsigned first;  // offset of its first pair
        size_t begin, end;
    };
    std::vector<Group> groups;
    for (size_t b = 0, e; b < index.size(); b = e) {
        for (e = b + 1; e < index.size() && index[e] >> 32 == index[b] >> 32;) ++e;
        if (e - b < min) continue;
        auto keyOf = [&](unsigned long long entry) { return key(arg(entry).first); };
        const std::string k = keyOf(index[b]);
        if (std::any_of(index.begin() + b, index.begin() + e, [&](unsigned long long x) { return keyOf(x) != k; }))
            std::sort(index.begin() + b, index.begin() + e, [&](unsigned long long x, unsigned long long y) {
                const int c = keyOf(x).compare(keyOf(y));
                return c ? c < 0 : x < y;
            });
        for (size_t g = b, h; g < e; g = h) {
            const std::string same = keyOf(index[g]);
            for (h = g + 1; h < e && keyOf(index[h]) == same;) ++h;
            if (h - g >= min) groups.push_back({static_cast<unsigned>(index[g]), g, h});
        }
    }
    std::sort(groups.begin(), groups.end(), [](const Group& x, const Group& y) { return x.first < y.first; });
    for (const Group& g : groups) use(g.end - g.begin, [&](size_t i) { return arg(index[g.begin + i]); });
}

// The pairs of extra that have does not hold, each with a '&' in front.
std::string NewPairs(std::string_view extra, std::string_view have) {
    auto each = [](std::string_view args, auto f) {
        for (size_t b = 0, e; b < args.size(); b = e + 1) {
            e = std::min(args.find('&', b), args.size());
            if (e > b) f(args.substr(b, e - b));
        }
    };
    std::vector<std::string_view> seen;
    each(have, [&](std::string_view pair) { seen.push_back(pair); });
    std::sort(seen.begin(), seen.end());
    std::string out;
    each(extra, [&](std::string_view pair) {
        if (!std::binary_search(seen.begin(), seen.end(), pair)) out.append("&").append(pair);
    });
    return out;
}

// Coraza's form body processor stores each decoded name with Set into a map keyed by strings.ToLower(name), so
// of names that differ only in case ("cmd" and "CMD", "k" and the Kelvin sign) one spelling's values, picked in
// Go's random map order, replace the others'. Each pair is rewritten to the first spelling of its name.
std::string CanonicalNames(std::string_view args) {
    auto nameOf = [](const Arg& a) { return a.named ? a.name : a.value; };  // a pair without '=' is a name to Coraza too
    std::vector<std::pair<size_t, size_t>> respelled;  // the offsets of a pair and of the first one with its name
    EachRepeated({args}, 2, [&](const Arg& a) { return GoLower(DecodeName(nameOf(a))); }, [&](size_t count, const auto& nth) {
        const std::string_view first = nameOf(nth(0).first);
        const std::string decoded = DecodeName(first);
        for (size_t i = 1; i < count; ++i) {
            const std::string_view name = nameOf(nth(i).first);
            if (name != first && DecodeName(name) != decoded)
                respelled.emplace_back(name.data() - args.data(), first.data() - args.data());
        }
    });
    std::sort(respelled.begin(), respelled.end());
    std::string out;
    out.reserve(args.size());
    size_t at = 0;
    for (const auto& r : respelled) {
        out += args.substr(at, r.first - at);
        out += nameOf(ArgAt(args, r.second));
        at = r.first + nameOf(ArgAt(args, r.first)).size();
    }
    out += args.substr(at);
    return out;
}

constexpr size_t kMaxArgs = 1000;  // SecArgumentsLimit: AppSec blocks a query or a form with more

size_t Pairs(std::string_view extra) { return static_cast<size_t>(std::count(extra.begin(), extra.end(), '&')); }

// Calls f(pair, its offset) for each pair of args that is not empty.
template <class F>
void EachPair(std::string_view args, F f) {
    for (size_t b = 0, e; b < args.size(); b = e + 1) {
        e = std::min(args.find('&', b), args.size());
        if (e > b) f(args.substr(b, e - b), b);
    }
}

// True for the name of the pair that makes MVC bind "ids[k]" with any k to ids.
bool IndexName(const std::string& name) {
    const std::string l = Lower(name);
    return l == "index" || EndsWith(l, ".index") || EndsWith(l, "[index]");
}

bool HasIndex(std::string_view args) {
    bool found = false;
    EachPair(args, [&](std::string_view pair, size_t) { found = found || IndexName(DecodeName(ArgAt(pair, 0).name)); });
    return found;
}

// ASP.NET Core MVC's jQuery value providers (form and query, on by default) read "x[]" as x and "x[f]" as x.f
// ("[]" dropped, "[f]" with f not starting with a digit as ".f", "[0]" kept); a leading "." is the top level
// (so "[jk]" binds jk). MVC binds "ids[0]" as an element of ids and "items[0].cmd" as an element's cmd: the name without
// its indexes; and with a pair "ids.index=k" also "ids[k]": the name without its "[f]"s. That pair can be in the other of
// query and form: index, needed for nested names ("x[a][b]", mostly jQuery's) only. add gets args once for each of the
// three, every name replaced by the one read so.
template <class Add>
void MvcViews(std::string_view args, bool index, Add add) {
    std::string views[3];
    bool any = false;
    index = index || HasIndex(args);
    EachPair(args, [&](std::string_view pair, size_t) {
        const Arg a = ArgAt(pair, 0);
        const std::string key = DecodeName(a.name);
        std::string mvc, flat, bare;
        size_t pos = 0, open = key.find('[');
        for (; open != std::string::npos; open = key.find('[', pos)) {
            const std::string text = key.substr(pos, open - pos);
            size_t close = key.find(']', open);
            if (close == std::string::npos) break;
            const std::string field = key.substr(open + 1, close - open - 1);
            const bool digit = !field.empty() && field[0] >= '0' && field[0] <= '9';
            mvc += text + (digit ? "[" + field + "]" : field.empty() ? "" : "." + field);
            flat += text + (digit || field.empty() ? "" : "." + field);
            bare += text;
            pos = close + 1;
        }
        if (open != std::string::npos) pos = 0;  // no ']': ASP.NET Core refuses the request
        any = any || pos;
        const std::string* use = &key;  // a reading that leaves no name keeps the one before it
        std::string* to = views;
        for (std::string* name : {&mvc, &flat, &bare}) {
            *name += key.substr(pos);
            if (!name->empty() && (*name)[0] == '.') name->erase(0, 1);
            if (pos && !name->empty() && (name != &bare || index || key.find("][") == std::string::npos)) use = name;
            if (!to->empty()) *to += '&';
            if (*use == key) {
                *to += pair;
            } else {
                PctEncode(to, *use);
                to->append("=").append(a.value);
            }
            ++to;
        }
    });
    if (!any) return;
    for (std::string& view : views) add(std::move(view));
}

// args with the names PHP makes of them: leading spaces dropped, cut at a NUL, ' ' and '.' before the first
// '[' as '_', an unclosed '[' too, and what follows a "[...]" but another one dropped.
std::string PhpView(std::string_view args) {
    std::string out;
    EachPair(args, [&](std::string_view pair, size_t) {
        const Arg a = ArgAt(pair, 0);
        const std::string key = DecodeName(a.name);
        std::string name = key.substr(std::min(key.find_first_not_of(' '), key.size()));
        name.resize(std::min(name.find('\0'), name.size()));
        size_t end = name.find('[');  // of what PHP keeps
        const bool array = end != std::string::npos && name.find(']', end) != std::string::npos;
        const size_t plain = array ? end : name.size();
        const bool dropped = end == 0 || name.empty();  // by PHP
        for (size_t i = 0; i < plain; ++i)
            if (name[i] == ' ' || name[i] == '.' || i == end) name[i] = '_';
        if (array) {
            for (size_t close; end < name.size() && name[end] == '[' && (close = name.find(']', end)) != std::string::npos;) end = close + 1;
            name.resize(end);
        }
        if (!out.empty()) out += '&';
        if (dropped || name == key) {
            out += pair;
            return;
        }
        PctEncode(&out, name);
        out.append("=").append(a.value);
    });
    return out;
}

// The pairs of args, as classic ASP decodes them (EscapeStrayPercent), with each name and value cut at its first NUL:
// asp.dll stores them as zero-terminated strings. It ends a name only at '=', so "cmd%00&x=1" is cmd=1.
// A raw NUL, not an escaped one, ends the whole form there.
std::string AspPairs(std::string_view args) {
    std::string out;
    bool name = true, cut = false;
    for (size_t i = 0; i < args.size() && args[i]; ++i) {
        const char c = args[i];
        if (c == (name ? '=' : '&')) name = !name, cut = false;
        else if (args.substr(i, 3) == "%00") cut = true;
        if (!cut) out += c;
    }
    return out;
}

// Cookies no application reads as a parameter: session ids, on whose names CRS 943110 and 943120 block an argument, and
// those of common trackers, which CRS leaves out of its cookie rules.
bool KnownCookie(const std::string& decoded) {
    static const char* const kNames[] = {
        "asp.net_sessionid", ".aspxauth", "__requestverificationtoken", "jsessionid", "jservsession", "jwsession",
        "zend_session_id", "phpsession", "phpsessid", "play_session", "weblogicsession", "wlsession", "rack.session",
        "laravel_session", "next-auth.session-token", "__secure-next-auth.session-token", "__host-next-auth.session-token",
        "meteor_login_token", "sessionid", "session_id", "session-id", "sails.sid", "shiny-token", "_session_id",
        "_flask_session", "_rails_session", "cfid", "cfsid", "cftoken", "connect.sid", "cakephp", "ci_session", "koa.sess",
        "koa:sess", "_ga", "_gid", "fccdcf", "fcnec", "__eoi", "__gads", "__gpi", "_awl", "_clck", "_clsk", "sharedid"};
    const std::string name = Lower(decoded);
    for (const char* prefix : {".aspnet", "aspsessionid", "fedauth", "arraffinity", "_ga_", "__utm", "_pk_", "pbjs-"})
        if (name.compare(0, strlen(prefix), prefix) == 0) return true;
    return std::any_of(std::begin(kNames), std::end(kNames), [&name](const char* k) { return name == k; });
}

// "&name=v1,v2" for each name given more than once in all parts (argument lists; the third holds the cookies), when it is
// in more than one part and one of them is in mine (bits), or in a single one that is in own. The pairs without '=' count
// as one name, joined as "&=v1,v2".
// Go's lower case and .NET's OrdinalIgnoreCase make different names equal (U+0130 and i): then the joins of both.
// joined: gets the offsets of the joined pairs that are in the part mine. jar: gets the names only cookies have instead.
std::string JoinRepeated(const std::vector<std::string_view>& parts, unsigned own, unsigned mine,
                         std::vector<size_t>* joined = nullptr, std::string* jar = nullptr) {
    std::string go, net, goJar, netJar;
    bool high = false;  // some name is not ASCII: only then can the two differ
    auto joinInto = [&](std::string* to, std::string* toJar) {
        return [&, to, toJar](size_t count, const auto& nth) {
            const Arg first = nth(0).first;
            unsigned in = 0;
            size_t filled = 0;
            for (size_t i = 0; i < count; ++i) {
                const auto a = nth(i);
                in |= 1u << a.second;
                filled += !a.first.value.empty();
            }
            if (!(in & (in & (in - 1) ? mine : own))) return;
            if (!first.named && (filled < 2 || to == &net)) return;  // "a=1&&b=2&" holds two empty ones
            std::string& out = jar && in == 4 ? *toJar : *to;
            out += '&';
            out += first.name;
            out += '=';
            for (size_t i = 0; i < count; ++i) {
                const auto a = nth(i);
                if (i) out += ',';
                out += a.first.value;
                if (joined && (1u << a.second & mine))
                    joined->push_back((a.first.named ? a.first.name : a.first.value).data() - parts[a.second].data());
            }
        };
    };
    auto key = [&high](const Arg& a, auto fold) {
        if (!a.named) return std::string("\xFF");  // no folded name holds this byte
        const std::string name = DecodeName(a.name);
        high = high || std::any_of(name.begin(), name.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; });
        return fold(name);
    };
    EachRepeated(parts, 2, [&](const Arg& a) { return key(a, GoLower); }, joinInto(&go, &goJar));
    if (high) {
        EachRepeated(parts, 2, [&](const Arg& a) { return key(a, OrdinalUpper); }, joinInto(&net, &netJar));
        go += NewPairs(net, go);
        goJar += NewPairs(netJar, goJar);
    }
    if (jar) *jar = goJar;
    return go;
}

// Bytes the application %XX-decodes, for a query string: they decode to the same there, where '+' is a space.
void PctKeep(std::string* out, std::string_view s) {
    for (size_t i = 0; i < s.size(); ++i) {
        const size_t n = s[i] == '%' && i + 2 < s.size() && HexVal(s[i + 1]) >= 0 && HexVal(s[i + 2]) >= 0 ? 3 : 1;
        if (n == 3) out->append(s.substr(i, n));
        else PctEncode(out, s.substr(i, n));
        i += n - 1;
    }
}

// Calls add(name, value) for each way script's engines read one cookie as a value: Cookies["name"] and what Request["name"]
// or $_REQUEST makes of it alone, and the values of a cookie "a=1&b=2", Cookies["name"]["a"], under the cookie's name.
template <class Add>
void CookieArgs(std::string_view name, std::string_view value, unsigned script, Add add) {
    auto net = [](std::string_view s) {  // System.Web decodes nothing
        std::string out;
        PctEncode(&out, s);
        return out;
    };
    auto php = [](std::string_view s) {
        std::string out;
        PctKeep(&out, s);
        return out;
    };
    auto aspText = [](std::string_view s) {  // as in a query, '+' too: last, since a raw space is dropped
        std::string out = EscapeStrayPercent(s, false, AspCodePage());
        std::replace(out.begin(), out.end(), '+', ' ');
        return out;
    };
    auto asp = [&](std::string_view s) { return AspPairs(php(aspText(s))); };  // a single name or value: php leaves no '&' or '='
    auto keys = [&](auto read) {
        if (value.find('=') == std::string_view::npos) return;
        std::string list;
        for (size_t b = 0, e; b <= value.size(); b = e + 1) {
            e = std::min(value.find('&', b), value.size());
            const Arg a = ArgAt(value.substr(b, e - b), 0);
            if (!list.empty()) list += '&';
            list += read(a.name) + "=" + read(a.value);
        }
        const std::string cookie = read(name);
        EachPair(list + JoinRepeated({list}, 1, 1), [&](std::string_view pair, size_t) {
            const std::string_view v = pair.substr(pair.find('=') + 1);
            if (!v.empty()) add(cookie, v);
        });
    };
    add(net(name), net(value));
    if (script & kScriptNet) {
        // Cookies["x"].Value and Request["x"] lack one '&' at the end, and one in front of a value with keys (run with 4.8).
        std::string_view v = value;
        if (!v.empty() && v.back() == '&') v.remove_suffix(1);
        if (v.size() > 1 && v[0] == '&' && v[1] != '&' && v.find('=') != std::string_view::npos) v.remove_prefix(1);
        if (!v.empty() && v.size() != value.size()) add(net(name), net(v));
        keys(net);
    }
    if (script & kScriptPhp) {
        const auto view = [&](const std::string& pair) {
            const std::string v = PhpView(pair);
            add(ArgAt(v, 0).name, ArgAt(v, 0).value);
        };
        view(net(name) + "=" + php(value));
        std::string old(name);  // before 7.4.11 names are decoded too, as in a query
        std::replace(old.begin(), old.end(), '+', ' ');
        view(php(old) + "=" + php(value));
    }
    if (script & kScriptAsp) {
        add(asp(name), php(AspPairs(aspText(value))));  // each key's name and value cut on its own
        keys(asp);
    }
}

// The most of a query AppSec is shown in one call, unless the client's own is longer: WinHTTP refuses a header line of over
// 64 KB, and the path (at most 4 KB by IIS's default, 3x %XX-encoded) is in it too.
constexpr size_t kMaxQuery = 48000;

// See ParamsArgs; own to jar: see JoinRepeated. script: jar also gets every cookie but KnownCookie's alone, see CookieArgs.
// *spent: set when those pass what kMaxReadings calls hold, repeats counted; the rest is left out. Each key of "a=1&b=2" goes
// under the cookie's name, so one long name times thousands of keys would be hundreds of MB.
std::string JoinParams(std::string_view query, std::string_view form, const Headers& headers, unsigned own, unsigned mine,
                       std::vector<size_t>* joined = nullptr, std::string* jar = nullptr, unsigned script = 0, bool* spent = nullptr) {
    // System.Web's cookies: split on ';', trimmed, the name before the first '=', neither part URL-decoded.
    // They go to AppSec %XX-encoded, so it decodes them back to the bytes the application reads.
    // Trimmed of the whitespace .NET's Trim removes; loose: of any control or non-ASCII byte, as it reads them in a
    // code page where such a byte is whitespace.
    auto trim = [](std::string_view s, bool loose) {
        auto ws = [&s, loose](bool front) -> size_t {
            if (s.empty()) return 0;
            const unsigned char c = front ? s.front() : s.back();
            if (loose) return c <= 0x20 || c >= 0x7F;
            if (c == ' ' || (c >= '\t' && c <= '\r')) return 1;
            for (size_t n = 2; n <= 3 && n <= s.size(); ++n)
                if (UnicodeWs(front ? s.substr(0, n) : s.substr(s.size() - n))) return n;
            return 0;
        };
        while (size_t n = ws(true)) s.remove_prefix(n);
        while (size_t n = ws(false)) s.remove_suffix(n);
        return s;
    };
    std::string alone;
    std::set<std::string> seen;
    size_t left = kMaxReadings * kMaxQuery;
    auto add = [&](std::string_view name, std::string_view value) {
        *spent = *spent || name.size() + value.size() + 2 > left;
        if (*spent) return;
        left -= name.size() + value.size() + 2;
        const auto it = seen.insert(std::string(name).append("=").append(value));
        if (it.second) alone.append("&").append(*it.first);
    };
    auto cookies = [&](bool loose) {
        std::string out;
        for (const auto& h : headers) {
            if (Lower(h.first) != "cookie") continue;
            for (size_t b = 0; b <= h.second.size();) {
                size_t e = std::min(h.second.find(';', b), h.second.size());
                const std::string_view part = std::string_view(h.second).substr(b, e - b), one = trim(part, loose);
                b = e + 1;
                size_t eq = one.find('=');
                if (eq == std::string_view::npos) continue;
                if (!out.empty()) out += '&';
                PctEncode(&out, one.substr(0, eq));
                out += '=';
                PctEncode(&out, one.substr(eq + 1));
                if (script && !*spent && !(loose && one == trim(part, false)) && !KnownCookie(std::string(one.substr(0, eq))))
                    CookieArgs(one.substr(0, eq), one.substr(eq + 1), script, add);
            }
        }
        return out;
    };
    const std::string strict = cookies(false), loose = cookies(true);
    std::string out = JoinRepeated({query, form, strict}, own, mine, joined, jar);
    if (loose != strict) {
        std::string looseJar;
        out += NewPairs(JoinRepeated({query, form, loose}, own, mine, joined, jar ? &looseJar : nullptr), out);
        if (jar) *jar += NewPairs(looseJar, *jar);
    }
    if (jar) *jar += NewPairs(alone, *jar);
    return out;
}

// An argument list for AppSec with what applications read in it besides its pairs one by one.
struct ArgList {
    std::string args;                // as sent, but readable to AppSec
    std::string joins;               // "&name=v1,v2" for each name of args given more than once, here or in another part
    std::vector<size_t> joined;      // the offsets in args of the pairs with such a name
    std::vector<std::string> views;  // the whole list once more for each other way to read its names
};

// "&pair" for each pair of args but those at the offsets in joined.
std::string Without(std::string_view args, std::vector<size_t> joined) {
    std::sort(joined.begin(), joined.end());
    std::string out;
    EachPair(args, [&](std::string_view pair, size_t at) {
        if (!std::binary_search(joined.begin(), joined.end(), at)) out.append("&").append(pair);
    });
    return out;
}

// Fills views: MVC's names and, for its scripts (see ScriptOf), PHP's, for classic ASP the pairs as it decodes them:
// without stray '%' and raw whitespace ("%S%E%LE\nCT"), cut at a NUL, and for System.Web a query as OWIN (Katana) reads it,
// which splits at ';' too. raw: args before EscapeStrayPercent. index: see MvcViews. escapeHash: args is a query.
void AddViews(ArgList* a, std::string_view raw, unsigned script, bool escapeHash, bool index, size_t limit) {
    auto add = [a](std::string v) {
        if (!NewPairs(v, a->args).empty() && std::find(a->views.begin(), a->views.end(), v) == a->views.end())
            a->views.push_back(std::move(v));
    };
    auto addJoined = [&](const std::string& list) {
        std::vector<size_t> joined;
        const std::string joins = list == a->args ? std::string() : JoinRepeated({list}, 1, 1, &joined);
        if (Pairs(list) + Pairs(joins) < kMaxArgs && joins.size() <= limit - (std::min)(limit, list.size())) {
            add(list + joins);
        } else {
            add(list);
            add(Without(list, joined) + joins);
        }
    };
    MvcViews(a->args, index, add);
    if (escapeHash && (script & kScriptNet) && a->args.find(';') != std::string::npos) {
        // Katana skips a piece without '=', so a list in a value ("ids=1;2;3") stays one argument. "/cart.do;jsessionid=1" in a
        // value is no parameter of this application, and CRS 943120 blocks an argument of that name.
        std::string owin;
        EachPair(a->args, [&](std::string_view pair, size_t) {
            for (size_t b = 0, e; b <= pair.size(); b = e + 1) {
                e = (std::min)(pair.find(';', b), pair.size());
                const std::string_view piece = pair.substr(b, e - b);
                if (piece.size() < pair.size() && (piece.find('=') == std::string_view::npos || (b && KnownCookie(DecodeName(ArgAt(piece, 0).name))))) continue;
                if (!owin.empty()) owin += '&';
                owin += piece;
            }
        });
        addJoined(owin);
    }
    if (script & kScriptAsp) addJoined(AspPairs(EscapeStrayPercent(raw, escapeHash, AspCodePage())));
    if (script & kScriptPhp) {
        const std::string php = PhpView(a->args);
        add(php);
        MvcViews(php, index, add);
    }
}

// Shares out what AppSec is shown of a list. All of it goes with the primary call when that fits (use(extra) is false when
// args with extra does not). Else what does not fit goes to rest, for one more call each, as complete lists: a rule on two
// arguments sees both under the names one framework reads, however many others pad the request. Such a list has no more
// pairs than the client sent (counting those behind a ';' for OWIN). jar: the query's pairs that are cookies.
// shortcut: over 1000 or kMaxQuery with those, they are cut into several lists, where a rule on two of them can miss; browsers
// keep fewer.
template <class Use>
bool ShareOut(const ArgList& a, const std::string& jar, Use use, std::vector<Reading>* rest) {
    std::string all = a.joins + jar;
    for (const std::string& view : a.views) all += NewPairs(view, a.args + all);
    if (use(all)) return true;
    for (const std::string& view : a.views) rest->push_back({view, "", ""});
    if (use(a.joins + jar)) return true;
    std::string list = Without(a.args, a.joined) + a.joins;  // each repeated name once
    size_t n = Pairs(list), own = list.size();
    EachPair(jar, [&](std::string_view pair, size_t) {
        if (n && (n >= kMaxArgs || list.size() + pair.size() >= kMaxQuery)) {
            rest->push_back({list, "", "", list.size() - own});
            list.clear();
            n = own = 0;
        }
        list.append("&").append(pair);
        ++n;
    });
    rest->push_back({list, "", "", list.size() - own});
    return (!jar.empty() && use(a.joins)) || use(std::string());
}

std::string_view NoAmp(std::string_view list) { return list.substr(list.substr(0, 1) == "&" ? 1 : 0); }

// The query (raw, without '?') for the primary call; rest gets the lists for more calls, see ShareOut. *jarBytes: how much
// of the query are cookies. *spent: see JoinParams.
std::string QueryCopy(std::string_view raw, const Headers& headers, unsigned script, std::vector<Reading>* rest,
                      size_t* jarBytes, bool* spent) {
    const std::string sent = HeaderValue(std::string(raw));  // as it is measured below: a byte over 0x7F becomes three
    raw = sent;
    ArgList a;
    a.args = EscapeStrayPercent(raw);
    std::string jar, out;
    a.joins = JoinRepeated({a.args}, 1, 1, &a.joined);
    a.joins += JoinParams(a.args, {}, headers, 4, 1, &a.joined, &jar, script, spent);
    jar = NewPairs(jar, a.args);
    AddViews(&a, raw, script, true, false, std::string::npos);
    ShareOut(a, jar, [&](const std::string& extra) {
        if (!extra.empty() && (Pairs(a.args) + !a.args.empty() + Pairs(extra) > kMaxArgs || a.args.size() + extra.size() > kMaxQuery)) return false;
        out = a.args + extra;
        *jarBytes = extra.size() >= a.joins.size() + jar.size() ? jar.size() : 0;
        return true;
    }, rest);
    if (a.args.empty()) out.erase(0, 1);
    return out;
}

// The lists as form bodies. False when one is over limit or they are too many.
bool FormReadings(const std::vector<Reading>& lists, size_t limit, std::vector<Reading>* rest) {
    if (lists.empty()) return true;
    if (!rest || lists.size() > kMaxReadings) return false;
    for (const Reading& list : lists) {
        rest->push_back({"", CanonicalNames(NoAmp(list.query)), "application/x-www-form-urlencoded"});
        if (rest->back().body.size() > limit) return false;
    }
    return true;
}
}  // namespace

std::string RepeatedArgs(std::string_view args) { return JoinRepeated({args}, 1, 1); }

std::string ParamsArgs(std::string_view query, std::string_view form, const Headers& headers) {
    return JoinParams(query, form, headers, 4, 7);
}

bool FormCopy(std::string_view body, std::string_view query, const Headers& headers, size_t limit, std::string* out,
              unsigned script, std::vector<Reading>* rest) {
    ArgList a;
    a.args = EscapeStrayPercent(body, false);
    if (a.args.size() > limit) return false;  // it can be 3x the body
    const std::string other = EscapeStrayPercent(query);
    a.joins = JoinRepeated({a.args}, 1, 1, &a.joined);
    a.joins += JoinParams(other, a.args, headers, 0, 2, &a.joined);
    AddViews(&a, body, script, false, HasIndex(other), limit);
    std::string copy;
    std::vector<Reading> lists;
    auto use = [&](const std::string& extra) {
        if (!extra.empty() && (Pairs(a.args) + 1 + Pairs(extra) > kMaxArgs || extra.size() > limit - a.args.size())) return false;
        // One spelling per name: a name's first spelling (in the body) replaces its others, which can be longer.
        copy = CanonicalNames(a.args + extra);
        return copy.size() <= limit;
    };
    if (!ShareOut(a, std::string(), use, &lists) || !FormReadings(lists, limit, rest)) return false;
    *out = std::move(copy);
    return true;
}

size_t FormCopyLimit(unsigned maxBodyBytes) {
    const size_t appsecLimit = 10 * 1024 * 1024, m = maxBodyBytes;
    return (std::max)(m, (std::min)(2 * m, appsecLimit));
}

bool FailureBlocks(const Policy& p, size_t appsecBytes, bool timedOut) {
    return !p.log_only && (p.failure_blocks || timedOut || appsecBytes > kFailClosedBytes);
}

namespace {
bool SafeCharset(const std::string& lower) {
    // Aliases .NET's Encoding.GetEncoding also accepts; every name here is an ASCII superset.
    return lower == "utf-8" || lower == "us-ascii" || lower == "iso-8859-1" || lower == "windows-1252" ||
           lower == "utf8" || lower == "ascii" || lower == "latin1" || lower == "cp1252";
}

bool IsAscii(const std::string& lower) { return lower == "us-ascii" || lower == "ascii"; }

// See UnsafeBodyCharset. ascii: set when a charset it finds is us-ascii.
bool ScanCharset(const std::string& contentType, bool* ascii) {
    // ASP.NET skips any Char.IsWhiteSpace (U+0085, U+00A0, CR, LF...) around '=': a Content-Type with a
    // byte outside printable ASCII plus tab is not parsed here, it is unsafe.
    for (unsigned char u : contentType)
        if (u >= 0x7F || (u < 0x20 && u != '\t')) return true;
    // Looser than ASP.NET's own lookups (any "charset", then the next '=' before a ';'), so it never finds
    // fewer: ASMX takes a ';' parameter that starts with "charset" and the value after its first '='
    // ("text/xml; charset_=ibm037" decodes the SOAP body as EBCDIC).
    std::string l = Lower(contentType);
    int found = 0;
    bool unsafe = false;
    for (size_t at = l.find("charset"); at != std::string::npos; at = l.find("charset", at + 1)) {
        size_t i = l.find_first_of("=;", at + 7);
        if (i == std::string::npos) break;  // nor does any later one have a value
        if (l[i] != '=') {
            at = i;  // every "charset" before this ';' stops at it: rescanning for each is quadratic
            continue;
        }
        if (++found > 1) return true;  // decided; copying the rest again for each repeat is quadratic
        i = l.find_first_not_of(" \t", i + 1);
        std::string v;
        if (i != std::string::npos && l[i] == '"') {
            size_t e = l.find('"', i + 1);
            v = e == std::string::npos ? "\"" : l.substr(i + 1, e - i - 1);
        } else if (i != std::string::npos) {
            v = l.substr(i, l.find_first_of(" \t;,", i) - i);
        }
        unsafe |= !SafeCharset(v);
        *ascii |= IsAscii(v);
    }
    return unsafe;
}
}  // namespace

bool UnsafeBodyCharset(const std::string& contentType) {
    bool ascii = false;
    return ScanCharset(contentType, &ascii);
}

bool UnsafeAscii(const std::string& contentType, const Headers& headers, std::string_view body, std::string_view query) {
    bool ascii = false;
    ScanCharset(contentType, &ascii);
    for (const auto& h : headers) ascii |= Lower(h.first) == "x-up-devcap-post-charset" && IsAscii(Lower(Trim(h.second)));
    if (!ascii) return false;
    const bool form = IsFormUrlencoded(contentType);
    for (size_t i = 0; i < body.size(); ++i) {
        if (static_cast<unsigned char>(body[i]) >= 0x80) return true;
        if (form && body[i] == '%' && i + 2 < body.size() && HexVal(body[i + 1]) >= 8 && HexVal(body[i + 2]) >= 0) return true;
    }
    const std::string q = DecodeName(query);
    unsigned long cp = 0;
    for (size_t i = 0, len = 0; i < q.size(); i += len)
        if (!(len = Utf8Char(q, i, &cp))) return true;
    return false;
}

bool UnsafeDevcapCharset(const Headers& headers) {
    // ASP.NET reads this header before the Content-Type charset (when the User-Agent starts with "UP"),
    // body or not, and decodes the query string with it too; it is checked here for any User-Agent.
    int found = 0;
    bool unsafe = false;
    for (const auto& h : headers) {
        if (Lower(h.first) != "x-up-devcap-post-charset") continue;
        ++found;
        unsafe |= !SafeCharset(Lower(Trim(h.second)));
    }
    return found > 1 || unsafe;
}

bool UnsafeBodyEncoding(std::string_view body) {
    // UTF-16/32 byte-order marks and the prefixes XmlReader's DetectEncoding switches to UTF-16/UCS-4 on:
    // a '<' next to a NUL is enough, no declaration needed. A bare 00 00 is not flagged (ICO, MP4...).
    static const std::string_view kPrefixes[] = {
        {"\xFF\xFE", 2},     {"\xFE\xFF", 2},     {"<\0", 2},             {"\0<", 2},
        {"\0\0\xFE\xFF", 4}, {"\0\0\xFF\xFE", 4}, {"\0\0<\0", 4},         {"\0\0\0<", 4},
        {"\x4C\x6F\xA7\x94", 4}};  // "<?xm" in EBCDIC, whatever its code page: libxml2 reads it
    for (std::string_view p : kPrefixes)
        if (body.substr(0, p.size()) == p) return true;
    // An XML declaration's encoding= switches XmlReader to that charset after the declaration.
    if (body.substr(0, 3) == "\xEF\xBB\xBF") body.remove_prefix(3);
    if (body.substr(0, 5) != "<?xml") return false;
    // A real declaration is short; no "?>" in the window (padded, cut short or malformed) is not judged safe.
    size_t end = body.substr(0, 512).find("?>");
    if (end == std::string_view::npos) return true;
    std::string decl = Lower(std::string(body.substr(0, end)));
    size_t i = decl.find("encoding");
    if (i == std::string::npos) return false;
    i = decl.find_first_not_of(" \t\r\n", i + 8);
    if (i == std::string::npos || decl[i] != '=') return true;
    i = decl.find_first_not_of(" \t\r\n", i + 1);
    if (i == std::string::npos || (decl[i] != '"' && decl[i] != '\'')) return true;
    size_t e = decl.find(decl[i], i + 1);
    if (e == std::string::npos) return true;
    const std::string charset = decl.substr(i + 1, e - i - 1);
    // .NET reads a byte >= 0x80 as '?' in us-ascii, which can end a processing instruction: see UnsafeAscii.
    auto high = [](char c) { return static_cast<unsigned char>(c) >= 0x80; };
    return !SafeCharset(charset) || (IsAscii(charset) && std::any_of(body.begin(), body.end(), high));
}

bool SpoofedAppsecHeader(const Headers& headers) {
    for (const auto& h : headers)
        if (StartsWithI(h.first, "x-crowdsec-appsec-")) return true;
    return false;
}

bool UnsafeContentEncoding(const Headers& headers) {
    for (const auto& h : headers) {
        if (Lower(h.first) != "content-encoding") continue;
        std::string v = Lower(h.second);
        for (size_t b = 0; b <= v.size();) {
            size_t e = v.find(',', b);
            if (e == std::string::npos) e = v.size();
            std::string t = Trim(v.substr(b, e - b));
            if (!t.empty() && t != "identity") return true;
            b = e + 1;
        }
    }
    return false;
}

namespace {
// One 2- or 3-byte UTF-8 sequence that .NET's Char.IsWhiteSpace (so String.Trim) takes as whitespace.
bool UnicodeWs(std::string_view s) {
    if (s == "\xC2\x85" || s == "\xC2\xA0" || s == "\xE1\x9A\x80" || s == "\xE2\x80\xA8" || s == "\xE2\x80\xA9" ||
        s == "\xE2\x80\xAF" || s == "\xE2\x81\x9F" || s == "\xE3\x80\x80")
        return true;
    return s.size() == 3 && s[0] == '\xE2' && s[1] == '\x80' && static_cast<unsigned char>(s[2]) <= 0x8A;
}

// True when ASP.NET's Trim() could change v. A bare 0x85 or 0xA0 byte counts (NEL and NBSP when the body
// is decoded as Latin-1), even where it ends a longer UTF-8 character.
bool TrimChanges(std::string_view v) {
    if (v.empty()) return false;
    auto ws = [](unsigned char c) { return c <= ' ' || c == 0x85 || c == 0xA0; };
    if (ws(static_cast<unsigned char>(v.front())) || ws(static_cast<unsigned char>(v.back()))) return true;
    for (size_t n = 2; n <= 3 && n <= v.size(); ++n)
        if (UnicodeWs(v.substr(0, n)) || UnicodeWs(v.substr(v.size() - n))) return true;
    return false;
}

// Reads one parameter at s[i]: "; " (or ";" when spaceOptional), a name, '=', then a quoted value (no
// escapes: every caller refuses a backslash) or an unquoted one up to the next ';'. Returns the index just
// past the value, or npos. *name is lower-cased.
size_t ReadParam(std::string_view s, size_t i, bool spaceOptional, std::string* name, std::string_view* value,
                 bool* quoted) {
    const size_t npos = std::string_view::npos;
    if (i >= s.size() || s[i] != ';') return npos;
    if (++i < s.size() && s[i] == ' ')
        ++i;
    else if (!spaceOptional)
        return npos;
    size_t eq = s.find('=', i);
    if (eq == npos) return npos;
    *name = Lower(std::string(s.substr(i, eq - i)));
    *quoted = eq + 1 < s.size() && s[eq + 1] == '"';
    if (*quoted) {
        size_t c = s.find('"', eq + 2);
        if (c == npos) return npos;
        *value = s.substr(eq + 2, c - eq - 2);
        return c + 1;
    }
    size_t e = s.find(';', eq + 1);
    if (e == npos) e = s.size();
    *value = s.substr(eq + 1, e - eq - 1);
    return e;
}

// Content-Type "multipart/form-data; boundary=B", optionally with "; charset=utf-8", nothing else. The space
// after ';' is optional (Spring sends none); every parser here skips it. An unquoted B may come before the
// charset (Apache HttpClient 4): System.Web then reads B as "B;..." and finds no parts, while "--B;" in the
// body is refused by the delimiter rule, so it sees no field AppSec did not.
bool CanonicalContentType(const std::string& ct, std::string* boundary) {
    const size_t npos = std::string_view::npos;
    if (!StartsWithI(ct, "multipart/form-data")) return false;
    bool charset = false;
    std::string name;
    std::string_view v;
    bool q = false;
    for (size_t i = 19; i < ct.size();) {
        i = ReadParam(ct, i, true, &name, &v, &q);
        if (i == npos) return false;
        if (name == "charset" && !charset && Lower(std::string(v)) == "utf-8") {
            charset = true;
            continue;
        }
        // RFC 2046 bcharsnospace (unquoted: only those that are also token characters), 1-70 of them, but no
        // ',': System.Web finds "charset=" after a ',' even inside quotes (boundary="a,charset=us-ascii,b").
        if (name != "boundary" || !boundary->empty() || v.empty() || v.size() > 70) return false;
        for (char c : v) {
            bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
            if (!alnum && std::string_view(q ? "'()+_-./:=?" : "'+_-.").find(c) == npos) return false;
        }
        *boundary = std::string(v);
    }
    return !boundary->empty();
}

// A name or filename value. Unquoted: a non-empty token (the same to every parser, but for PHP's reading of a single quote,
// see CanonicalDisposition). Quoted: no
// backslash, DEL or control byte ('"' cannot occur, it ends the value), and no byte >= 0x80 last: System.Web
// decodes header lines with the request encoding, and in a DBCS code page (shift_jis, gbk, big5, euc-kr) a
// lead byte there swallows the closing quote, so the value runs on (a file becomes a form field).
bool CleanValue(std::string_view v, bool quoted) {
    if (!quoted) {
        if (v.empty()) return false;
        for (char c : v)
            if (!IsTokenChar(c)) return false;
        return true;
    }
    for (char ch : v) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F || c == '\\') return false;
    }
    return v.empty() || static_cast<unsigned char>(v.back()) < 0x80;
}

// True when ext is "utf-8''" plus the RFC 5987 encoding of plain (attr-chars and %HH), so filename* and
// filename name the same file whichever one a parser takes (Go and ASP.NET Core prefer filename*).
bool SameFileNameStar(std::string_view ext, std::string_view plain) {
    if (Lower(std::string(ext.substr(0, 7))) != "utf-8''") return false;
    auto hex = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    for (size_t k = 7; k < ext.size(); ++k) {
        char c = ext[k];
        if (c == '%') {
            if (k + 2 >= ext.size() || hex(ext[k + 1]) < 0 || hex(ext[k + 2]) < 0) return false;
            out += static_cast<char>(hex(ext[k + 1]) * 16 + hex(ext[k + 2]));
            k += 2;
        } else if (c == '*' || c == '\'' || !IsTokenChar(c)) {
            return false;
        } else {
            out += c;
        }
    }
    return out == plain;
}

// Strict base64 of an RFC 2047 "=?utf-8?B?...?=" word into *out (non-empty, no control byte, '"' or backslash).
bool DecodeUtf8BWord(std::string_view w, std::string* out) {
    if (w.size() < 12 || Lower(std::string(w.substr(0, 10))) != "=?utf-8?b?" || w.substr(w.size() - 2) != "?=")
        return false;
    std::string_view b = w.substr(10, w.size() - 12);
    if (b.size() % 4 != 0) return false;
    const std::string_view abc("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    out->clear();
    unsigned acc = 0;
    int bits = 0;
    for (size_t k = 0; k < b.size(); ++k) {
        if (b[k] == '=') {
            // Padding only in the last two places, and the bits it drops must be zero.
            if (k + 2 < b.size() || (k + 1 < b.size() && b[k + 1] != '=') || (acc & ((1u << bits) - 1)) != 0)
                return false;
            break;
        }
        size_t d = abc.find(b[k]);
        if (d == std::string_view::npos) return false;
        acc = (acc << 6) | static_cast<unsigned>(d);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out->push_back(static_cast<char>((acc >> bits) & 0xFF));
            acc &= (1u << bits) - 1;
        }
    }
    for (char ch : *out) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') return false;
    }
    return !out->empty();
}

// Content-Disposition value "form-data; name=N" with an optional "; filename=F", then (only after a
// non-empty F) an optional "; filename*=utf-8''F" (.NET HttpClient), nothing else. For a non-ASCII name .NET
// writes F as "=?utf-8?B?...?=": accepted only with a filename* of the same bytes (Go and ASP.NET Core take
// filename*, System.Web the literal word; all see a non-empty file name). N and F are quoted or
// tokens. The "; " separators are required: System.Web finds " name=" and " filename=" by text search, so
// the real parameter must be its first match (no '=' in N keeps a fake " filename=" out of the name value).
bool CanonicalDisposition(std::string_view v, bool* isFile, bool* emptyFile, std::string* field) {
    const size_t npos = std::string_view::npos;
    // Lowercase only: ASP.NET Core compares the type ordinally and drops a "Form-Data" part, Go keeps it.
    if (v.substr(0, 9) != "form-data") return false;
    std::string name;
    std::string_view n, f, fs;
    bool q = false;
    size_t i = ReadParam(v, 9, false, &name, &n, &q);
    // ASP.NET trims the name, Go does not. ASCII only: System.Web finds " filename=" with a linguistic
    // (NLS) IndexOf, where U+FE66 matches '=', U+FB01 matches "fi" and many characters are ignored, so a
    // non-ASCII name can hold a fake filename parameter (in any request encoding).
    if (i == npos || name != "name" || n.empty() || !CleanValue(n, q) || n.find('=') != npos || TrimChanges(n))
        return false;
    // PHP takes a single quote for a quote: name='cmd' is cmd, and in "name=a'; filename=b'" there is no filename.
    if (!q && n.find('\'') != npos) return false;
    for (char c : n)
        if (static_cast<unsigned char>(c) >= 0x80) return false;
    *field = std::string(n);
    *isFile = *emptyFile = false;
    if (i == v.size()) return true;
    i = ReadParam(v, i, false, &name, &f, &q);
    // ASP.NET Core decodes an RFC 2047 "=?cs?B?...?=" filename (Go does not): "" there makes it a form field.
    if (i == npos || name != "filename" || !CleanValue(f, q)) return false;
    bool word = f.find("=?") != npos;
    *isFile = !f.empty();  // filename="" is a form field to ASP.NET Core, a file to System.Web
    *emptyFile = f.empty();
    if (i == v.size()) return !word;
    i = ReadParam(v, i, false, &name, &fs, &q);
    if (i != v.size() || name != "filename*" || q || f.empty()) return false;
    std::string plain(f);
    return (!word || DecodeUtf8BWord(f, &plain)) && SameFileNameStar(fs, plain);
}

// A part's Content-Type: type/subtype with an optional "; charset=" utf-8, us-ascii or iso-8859-1 (space
// after ';' optional), nothing else. *asciiOnly: a form field must then be all ASCII, since ASP.NET Core
// decodes it with that charset while Go keeps the raw bytes.
bool CanonicalPartType(std::string_view v, bool* asciiOnly) {
    size_t semi = v.find(';');
    std::string_view media = v.substr(0, semi);
    size_t slash = media.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 == media.size()) return false;
    for (size_t k = 0; k < media.size(); ++k)
        if (k != slash && !IsTokenChar(media[k])) return false;
    if (semi == std::string_view::npos) return true;
    std::string name;
    std::string_view cs;
    bool q = false;
    if (ReadParam(v, semi, true, &name, &cs, &q) != v.size() || name != "charset") return false;
    std::string l = Lower(std::string(cs));
    *asciiOnly = l != "utf-8";
    return l == "utf-8" || l == "us-ascii" || l == "iso-8859-1";
}
}  // namespace

bool UnsafeMultipart(const std::string& contentType, std::string_view body, bool truncated, Fields* fields) {
    const size_t npos = std::string_view::npos;
    const size_t kMaxHeaderBlock = 8192;
    std::string ct = Trim(contentType);
    if (!StartsWithI(ct, "multipart")) return false;
    std::string boundary;
    if (!CanonicalContentType(ct, &boundary)) return true;
    // One forward pass: "--B" only at offset 0 or right after CRLF, each followed by CRLF (a part) or "--"
    // (the close). A body cut short (truncated) is judged up to the cut.
    const std::string open = "--" + boundary + "\r\n", close = "--" + boundary + "--";
    const std::string_view delim(open.data(), open.size() - 2);
    // An empty form: "--B--" (browsers, fetch) or Go's "\r\n--B--", each with an optional CRLF. No part bytes.
    size_t pos = body.substr(0, 2) == "\r\n" && body.substr(2, close.size()) == close ? 2 : 0;
    for (;;) {
        std::string_view rest = body.substr(pos);
        if (rest.substr(0, close.size()) == close) {
            std::string_view epilogue = rest.substr(close.size());
            return !(epilogue.empty() || epilogue == "\r\n" || (truncated && epilogue == "\r"));
        }
        if (rest.substr(0, open.size()) != open) {
            bool cut = truncated && rest.size() < close.size() &&
                       (open.compare(0, rest.size(), rest) == 0 || close.compare(0, rest.size(), rest) == 0);
            return !cut;
        }
        // Part headers: CRLF lines up to an empty one, at most 8 KB; exactly one Content-Disposition, at
        // most one each of Content-Type, Content-Length (OkHttp, Guzzle, Spring; no parser here reads it) and
        // Content-Transfer-Encoding 8bit or binary (Apache HttpClient; Go decodes quoted-printable).
        size_t ls = pos + open.size(), h = ls;
        int dispositions = 0, types = 0, lengths = 0, encodings = 0;
        bool file = false, emptyFile = false, asciiOnly = false;
        std::string name;
        for (;;) {
            size_t le = body.find("\r\n", ls);
            if (le == npos) return !(truncated && body.size() - h <= kMaxHeaderBlock);
            if (le - h > kMaxHeaderBlock) return true;
            std::string_view line = body.substr(ls, le - ls);
            ls = le + 2;
            if (line.empty()) break;
            for (char ch : line) {
                unsigned char c = static_cast<unsigned char>(ch);
                if (c < 0x20 || c == 0x7F) return true;  // bare CR or LF, tab (folding), NUL...
            }
            size_t colon = line.find(':');
            if (colon == npos || line.find(delim) != npos) return true;
            std::string hname = Lower(std::string(line.substr(0, colon)));
            std::string_view v = line.substr(colon + 1);
            if (!v.empty() && v[0] == ' ') v.remove_prefix(1);
            if (hname == "content-disposition") {
                if (++dispositions > 1 || !CanonicalDisposition(v, &file, &emptyFile, &name)) return true;
            } else if (hname == "content-type") {
                if (++types > 1 || !CanonicalPartType(v, &asciiOnly)) return true;
            } else if (hname == "content-length") {
                if (++lengths > 1 || v.empty() || v.size() > 19 || v.find_first_not_of("0123456789") != npos)
                    return true;
            } else if (hname != "content-transfer-encoding" || ++encodings > 1 ||
                       (Lower(std::string(v)) != "8bit" && Lower(std::string(v)) != "binary")) {
                return true;
            }
        }
        if (dispositions != 1) return true;
        // ASP.NET Core decodes a form field (not a file) with the charset of a byte-order mark at its start.
        std::string_view value = body.substr(ls);
        if (!file && (value.substr(0, 3) == "\xEF\xBB\xBF" || value.substr(0, 2) == "\xFF\xFE" ||
                      value.substr(0, 2) == "\xFE\xFF" || value.substr(0, 4) == std::string_view("\0\0\xFE\xFF", 4)))
            return true;
        size_t next = body.find(delim, ls);
        if (!file && asciiOnly) {
            for (char c : body.substr(ls, next == npos ? npos : next - ls))
                if (static_cast<unsigned char>(c) >= 0x80) return true;
        }
        if (next != npos && (next < ls + 2 || body.substr(next - 2, 2) != "\r\n")) return true;
        if (fields && !file) fields->push_back({name, body.substr(ls, next == npos ? npos : next - 2 - ls), emptyFile});
        if (next == npos) return !truncated;  // no close delimiter
        pos = next;
    }
}

bool MultipartCopy(const std::string& contentType, std::string_view body, bool truncated, std::string_view query,
                   const Headers& headers, size_t limit, std::string* out, unsigned script, std::vector<Reading>* rest) {
    Fields fields;
    if (UnsafeMultipart(contentType, body, truncated, &fields) || fields.empty()) return true;
    std::string boundary;
    CanonicalContentType(Trim(contentType), &boundary);
    const std::string delim = "--" + boundary;
    // As a form body, so the same joins and names apply; then each added pair back into a part.
    // Joined with the empty_file parts (ASP.NET Core) and without them (System.Web): a value put in one must not
    // split the join the other framework reads.
    ArgList a, classic;
    bool emptyFiles = false;
    auto add = [](std::string* to, const Field& f) {
        if (!to->empty()) *to += '&';
        PctEncode(to, f.name);
        *to += '=';
        for (char c : f.value)  // no more than needed, so that text in any language stays within the limit as a form too
            *to += c == '%' ? "%25" : c == '&' ? "%26" : c == '+' ? "%2B" : std::string(1, c);
    };
    for (const Field& f : fields) {
        add(&a.args, f);
        emptyFiles |= f.empty_file;
    }
    if (emptyFiles)
        for (const Field& f : fields)
            if (!f.empty_file) add(&classic.args, f);
    const std::string queryArgs = EscapeStrayPercent(query);
    for (ArgList* l : {&a, &classic}) {
        l->joins = JoinRepeated({l->args}, 1, 1, &l->joined);
        l->joins += JoinParams(queryArgs, l->args, headers, 0, 2, &l->joined);
    }
    a.joins += NewPairs(classic.joins, a.joins);
    AddViews(&a, a.args, script & ~kScriptAsp, false, HasIndex(queryArgs), limit);  // classic ASP reads no multipart form (but see AmbiguousBodyType)
    std::string parts;
    const size_t room = limit - (std::min)(limit, body.size());
    auto use = [&](const std::string& extra) {
        bool fits = extra.empty() || fields.size() + Pairs(extra) <= kMaxArgs;
        parts.clear();
        EachPair(extra, [&](std::string_view pair, size_t) {
            if (!fits) return;
            const size_t eq = pair.find('=');
            const std::string name = DecodeName(pair.substr(0, eq)), value = DecodeName(pair.substr(eq + 1));
            parts += delim + "\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n";
            // A pair that holds the boundary (from the query or a cookie) would split the copy.
            fits = parts.size() <= room && value.find(delim) == std::string::npos && name.find(delim) == std::string::npos;
        });
        return fits;
    };
    std::vector<Reading> lists;
    if (!ShareOut(a, std::string(), use, &lists) || !FormReadings(lists, limit, rest)) return false;
    if (!parts.empty()) out->assign(parts).append(body);
    return true;
}

namespace {
constexpr size_t kBad = std::string_view::npos, kCut = kBad - 1;  // a token that is invalid, or ends with the input

// Past the JSON string at s[i] ('"'): no control byte, only RFC 8259 escapes. *whole: when s ends in it (kCut), where its
// last complete character or escape does.
size_t SkipJsonString(std::string_view s, size_t i, size_t* whole = nullptr) {
    for (++i; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (whole) *whole = i;
        if (c == '"') return i + 1;
        if (c < 0x20) return kBad;
        if (c != '\\') continue;
        if (++i == s.size()) return kCut;
        if (s[i] == 'u') {
            int v = 0;
            for (int k = 0; k < 4; ++k)
                if (++i == s.size()) return kCut;
                else if (HexVal(s[i]) < 0) return kBad;
                else v = v * 16 + HexVal(s[i]);
            // gjson takes the escape after any surrogate as its pair, whatever it is, and drops it; .NET keeps it.
            if (v >= 0xDC00 && v <= 0xDFFF) return kBad;  // a low surrogate never starts a pair
            if (v >= 0xD800 && v <= 0xDBFF) {
                for (size_t k = 0; k < 6; ++k) {
                    if (i + 1 + k == s.size()) return kCut;
                    char t = static_cast<char>(s[i + 1 + k] | 0x20);
                    bool ok = k == 0 ? s[i + 1] == '\\' : k == 1 ? s[i + 2] == 'u' : k == 2 ? t == 'd'
                            : k == 3 ? t >= 'c' && t <= 'f' : HexVal(s[i + 1 + k]) >= 0;
                    if (!ok) return kBad;
                }
                i += 6;  // past the low half, checked here
            }
        } else if (std::string_view("\"\\/bfnrt").find(s[i]) == std::string_view::npos) {
            return kBad;
        }
    }
    if (whole) *whole = s.size();
    return kCut;
}

// Past the JSON number or literal at s[i]; the caller checks what follows.
size_t SkipJsonScalar(std::string_view s, size_t i) {
    const size_t n = s.size();
    for (std::string_view lit : {"true", "false", "null"}) {
        size_t k = 0;
        while (k < lit.size() && i + k < n && s[i + k] == lit[k]) ++k;
        if (k == lit.size()) return i + k;
        if (k) return i + k == n ? kCut : kBad;  // the first letters differ, so this was the literal
    }
    auto digits = [&s, n](size_t j) {
        while (j < n && s[j] >= '0' && s[j] <= '9') ++j;
        return j;
    };
    size_t j = i + (s[i] == '-');
    if (j == n) return kCut;
    if (s[j] == '0') ++j;
    else if (s[j] >= '1' && s[j] <= '9') j = digits(j);
    else return kBad;
    if (j < n && s[j] == '.') {
        size_t d = digits(++j);
        if (d == j) return d == n ? kCut : kBad;
        j = d;
    }
    if (j < n && (s[j] == 'e' || s[j] == 'E')) {
        if (++j < n && (s[j] == '+' || s[j] == '-')) ++j;
        size_t d = digits(j);
        if (d == j) return d == n ? kCut : kBad;
        j = d;
    }
    return j;
}

// Coraza (gjson) reads only strict JSON: on anything else it reports an error and fills no or few ARGS, and the
// request goes on. It also flattens the body into "json.a.0.b" = value entries and stops at 8x the body's length
// (at least 4096 bytes); that size is counted here from the raw lengths, which only overstates it.
// found: gets what JsonCopy needs.
struct JsonNames {
    std::vector<std::pair<size_t, size_t>> hidden;  // the keys (start and end, quotes included) to repeat, each path once
    std::vector<std::string_view> odd;              // every name that is not plain, without its quotes
    size_t entries = 0;                             // values and arrays: at least what counts towards SecArgumentsLimit
    bool merge = false;                             // with a member per path the copy could exceed Coraza's budget
    size_t cut = 0;                                 // a cut body that ends inside a string value: where its last whole character ends
};
bool UnsafeJson(std::string_view s, bool truncated, JsonNames* found = nullptr) {
    const size_t n = s.size(), budget = (std::max)(n * 8, size_t{4096});
    struct Level {
        bool object;
        size_t path, count;  // the container's flattened key length, its members so far
        size_t names;        // the length of its path in names
        bool odd;            // that path has a name that is not plain
    };
    std::vector<Level> stack;
    std::string names;  // the current path without array indexes
    std::set<std::string> seen;  // std::hash is not seeded: in a hash set, a client can make every name collide
    size_t key = 0, keyEnd = 0, looked = 0;
    bool odd = false, any = false;
    auto plain = [](std::string_view k) {
        return std::all_of(k.begin(), k.end(), [](char c) { return IsAlnum(c) || c == '-' || c == '_'; }) &&
               k.find("__") == std::string_view::npos;  // __proto__
    };
    size_t i = 0, total = 0, path = 4;  // "json"
    auto ws = [&] {
        while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
    };
    auto digitCount = [](size_t v) {
        size_t d = 1;
        while (v >= 10) v /= 10, ++d;
        return d;
    };
    ws();
    if (i == n) return false;  // nothing that could hide a field
    for (;;) {
        // A value at the key of length path.
        ws();
        if (i == n) return !truncated;
        char c = s[i];
        bool opened = false;  // a non-empty container: its first member comes next
        if (c == '{' || c == '[') {
            if (stack.size() >= 1000) return true;  // Coraza's depth limit is 1024
            stack.push_back({c == '{', path, 0, names.size(), odd});
            ++i;
            ws();
            if (i == n) return !truncated;
            opened = s[i] != (c == '{' ? '}' : ']');
            if (!opened) {  // empty: no entry
                ++i;
                stack.pop_back();
                if (odd && stack.back().object) {  // JsonCopy adds the first; more only while they fit, which bounds the lookups
                    (any ? looked : total) += path;
                    if (found && (!any || total + looked <= budget) && seen.insert(names).second) found->hidden.push_back({key, keyEnd});
                    any = true;
                }
            }
        } else {
            size_t whole = 0;
            size_t e = c == '"' ? SkipJsonString(s, i, &whole) : SkipJsonScalar(s, i);
            if (e == kBad) return true;
            if (e == kCut) {
                if (!truncated || !whole) return !truncated;
                total += (stack.empty() ? 11 : path) + (whole - i - 1);  // JsonCopy closes it: it counts as a whole one
                const size_t left = (std::max)((whole + 1) * 8, size_t{4096});  // the copy can be shorter by a partial escape
                if (found) ++found->entries, found->cut = whole, found->merge = total + looked > left;
                return total > left;
            }
            size_t len = c == '"' ? e - i - 2 : c == 'n' ? 0 : e - i;
            if (found) ++found->entries;
            total += (stack.empty() ? 11 : path) + len;  // a scalar root is "json.0" plus a length entry "json"=1
            i = e;
        }
        // After a value: ',' or the container's end, which is itself a value of the level above.
        while (!opened) {
            if (total > budget) return true;
            if (found) found->merge = total + looked > budget;
            ws();
            if (stack.empty()) return i != n;
            if (i == n) return !truncated;
            Level& top = stack.back();
            ++top.count;
            if (s[i] == ',') {
                ++i;
                break;
            }
            if (s[i] != (top.object ? '}' : ']')) return true;
            ++i;
            if (!top.object) total += top.path + digitCount(top.count);  // the array's length entry
            if (!top.object && found) ++found->entries;
            stack.pop_back();
        }
        // The next member: an array's index or an object's "key":.
        Level& top = stack.back();
        names.resize(top.names);
        odd = top.odd;
        if (!top.object) {
            path = top.path + 1 + digitCount(top.count);
            continue;
        }
        ws();
        if (i == n) return !truncated;
        if (s[i] != '"') return true;
        size_t e = SkipJsonString(s, i);
        if (e == kBad) return true;
        if (e == kCut) return !truncated;
        path = top.path + 1 + (e - i - 2);
        key = i;
        keyEnd = i = e;
        const std::string_view name = s.substr(key + 1, e - key - 2);
        if (!plain(name)) {
            odd = true;
            if (found) found->odd.push_back(name);
        }
        names.append(1, '\0').append(name);
        ws();
        if (i == n) return !truncated;
        if (s[i++] != ':') return true;
    }
}

// Past the blanks at s[i]: control characters, Unicode's, Latin-1's two, and byte-order marks.
size_t SkipBlanks(std::string_view s, size_t i) {
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        const std::string_view three = s.substr(i, 3);
        if (c <= ' ' || c == 0x85 || c == 0xA0) ++i;
        else if (UnicodeWs(s.substr(i, 2))) i += 2;
        else if (UnicodeWs(three) || three == "\xEF\xBB\xBF") i += 3;
        else break;
    }
    return i;
}

// Writes the values of a JSON body AppSec's strict parser fails on, or that has too many of them, as flat documents it
// reads: {"a.b.0":"v"} gives the name json.a.b.0, as {"a":{"b":["v"]}} does. Reads what any .NET or JavaScript parser
// takes: single quotes, bare names, comments, repeated commas, "new Date(1)", several documents in a row, any whitespace.
// It ends at the first thing none of them takes, with the values before it: a streaming reader has returned those. The one
// reader that goes on there is DataContractJsonSerializer's: see WalkContract.
// Numbers, true, false, null, {} and [] hold no payload: those with one path, array indexes aside, share a member, so that
// a chart is a few arguments. After the first 1000 values a string of under 16 bytes in an array goes once per path; after 4000,
// or half the budget, plain words and numbers (see Harmless) share a member too. shortcut: a rule that compares such a number
// or word whole, or needs two fields that fall into different documents, can miss in such a body; AppSec takes no more
// arguments in one request. Over 8000 other strings that all differ are refused (in 64 KB: of under 6 characters each).
class FlatJson {
public:
    // limit: of one document.
    FlatJson(std::string_view body, size_t limit) : s_(body), limit_(limit), left_((std::max)(body.size() * 16, limit)) {}

    // False when the values with their paths pass 16x the body (at least one document) or kMaxReadings documents, or nest
    // over 1000 deep.
    bool Write(std::vector<Reading>* out) {
        if (Lead()) {
            start_ = i_;
            Walk();
            if (i_ < s_.size()) parted_ = (std::min)(parted_, item_);
            if (parted_< s_.size()) WalkContract();
        }
        if (!named_) docs_.clear(), shared_.clear();  // "[0].x=1", "[2026-12-22 10:00] GET /"
        for (const auto& s : shared_) Put(s.first, s.second);
        if (!ok_) return false;
        for (std::string& d : docs_) out->push_back({"", std::move(d) + "}", "application/json"});
        return true;
    }

private:
    struct Level {
        size_t path;               // the length of its path in path_
        unsigned long long plain;  // see plain_
        size_t index;              // the commas so far
        char close;
        bool any, value;           // it has a member; the last thing in it is a value
        bool array;                // it is an array or in one
    };

    // At the first object, list or constructor. In front of it can be strings, numbers, literals and commas (JSON.parse and
    // DeserializeObject<string> take a string alone, Newtonsoft with SupportMultipleContent goes on after each). The first string
    // goes out. shortcut: later ones only with an escape and in one member, as a CSV file has thousands; rules see the others in
    // the raw body, as they see plain text.
    bool Lead() {
        for (path_ = "0"; ok_;) {
            Skip();
            if (i_ == s_.size()) return false;
            if (s_[i_] == '{' || s_[i_] == '[') return true;
            const size_t from = i_;
            if (s_[i_] == ',') {
                ++i_;
            } else if (Quote()) {
                const std::string value = String();
                if (!named_) Text(value, false);
                else if (s_.substr(from, i_ - from).find('\\') != std::string_view::npos) Share(value);
                named_ = true;
            } else {
                const std::string l = Lower(Bare());
                if (l == "new") {  // "new Date(1){...}": Walk knows it
                    i_ = from;
                    return true;
                }
                if (l != "true" && l != "false" && l != "null" && l != "undefined" && l != "nan" && l != "infinity" && l != "-infinity" &&
                    (l.empty() || l.find_first_not_of("0123456789+-.e") != std::string::npos || l.find_first_of("0123456789") == std::string::npos))
                    return false;
            }
        }
        return false;
    }

    void Skip() {
        while (i_ < s_.size()) {
            i_ = SkipBlanks(s_, i_);
            const std::string_view two = s_.substr((std::min)(i_, s_.size()), 2);
            if (two == "//") {
                i_ = (std::min)(s_.find_first_of("\r\n", i_), s_.size());
            } else if (two == "/*") {
                const size_t e = s_.find("*/", i_ + 2);
                i_ = e == std::string_view::npos ? s_.size() : e + 2;
            } else {
                return;
            }
        }
    }

    // The four characters of a "\u" escape at s_[i] as int.Parse(HexNumber) reads them in JavaScriptSerializer and
    // DataContractJsonSerializer: blanks around the digits, then NULs, are no part of the number. -1: none.
    long Unit(size_t i) const {
        std::string_view v = s_.substr((std::min)(i, s_.size()), 4);
        if (v.size() < 4) return -1;
        auto blank = [](char c) { return c == ' ' || (c >= '\t' && c <= '\r'); };
        while (!v.empty() && !v.back()) v.remove_suffix(1);
        while (!v.empty() && blank(v.back())) v.remove_suffix(1);
        while (!v.empty() && blank(v.front())) v.remove_prefix(1);
        return v.empty() ? -1 : Hex4(std::string(4 - v.size(), '0').append(v), 0);
    }

    static void Escape(std::string* out, long unit) {
        static const char hex[] = "0123456789ABCDEF";
        *out += "\\u";
        for (int shift = 12; shift >= 0; shift -= 4) *out += hex[unit >> shift & 15];
    }

    // One character, no escape, as strict JSON.
    static void Plain(std::string* out, char c) {
        if (c == '\n' || c == '\r' || c == '\t') {
            *out += c == '\n' ? "\\n" : c == '\r' ? "\\r" : "\\t";
        } else if (static_cast<unsigned char>(c) < 0x20) {
            Escape(out, c);
        } else {
            if (c == '"' || c == '\\') *out += '\\';
            *out += c;
        }
    }

    // One character or escape at i_, as strict JSON.
    void Char(std::string* out) {
        char c = s_[i_++];
        if (c == '\\') {
            if (i_ == s_.size()) return;
            c = s_[i_++];
            const long v = c == 'u' ? Unit(i_) : -1;
            if (v >= 0) {
                i_ += 4;
                if (v < 0xD800 || v > 0xDFFF) return Escape(out, v);
                const long low = v < 0xDC00 && s_.substr(i_, 2) == "\\u" ? Unit(i_ + 2) : -1;
                if (low < 0xDC00 || low > 0xDFFF) {
                    *out += "\\ufffd";
                    return;
                }
                Escape(out, v);
                Escape(out, low);
                i_ += 6;
                return;
            }
            if (c == 'x' && i_ + 1 < s_.size() && HexVal(s_[i_]) >= 0 && HexVal(s_[i_ + 1]) >= 0) {
                out->append("\\u00").append(s_.substr(i_, 2));
                i_ += 2;
                return;
            }
            const std::string_view line = s_.substr(i_ - 1, 3);  // an escaped line break is no character
            if (c == '\n' || c == '\r' || line == "\xE2\x80\xA8" || line == "\xE2\x80\xA9") {
                i_ += c == '\n' ? 0 : c == '\r' ? line.substr(0, 2) == "\r\n" : 2;
                return;
            }
            if (std::string_view("bfnrt").find(c) != std::string_view::npos) {
                *out += '\\';
                *out += c;
                return;
            }
            c = c == 'v' ? '\v' : c == '0' ? '\0' : c;
        }
        Plain(out, c);
    }

    // The quoted string at i_, which may be cut.
    std::string String() {
        std::string out;
        const char quote = s_[i_++];
        while (i_ < s_.size() && s_[i_] != quote) Char(&out);
        i_ += i_ < s_.size();
        return out;
    }

    // The bare name at i_; "" when there is none.
    std::string Bare() {
        std::string out;
        while (i_ < s_.size()) {
            const unsigned char c = static_cast<unsigned char>(s_[i_]);
            if (UnicodeWs(s_.substr(i_, 2)) || UnicodeWs(s_.substr(i_, 3))) break;
            if (!IsAlnum(s_[i_]) && c < 0x80 && !strchr("_$.-+", c ? c : ' ') && s_.substr(i_, 2) != "\\u") break;
            Char(&out);
            while (c >= 0x80 && i_ < s_.size() && (s_[i_] & 0xC0) == 0x80) Char(&out);
        }
        return out;
    }

    bool Quote() const { return s_[i_] == '"' || s_[i_] == '\''; }

    bool Spend(size_t cost) {
        ok_ = ok_ && cost <= left_;
        if (ok_) left_ -= cost;
        return ok_;
    }

    void Put(const std::string& path, const std::string& value) {
        const size_t cost = path.size() + value.size() + 6;
        if (docs_.empty() || members_ == kMaxArgs || cost >= limit_ - docs_.back().size()) {
            ok_ = ok_ && docs_.size() < kMaxReadings && limit_ >= 2 && cost <= limit_ - 2;
            if (!ok_) return;
            docs_.push_back("{");
            members_ = 0;
        }
        std::string& d = docs_.back();
        if (members_++) d += ',';
        d.append("\"").append(path).append("\":\"").append(value).append("\"");
    }

    // A value of the member that all with its path, array indexes aside, share.
    void Share(const std::string& value) {
        const auto it = at_.emplace(plain_, shared_.size());
        if (!Spend(value.size() + 1 + (it.second ? path_.size() + 6 : 0))) return;
        if (it.second) shared_.emplace_back(path_, value);
        else shared_[it.first->second].second.append(",").append(value);
        ok_ = shared_.size() <= kMaxReadings * kMaxArgs;
    }

    // Short, and a list of words or numbers whatever it is joined with: "12,34", "1 5" and "admin", not "1 or 1" or "x--".
    static bool Harmless(const std::string& v) {
        const bool list = v.find_first_of(" ,") != std::string::npos;
        return v.size() < 8 && v.find("--") == std::string::npos && std::all_of(v.begin(), v.end(), [list](char c) {
            return (c >= '0' && c <= '9') || (c && strchr("._:-", c)) || (list ? c == ' ' || c == ',' : IsAlnum(c) || static_cast<unsigned char>(c) >= 0x80);
        });
    }

    void Text(const std::string& value, bool array) {
        const size_t used = docs_.empty() ? 0 : (docs_.size() - 1) * kMaxArgs + members_;
        if (array && value.size() < 16 && used >= kMaxArgs) {
            if ((used >= 4 * kMaxArgs || left_ < s_.size() * 8) && Harmless(value)) return Share(value);
            if (!once_.emplace(plain_, value).second) return;
        }
        if (!Spend(path_.size() + value.size() + 6)) return;
        if (i_ > parted_ && !sent_.insert(path_ + '\n' + value).second) return;  // Walk and WalkContract both read that part
        Put(path_, value);
    }

    void Walk() {
        std::vector<Level> open;
        const auto part = [this](char c) {  // behind a number or a name that starts with c: "1/*", "1:/*", "New/*"
            if (Number(c) && i_ < s_.size() && !NumberEnds(s_[i_])) parted_ = (std::min)(parted_, item_);
        };
        while (ok_) {
            Skip();
            item_ = i_;
            if (i_ == s_.size()) return;
            path_.resize(open.empty() ? 0 : open.back().path);
            plain_ = open.empty() ? 0 : open.back().plain;
            if (open.empty()) {
                path_ = "0";  // of a value that is a document
                if (s_[i_] == ',') {  // Newtonsoft takes one between two documents
                    ++i_;
                    continue;
                }
                if (s_[i_] != '{' && s_[i_] != '[') parted_ = (std::min)(parted_, item_);
            } else {
                Level& top = open.back();
                if (s_[i_] == ',') {
                    ++i_;
                    ++top.index;
                    top.value = false;
                    continue;
                }
                if (s_[i_] == top.close) {
                    ++i_;
                    if (!top.any && open.size() > 1) Share("");  // Coraza makes no argument of it: its name would be missed
                    open.pop_back();
                    continue;
                }
                if (top.value) return;
                std::string name;
                if (top.close == '}') {
                    if (Quote()) name = String();
                    else if ((name = Bare()).empty()) return;
                    part(s_[item_]);
                    Skip();
                    if (i_ == s_.size() || s_[i_] != ':') return;
                    ++i_;
                    Skip();
                    if (i_ == s_.size()) return;
                    named_ = true;
                    plain_ = Hash(name + '\n' + std::to_string(plain_));
                } else {
                    name = std::to_string(top.index);
                }
                if (open.size() > 1) path_ += '.';
                path_ += name;
                top.any = top.value = true;
                if (top.close == '}' && (s_[i_] == ',' || s_[i_] == '}')) {  // Newtonsoft: undefined
                    Share("");
                    continue;
                }
            }
            const char c = s_[i_];
            if (Quote()) {
                named_ = true;
                Text(String(), !open.empty() && open.back().array);
                continue;
            }
            char close = c == '{' ? '}' : c == '[' ? ']' : '\0';
            if (close) {
                ++i_;
            } else {
                const std::string word = Bare(), l = Lower(word);
                if (word.empty()) return;
                part(c);
                if (l == "new") {
                    Skip();
                    Bare();  // Newtonsoft takes "new (1)" too
                    Skip();
                    if (i_ == s_.size() || s_[i_] != '(') return;
                    ++i_;
                    close = ')';
                } else if (strchr("+-.0123456789", l[0]) || l == "true" || l == "false" || l == "null" || l == "undefined" ||
                           l == "nan" || l == "infinity" || (Number(c) && i_ == s_.size())) {
                    Share(word);
                    continue;
                } else {
                    return;
                }
            }
            if (open.empty()) path_.clear();
            ok_ = open.size() < 1000;
            open.push_back({path_.size(), plain_, 0, close, false, false, close != '}' || (!open.empty() && open.back().array)});
        }
    }

    // What starts a number to DataContractJsonSerializer, and what ends it.
    static bool Number(char c) { return c == '-' || (c >= '0' && c <= '9') || c == 'I' || c == 'N'; }
    static bool Blank(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
    static bool NumberEnds(char c) { return Blank(c) || c == ',' || c == ']' || c == '}'; }

    // The body again as DataContractJsonSerializer (JsonReaderWriterFactory) reads it, for what follows parted_, where Walk and
    // it part. It goes on after a value without a comma ({"a":1 2,"b":"x"}, {"a":1}"b":"x"), joins such values, and takes all up
    // to NumberEnds as one number, quotes and "/*" too. It ends at a comment, a single quote or a bare name, as text that only
    // starts like JSON soon has one. Takes a little more than that reader: a wrong bracket, a number in place of a name.
    void WalkContract() {
        std::vector<Level> open;
        std::string joined;  // the values since the last comma, name or bracket
        size_t pieces = 0;
        bool text = false;                 // one of them is more than a number: "[[1 2]\n [3 4]]" needs no joins
        bool field = false, type = false;  // text can follow, it is the value of "__type"
        bool odd = false, loose = false;  // a number that is none, text can follow the end
        const auto array = [&open] { return !open.empty() && open.back().array; };
        const auto all = [](std::string_view v, const char* more) {
            return std::all_of(v.begin(), v.end(), [more](char d) { return IsAlnum(d) || (d && strchr(more, d)); });
        };
        const auto end = [&] {
            if (pieces > 1 && text) Text(joined, array());
            joined.clear();
            pieces = 0;
            field = type = text = false;
        };
        const auto step = [&](const std::string& name) {
            if (!path_.empty()) path_ += '.';
            path_ += name;
            if (!open.empty()) open.back().any = true;
        };
        path_.clear();
        plain_ = 0;
        for (i_ = start_; ok_;) {
            while (i_ < s_.size() && (Blank(s_[i_]) || !s_[i_])) ++i_;
            if (i_ == s_.size()) break;
            const char c = s_[i_];
            if (c == '{' || c == '[') {
                end();
                const size_t first = s_.find_first_not_of(" \t\r\n", ++i_);
                if (c == '{' && open.empty() && first != std::string_view::npos && s_[first] != '"' && s_[first] != '}') break;
                const bool in = array();
                ok_ = open.size() < 1000;
                open.push_back({path_.size(), plain_, 0, c == '{' ? '}' : ']', false, false, c == '[' || in});
                if (c == '[' && first != std::string_view::npos && s_[first] != ']') step("0");
            } else if (c == '}' || c == ']') {
                end();
                ++i_;
                if (open.empty()) continue;
                const Level top = open.back();
                open.pop_back();
                field = !top.any;         // text behind "[]" is in it
                loose |= c != top.close;  // "[1}" can leave the list open
                path_.resize(top.path);
                plain_ = top.plain;
                if (!top.any && i_ > parted_ && !path_.empty()) Share("");
                named_ |= odd && open.empty();
            } else if (c == ',') {
                end();
                ++i_;
                if (open.empty()) continue;
                Level& top = open.back();
                path_.resize(top.path);
                plain_ = top.plain;
                ++top.index;
                if (top.close == ']') step(std::to_string(top.index));
            } else {
                std::string value;
                const size_t from = i_;
                bool number = false;
                size_t note = 0;  // where its comment starts
                if (c == '"') {
                    if (pieces && !type) break;
                    value = String();
                    while (i_ < s_.size() && Blank(s_[i_])) ++i_;
                    const bool name = i_ < s_.size() && s_[i_] == ':';
                    if (!name && (pieces || (!field && !loose && open.empty()))) break;
                    named_ = true;
                    if (name) {
                        ++i_;
                        // Behind the type hint or a container without a comma. That reader puts the name into the container,
                        // but such paths would grow with each member of an Hjson file.
                        end();
                        path_.resize(open.empty() ? 0 : open.back().path);
                        plain_ = open.empty() ? 0 : open.back().plain;
                        field = true;
                        type = value == "__type";
                        loose |= type || (!open.empty() && open.back().close == ']');  // [[1]"a":"b"] leaves the list open too
                        step(value);
                        plain_ = Hash(value + '\n' + std::to_string(plain_));
                        continue;
                    }
                } else {
                    while (i_ < s_.size() && !NumberEnds(s_[i_])) ++i_;
                    const std::string_view word = s_.substr(from, i_ - from);
                    if (!Number(c) && word != "true" && word != "false" && word != "null") break;
                    // One word as a comment ("30/*seconds*/") says nothing, and is SQL to the CRS (942100).
                    note = (std::min)(word.find("/*"), word.size());
                    std::string_view comment = word.substr((std::min)(note + 2, word.size()));
                    if (comment.size() > 1 && comment.substr(comment.size() - 2) == "*/") comment.remove_suffix(2);
                    number = (all(word.substr(0, note), "+-._:/") && all(comment, "+-._:/")) ||
                             word.find_first_not_of("0123456789+-.;eENaInf") == std::string_view::npos;  // "[1 2;NaN 4]"
                    odd |= !number;
                    for (char d : word) Plain(&value, d);
                }
                if (i_ > parted_) {
                    if (number) Share(value.substr(0, note));
                    else Text(value, array());
                }
                joined += value;
                ++pieces;
                text |= !number;
            }
        }
        named_ |= odd && (field || loose) && i_ == s_.size();
        end();
    }

    const std::string_view s_;
    const size_t limit_;
    size_t left_, i_ = 0, start_ = 0;  // start_: see Lead
    size_t item_ = 0, parted_ = std::string_view::npos;          // where Walk's last item starts; see WalkContract
    std::string path_;                                           // of the value being read, escaped
    unsigned long long plain_ = 0;                               // a hash of it without the indexes
    std::vector<std::pair<std::string, std::string>> shared_;    // the first path, the values
    std::map<unsigned long long, size_t> at_;                    // by plain_: the place in shared_
    std::set<std::pair<unsigned long long, std::string>> once_;  // short values sent, by plain_
    std::set<std::string> sent_;                                 // the paths and values sent of what follows parted_
    std::vector<std::string> docs_;
    size_t members_ = 0;  // of the last document
    bool ok_ = true, named_ = false;
};

// XML 1.0's Char production, which Go's decoder enforces on text and attributes (raw or as &#N;) even when not Strict.
bool XmlChar(unsigned long c) {
    return c == 0x9 || c == 0xA || c == 0xD || (c >= 0x20 && c <= 0xD7FF) || (c >= 0xE000 && c <= 0xFFFD) ||
           (c >= 0x10000 && c <= 0x10FFFF);
}

// The characters over U+007F that Go's encoding/xml takes in a name: anywhere (kNameStart) or not first (kNameRest).
// Generated from its tables (go1.27, XML 1.0 fourth edition, Appendix B); .NET's XmlConvert.IsStartNCNameChar and
// IsNCNameChar give the same sets. libxml2 (PHP) follows the fifth edition and takes more.
const unsigned short kNameStart[][2] = {
    {0xC0, 0xD6}, {0xD8, 0xF6}, {0xF8, 0x131}, {0x134, 0x13E}, {0x141, 0x148}, {0x14A, 0x17E}, {0x180, 0x1C3},
    {0x1CD, 0x1F0}, {0x1F4, 0x1F5}, {0x1FA, 0x217}, {0x250, 0x2A8}, {0x2BB, 0x2C1}, {0x386, 0x386}, {0x388, 0x38A},
    {0x38C, 0x38C}, {0x38E, 0x3A1}, {0x3A3, 0x3CE}, {0x3D0, 0x3D6}, {0x3DA, 0x3DA}, {0x3DC, 0x3DC}, {0x3DE, 0x3DE},
    {0x3E0, 0x3E0}, {0x3E2, 0x3F3}, {0x401, 0x40C}, {0x40E, 0x44F}, {0x451, 0x45C}, {0x45E, 0x481}, {0x490, 0x4C4},
    {0x4C7, 0x4C8}, {0x4CB, 0x4CC}, {0x4D0, 0x4EB}, {0x4EE, 0x4F5}, {0x4F8, 0x4F9}, {0x531, 0x556}, {0x559, 0x559},
    {0x561, 0x586}, {0x5D0, 0x5EA}, {0x5F0, 0x5F2}, {0x621, 0x63A}, {0x641, 0x64A}, {0x671, 0x6B7}, {0x6BA, 0x6BE},
    {0x6C0, 0x6CE}, {0x6D0, 0x6D3}, {0x6D5, 0x6D5}, {0x6E5, 0x6E6}, {0x905, 0x939}, {0x93D, 0x93D}, {0x958, 0x961},
    {0x985, 0x98C}, {0x98F, 0x990}, {0x993, 0x9A8}, {0x9AA, 0x9B0}, {0x9B2, 0x9B2}, {0x9B6, 0x9B9}, {0x9DC, 0x9DD},
    {0x9DF, 0x9E1}, {0x9F0, 0x9F1}, {0xA05, 0xA0A}, {0xA0F, 0xA10}, {0xA13, 0xA28}, {0xA2A, 0xA30}, {0xA32, 0xA33},
    {0xA35, 0xA36}, {0xA38, 0xA39}, {0xA59, 0xA5C}, {0xA5E, 0xA5E}, {0xA72, 0xA74}, {0xA85, 0xA8B}, {0xA8D, 0xA8D},
    {0xA8F, 0xA91}, {0xA93, 0xAA8}, {0xAAA, 0xAB0}, {0xAB2, 0xAB3}, {0xAB5, 0xAB9}, {0xABD, 0xABD}, {0xAE0, 0xAE0},
    {0xB05, 0xB0C}, {0xB0F, 0xB10}, {0xB13, 0xB28}, {0xB2A, 0xB30}, {0xB32, 0xB33}, {0xB36, 0xB39}, {0xB3D, 0xB3D},
    {0xB5C, 0xB5D}, {0xB5F, 0xB61}, {0xB85, 0xB8A}, {0xB8E, 0xB90}, {0xB92, 0xB95}, {0xB99, 0xB9A}, {0xB9C, 0xB9C},
    {0xB9E, 0xB9F}, {0xBA3, 0xBA4}, {0xBA8, 0xBAA}, {0xBAE, 0xBB5}, {0xBB7, 0xBB9}, {0xC05, 0xC0C}, {0xC0E, 0xC10},
    {0xC12, 0xC28}, {0xC2A, 0xC33}, {0xC35, 0xC39}, {0xC60, 0xC61}, {0xC85, 0xC8C}, {0xC8E, 0xC90}, {0xC92, 0xCA8},
    {0xCAA, 0xCB3}, {0xCB5, 0xCB9}, {0xCDE, 0xCDE}, {0xCE0, 0xCE1}, {0xD05, 0xD0C}, {0xD0E, 0xD10}, {0xD12, 0xD28},
    {0xD2A, 0xD39}, {0xD60, 0xD61}, {0xE01, 0xE2E}, {0xE30, 0xE30}, {0xE32, 0xE33}, {0xE40, 0xE45}, {0xE81, 0xE82},
    {0xE84, 0xE84}, {0xE87, 0xE88}, {0xE8A, 0xE8A}, {0xE8D, 0xE8D}, {0xE94, 0xE97}, {0xE99, 0xE9F}, {0xEA1, 0xEA3},
    {0xEA5, 0xEA5}, {0xEA7, 0xEA7}, {0xEAA, 0xEAB}, {0xEAD, 0xEAE}, {0xEB0, 0xEB0}, {0xEB2, 0xEB3}, {0xEBD, 0xEBD},
    {0xEC0, 0xEC4}, {0xF40, 0xF47}, {0xF49, 0xF69}, {0x10A0, 0x10C5}, {0x10D0, 0x10F6}, {0x1100, 0x1100},
    {0x1102, 0x1103}, {0x1105, 0x1107}, {0x1109, 0x1109}, {0x110B, 0x110C}, {0x110E, 0x1112}, {0x113C, 0x113C},
    {0x113E, 0x113E}, {0x1140, 0x1140}, {0x114C, 0x114C}, {0x114E, 0x114E}, {0x1150, 0x1150}, {0x1154, 0x1155},
    {0x1159, 0x1159}, {0x115F, 0x1161}, {0x1163, 0x1163}, {0x1165, 0x1165}, {0x1167, 0x1167}, {0x1169, 0x1169},
    {0x116D, 0x116E}, {0x1172, 0x1173}, {0x1175, 0x1175}, {0x119E, 0x119E}, {0x11A8, 0x11A8}, {0x11AB, 0x11AB},
    {0x11AE, 0x11AF}, {0x11B7, 0x11B8}, {0x11BA, 0x11BA}, {0x11BC, 0x11C2}, {0x11EB, 0x11EB}, {0x11F0, 0x11F0},
    {0x11F9, 0x11F9}, {0x1E00, 0x1E9B}, {0x1EA0, 0x1EF9}, {0x1F00, 0x1F15}, {0x1F18, 0x1F1D}, {0x1F20, 0x1F45},
    {0x1F48, 0x1F4D}, {0x1F50, 0x1F57}, {0x1F59, 0x1F59}, {0x1F5B, 0x1F5B}, {0x1F5D, 0x1F5D}, {0x1F5F, 0x1F7D},
    {0x1F80, 0x1FB4}, {0x1FB6, 0x1FBC}, {0x1FBE, 0x1FBE}, {0x1FC2, 0x1FC4}, {0x1FC6, 0x1FCC}, {0x1FD0, 0x1FD3},
    {0x1FD6, 0x1FDB}, {0x1FE0, 0x1FEC}, {0x1FF2, 0x1FF4}, {0x1FF6, 0x1FFC}, {0x2126, 0x2126}, {0x212A, 0x212B},
    {0x212E, 0x212E}, {0x2180, 0x2182}, {0x3007, 0x3007}, {0x3021, 0x3029}, {0x3041, 0x3094}, {0x30A1, 0x30FA},
    {0x3105, 0x312C}, {0x4E00, 0x9FA5}, {0xAC00, 0xD7A3},
};
const unsigned short kNameRest[][2] = {
    {0xB7, 0xB7}, {0x2D0, 0x2D1}, {0x300, 0x345}, {0x360, 0x361}, {0x387, 0x387}, {0x483, 0x486}, {0x591, 0x5A1},
    {0x5A3, 0x5B9}, {0x5BB, 0x5BD}, {0x5BF, 0x5BF}, {0x5C1, 0x5C2}, {0x5C4, 0x5C4}, {0x640, 0x640}, {0x64B, 0x652},
    {0x660, 0x669}, {0x670, 0x670}, {0x6D6, 0x6E4}, {0x6E7, 0x6E8}, {0x6EA, 0x6ED}, {0x6F0, 0x6F9}, {0x901, 0x903},
    {0x93C, 0x93C}, {0x93E, 0x94D}, {0x951, 0x954}, {0x962, 0x963}, {0x966, 0x96F}, {0x981, 0x983}, {0x9BC, 0x9BC},
    {0x9BE, 0x9C4}, {0x9C7, 0x9C8}, {0x9CB, 0x9CD}, {0x9D7, 0x9D7}, {0x9E2, 0x9E3}, {0x9E6, 0x9EF}, {0xA02, 0xA02},
    {0xA3C, 0xA3C}, {0xA3E, 0xA42}, {0xA47, 0xA48}, {0xA4B, 0xA4D}, {0xA66, 0xA71}, {0xA81, 0xA83}, {0xABC, 0xABC},
    {0xABE, 0xAC5}, {0xAC7, 0xAC9}, {0xACB, 0xACD}, {0xAE6, 0xAEF}, {0xB01, 0xB03}, {0xB3C, 0xB3C}, {0xB3E, 0xB43},
    {0xB47, 0xB48}, {0xB4B, 0xB4D}, {0xB56, 0xB57}, {0xB66, 0xB6F}, {0xB82, 0xB83}, {0xBBE, 0xBC2}, {0xBC6, 0xBC8},
    {0xBCA, 0xBCD}, {0xBD7, 0xBD7}, {0xBE7, 0xBEF}, {0xC01, 0xC03}, {0xC3E, 0xC44}, {0xC46, 0xC48}, {0xC4A, 0xC4D},
    {0xC55, 0xC56}, {0xC66, 0xC6F}, {0xC82, 0xC83}, {0xCBE, 0xCC4}, {0xCC6, 0xCC8}, {0xCCA, 0xCCD}, {0xCD5, 0xCD6},
    {0xCE6, 0xCEF}, {0xD02, 0xD03}, {0xD3E, 0xD43}, {0xD46, 0xD48}, {0xD4A, 0xD4D}, {0xD57, 0xD57}, {0xD66, 0xD6F},
    {0xE31, 0xE31}, {0xE34, 0xE3A}, {0xE46, 0xE4E}, {0xE50, 0xE59}, {0xEB1, 0xEB1}, {0xEB4, 0xEB9}, {0xEBB, 0xEBC},
    {0xEC6, 0xEC6}, {0xEC8, 0xECD}, {0xED0, 0xED9}, {0xF18, 0xF19}, {0xF20, 0xF29}, {0xF35, 0xF35}, {0xF37, 0xF37},
    {0xF39, 0xF39}, {0xF3E, 0xF3F}, {0xF71, 0xF84}, {0xF86, 0xF8B}, {0xF90, 0xF95}, {0xF97, 0xF97}, {0xF99, 0xFAD},
    {0xFB1, 0xFB7}, {0xFB9, 0xFB9}, {0x20D0, 0x20DC}, {0x20E1, 0x20E1}, {0x3005, 0x3005}, {0x302A, 0x302F},
    {0x3031, 0x3035}, {0x3099, 0x309A}, {0x309D, 0x309E}, {0x30FC, 0x30FE},
};

template <size_t N>
bool InRanges(const unsigned short (&t)[N][2], unsigned long c) {
    auto it = std::upper_bound(t, t + N, c, [](unsigned long v, const unsigned short(&r)[2]) { return v < r[0]; });
    return it != t && c <= (*(it - 1))[1];
}

// Past the name at s[i], read as Go does: up to the first ASCII byte no name can hold. kBad when that is no valid
// name (Go fails the document), kCut when the input ends first.
size_t SkipXmlName(std::string_view s, size_t i) {
    size_t e = i;
    while (e < s.size() && (static_cast<unsigned char>(s[e]) >= 0x80 || IsAlnum(s[e]) || s[e] == '_' || s[e] == ':' ||
                            s[e] == '.' || s[e] == '-'))
        ++e;
    if (e == s.size()) return kCut;
    if (e == i) return kBad;
    for (size_t k = i; k < e;) {
        unsigned long c = 0;
        size_t len = Utf8Char(s, k, &c);
        bool start = c < 0x80 ? c >= ':' : InRanges(kNameStart, c);  // digits, '-' and '.' sort below ':'
        if (!len || (!start && (k == i || (c >= 0x80 && !InRanges(kNameRest, c))))) return kBad;
        k += len;
    }
    return e;
}

// The same for an element or attribute name: "prefix:local", or all local when either side is empty.
size_t SkipXmlQName(std::string_view s, size_t i, std::string_view* prefix, std::string_view* local) {
    size_t e = SkipXmlName(s, i);
    if (e >= kCut) return e;
    std::string_view name = s.substr(i, e - i);
    size_t c = name.find(':');
    if (c != std::string_view::npos && name.find(':', c + 1) != std::string_view::npos) return kBad;
    const bool split = c != std::string_view::npos && c > 0 && c + 1 < name.size();
    *prefix = split ? name.substr(0, c) : std::string_view();
    *local = split ? name.substr(c + 1) : name;
    return e;
}

// Go's procInst: the value of the first `param=` followed by a quote, else "".
std::string_view GoProcInst(std::string_view s, std::string_view param) {
    for (size_t i = 0;;) {
        size_t k = s.find(param, i);
        if (k == std::string_view::npos || k + param.size() + 1 >= s.size()) return {};
        if (s[k + param.size()] != '=') {
            i = k + 1;
            continue;
        }
        char q = s[k + param.size() + 1];
        i = k + param.size() + 2;
        if (q != '"' && q != '\'') continue;
        size_t e = s.find(q, i);
        return e == std::string_view::npos ? std::string_view() : s.substr(i, e - i);
    }
}

// Past the character reference at s[i] ("&#"), 0 when it is none; cp: its code point, capped at 0x110000.
size_t SkipCharRef(std::string_view s, size_t i, unsigned long* cp) {
    const size_t n = s.size();
    size_t j = i + 2;
    const bool hex = j < n && s[j] == 'x';
    j += hex;
    const size_t d = j;
    unsigned long v = 0;
    for (; j < n && (hex ? HexVal(s[j]) >= 0 : s[j] >= '0' && s[j] <= '9'); ++j)
        v = (std::min)(v * (hex ? 16 : 10) + HexVal(s[j]), 0x110000ul);
    *cp = v;
    return j > d && j < n && s[j] == ';' ? j + 1 : 0;
}

// Coraza reads XML with Go's encoding/xml (Strict off, HTML auto-close and entities) and, on any error, fills no
// XML field at all; it also keeps each text or CDATA piece as its own value, where .NET's readers join the text of
// an element across comments, processing instructions and CDATA.
// tail: what completes the start tag a cut body ends in, else untouched. Go drops that tag's attributes, .NET's readers do not.
bool UnsafeXml(std::string_view s, bool truncated, std::string* tail = nullptr) {
    const size_t n = s.size(), npos = std::string_view::npos;
    // UTF-8 as Go decodes it (no overlong form, surrogate or code point over U+10FFFF), XML characters only.
    bool midChar = false;  // truncated inside a character: Go fails on it anywhere but in a comment or a PI
    for (size_t i = 0; i < n;) {
        unsigned long cp = 0;
        size_t len = Utf8Char(s, i, &cp);
        if (!len && truncated && i == Utf8CutLength(s)) {
            midChar = true;
            break;
        }
        if (!len || !XmlChar(cp)) return true;
        i += len;
    }
    for (size_t a = s.find("&#"); a != npos; a = s.find("&#", a + 2)) {
        unsigned long v = 0;
        if (SkipCharRef(s, a, &v) && !XmlChar(v)) return true;  // Go fails; .NET's readers take it
    }
    static const char* const kAutoClose[] = {"basefont", "br",  "area",    "link", "img",  "param", "hr",
                                             "input",    "col", "frame",   "isindex", "base", "meta"};
    // The open elements, as offsets into s (a body is at most 16 MiB) so that "<a><a>..." costs little memory.
    struct Open {
        unsigned at, prefix, local;  // the local name's start; the lengths of the prefix and the local name
        bool ns;                     // declares a namespace
    };
    std::vector<Open> open;
    int pieces = 0;  // text pieces (non-blank text, CDATA) since the last tag: .NET joins them, Coraza does not
    for (size_t i = 0; i < n;) {
        if (s[i] != '<') {
            size_t e = (std::min)(s.find('<', i), n);
            std::string_view text = s.substr(i, e - i);
            if (text.find_first_not_of(" \t\r\n") != npos && ++pieces > 1) return true;
            if (text.find("]]>") != npos) return true;  // Go: an error in text; allowed in quotes
            // Ending inside an entity reference (&am), Go drops the whole last text node, not just the reference.
            if (e == n && text.rfind('&') != npos && text.find(';', text.rfind('&')) == npos) return true;
            i = e;
            continue;
        }
        std::string_view r = s.substr(i);
        auto starts = [&r, truncated](std::string_view p) {
            if (r.substr(0, p.size()) == p) return 1;
            return truncated && r.size() < p.size() && p.substr(0, r.size()) == r ? -1 : 0;  // cut inside p
        };
        int comment = starts("<!--"), cdata = starts("<![CDATA[");
        if (comment < 0 || cdata < 0) break;
        if (comment) {
            size_t e = s.find("--", i + 4);  // Go: only the end of a comment may hold "--"
            if (e == npos || e + 2 == n) return false;
            if (s[e + 2] != '>') return true;
            i = e + 3;
            continue;
        }
        if (cdata) {
            size_t e = s.find("]]>", i + 9);
            // Go fails at EOF inside CDATA, unlike an unclosed tag or comment.
            if (++pieces > 1 || e == npos) return true;
            i = e + 3;
            continue;
        }
        if (r.substr(0, 2) == "<!") return true;  // DOCTYPE and its entities: XmlDocument expands them, Go does not
        if (r.substr(0, 2) == "<?") {
            size_t t = SkipXmlName(s, i + 2);  // the target
            if (t == kBad) return true;
            if (t == kCut) return false;
            size_t e = s.find("?>", t);
            // ASMX reads text/xml without a charset as us-ascii, a byte >= 0x80 as '?': "\xA9>" ends it there.
            for (size_t k = i + 2; k < (std::min)(e, n); ++k)
                if (s[k] == '>' && static_cast<unsigned char>(s[k - 1]) >= 0x80) return true;
            if (e == npos) return false;
            if (s.substr(i + 2, t - i - 2) == "xml") {  // Go checks every <?xml?>, not just the declaration
                std::string_view pi = s.substr(t, e - t);
                std::string_view ver = GoProcInst(pi, "version"), enc = GoProcInst(pi, "encoding");
                if ((!ver.empty() && ver != "1.0") || (!enc.empty() && Lower(std::string(enc)) != "utf-8")) return true;
            }
            i = e + 2;
            continue;
        }
        // A tag, read as Go reads it.
        pieces = 0;
        const bool end = i + 1 < n && s[i + 1] == '/';
        std::string_view prefix, local;
        size_t j = SkipXmlQName(s, i + 1 + end, &prefix, &local);
        auto blank = [&] {
            while (j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n')) ++j;
            return j == n;
        };
        if (j == kBad) return true;
        if (j == kCut) return midChar;
        auto cut = [&](const char* close) {  // self-closed, as Go's HTML mode needs for <br> and the like
            if (tail && !end) *tail = close;
            return midChar;
        };
        if (blank()) return cut("/>");
        if (end) {
            if (s[j] != '>') return true;
            // Not Strict, an end tag also closes the open elements inside the one it names; Go fails when it names
            // none, when only the prefix differs, or when one of those it closes declares a namespace.
            for (bool found = false; !found; open.pop_back()) {
                if (open.empty()) return true;
                const Open& top = open.back();
                found = s.substr(top.at, top.local) == local;
                if (found ? s.substr(top.at - (top.prefix ? top.prefix + 1 : 0), top.prefix) != prefix : top.ns) return true;
            }
            i = j + 1;
            continue;
        }
        bool empty = false, ns = false;
        while (s[j] != '>') {
            if (s[j] == '/') {
                if (++j == n) return cut(">");
                if (s[j] != '>') return true;
                empty = true;
                break;
            }
            std::string_view attrPrefix, attr;
            const size_t at = j;
            j = SkipXmlQName(s, j, &attrPrefix, &attr);
            if (j == kCut && !midChar) {  // the start of a name Go refuses would fail the completed tag
                const std::string whole = std::string(s.substr(at)) + '/';
                if (SkipXmlQName(whole, 0, &attrPrefix, &attr) == kBad) return true;
            }
            if (j == kBad) return true;
            if (j == kCut || blank()) return cut("/>");
            ns |= attrPrefix == "xmlns" || (attrPrefix.empty() && attr == "xmlns");
            if (s[j] != '=') continue;  // no value: Go takes the name
            ++j;
            if (blank()) return cut("\"\"/>");
            if (s[j] == '"' || s[j] == '\'') {
                const char q = s[j++];
                while (j < n && s[j] != q && s[j] != '<') ++j;
                if (j == n) return cut(q == '"' ? "\"/>" : "'/>");
                if (s[j++] == '<') return true;
            } else {  // unquoted: these bytes, maybe none
                while (j < n && (IsAlnum(s[j]) || s[j] == '_' || s[j] == ':' || s[j] == '-')) ++j;
            }
            if (blank()) return cut("/>");
        }
        if (!empty) {
            // Go's HTML mode closes these as soon as they open: an end tag after content then fails the document.
            // It compares with strings.EqualFold, where the Kelvin sign is 'k' (and U+017F 's', but no name holds it).
            std::string folded;
            if (local.size() <= 24) folded = Lower(std::string(local));  // the longest is 8 characters, 3 bytes each
            for (size_t at = 0; (at = folded.find("\xE2\x84\xAA", at)) != std::string::npos; ++at) folded.replace(at, 3, 1, 'k');
            for (const char* a : kAutoClose)
                if (folded == a) return true;
            open.push_back({static_cast<unsigned>(local.data() - s.data()), static_cast<unsigned>(prefix.size()),
                            static_cast<unsigned>(local.size()), ns});
        }
        i = j + 1;
    }
    return midChar;
}

// True when s[i], a '<', starts markup rather than text ("a < b", "<3").
bool XmlMarkup(std::string_view s, size_t i) {
    const char c = i + 1 < s.size() ? s[i + 1] : '\0';
    return c == '/' || c == '!' || c == '?' || c == '_' || c == ':' || static_cast<unsigned char>(c) >= 0x80 || (IsAlnum(c) && c > '9');
}

// The offset i, or the nearest one before it that splits neither a character nor a reference.
size_t Boundary(std::string_view s, size_t i) {
    while ((s[i] & 0xC0) == 0x80) --i;
    for (size_t k = 1; k < 10 && s[i - k] != ';'; ++k)  // the longest is "&#1114111;"
        if (s[i - k] == '&') return i - k;
    return i;
}

// Writes the values an application reads from an XML body, well-formed or not, as "<t>text</t>" and "<t v="attribute"/>":
// element names do not matter to Coraza. Every value is decoded and escaped again, never copied, so no input makes the
// document one Go's reader fails on (it would then have no value at all).
// Text is joined as InnerText, XElement.Value and the readers join it: of the whole body, and of each element with two or
// more pieces of text, so that a rule on a value's start, end or word boundary sees it. Over 2 KB only its first and last
// 1 KB: what is further inside has the same neighbours in the body's own value. Each join goes out twice when the two
// differ: without the whitespace-only pieces (XmlDocument's default) and with each run of them as one space.
// Text with a reference to an entity goes out once more without the reference, declared or not: XmlTextReader gives it as a
// node of its own and never checks its declaration, so a loop over the text nodes reads "un&x;ion" as "union".
class XmlValues {
public:
    // all: also the attributes, each piece of text, entities expanded, and the DOCTYPE's quoted values, for a body AppSec's reader
    // would fail on; else the joins only, to go with the body. cut: the elements still open at the end go on in what the
    // application reads. shortcut: a cut page of over 100 unclosed <p> or <li> passes the size limit, leave those out if
    // HTML is posted under a type AppSec does not parse.
    XmlValues(std::string_view body, bool all, bool cut) : all_(all), cut_(cut), cap_((std::max)(body.size() * 16, size_t{16384})) {
        if (body.substr(0, 3) == "\xEF\xBB\xBF") body.remove_prefix(3);
        body_ = body;
    }

    // False when the values pass 16x the body (as in FlatJson; at least 16 KB: an entity makes three passes over a short page),
    // or its entities do, nest over 16 deep, or can come from a parameter entity, or when two DOCTYPEs have an internal subset:
    // only DtdProcessing.Ignore takes that, and each can hide the rest from Walk.
    bool Write(std::string* out) {
        for (;;) {
            if (!Walk(body_, 0)) return false;
            EndNode();
            if (!Segment()) return false;
            for (; !open_.empty(); Pop())
                if (cut_ && !Close()) return false;
            if (runs_ >= (all_ || pass_ == 3 ? 1u : 2u)) {
                if (from_ == 0 && to_ == dense_.size()) values_.resize(at_);  // the root's, maybe only its edges
                // The last Fits() below, before the text is built.
                const size_t more = spaced_.size() != dense_.size() ? spaced_.size() + 7 : 0;
                if (loose_.size() + values_.size() + 2 * dense_.size() + 7 + more > cap_) return false;
                Text(dense_);
                if (spaced_.size() != dense_.size()) Text(spaced_);
            }
            if (!Fits()) return false;
            // XmlDocument drops the blank in "&a; &b;" and keeps "&#32;" (not "&#x20;") alone between two tags (mostly: not after an entity),
            // XElement does the opposite: once more its way, and with entities once with neither kept.
            sent_ = true;
            const int next = again_ && pass_ < (entities_.empty() ? 1 : 2) ? pass_ + 1 : 3;
            if (next < 3 || (refs_ && pass_ < 3 && !repeat_)) {
                pass_ = next;
                doctype_ = false;
            } else if (ignored_ != std::string_view::npos) {
                body_ = body_.substr(ignored_);
                ignored_ = std::string_view::npos;
                names_.clear();  // before entities_: a name can be in an entity's text
                entities_.clear();
                spaces_.clear();
                external_ = false;
                sent_ = again_ = refs_ = false;
                repeat_ = same_;
                pass_ = 0;
            } else {
                break;
            }
            dense_.clear(), spaced_.clear();
            runs_ = segRuns_ = segDense_ = segSpaced_ = work_ = 0;
            gap_ = false;
            from_ = to_ = std::string::npos;
            ref_ = 0;
        }
        *out = loose_ + values_;
        return true;
    }

private:
    enum class Kind { Text, Attribute, Literal };  // Literal: no references in it
    struct Open {
        unsigned dense, spaced, runs;  // where its text starts, and the pieces before it
        bool preserve;                 // xml:space="preserve"
        unsigned* name;                // its count in names_
    };

    static bool Ws(unsigned long c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
    // An xml:space value: .NET takes blanks around it, and refuses the document for anything else but "default".
    static bool Preserve(const std::string& text) { return text.find("preserve") != std::string::npos; }
    bool Fits() const { return loose_.size() + values_.size() + dense_.size() <= cap_; }
    void Text(std::string_view escaped) { values_.append("<t>").append(escaped).append("</t>"); }

    // Appends s to *to, decoded and escaped. In text a known entity's replacement is walked as markup.
    bool Decode(std::string_view s, Kind kind, int depth, std::string* to) {
        for (size_t i = 0; i < s.size();) {
            if (to->size() > cap_) return false;  // entities in an attribute
            unsigned long cp = 0;
            size_t end = 0;  // past a reference
            if (s[i] == '&' && kind != Kind::Literal) {
                if (s.substr(i, 2) == "&#") {
                    end = SkipCharRef(s, i, &cp);
                } else {
                    size_t e = i + 1;
                    while (e < s.size() && (static_cast<unsigned char>(s[e]) >= 0x80 || IsAlnum(s[e]) || s[e] == '_' ||
                                            s[e] == ':' || s[e] == '.' || s[e] == '-'))
                        ++e;
                    const std::string_view name = s.substr(i + 1, e - i - 1);
                    if (e < s.size() && s[e] == ';') {
                        cp = name == "lt" ? '<' : name == "gt" ? '>' : name == "amp" ? '&' : name == "quot" ? '"' : name == "apos" ? '\'' : 0;
                        const auto it = cp ? entities_.end() : entities_.find(name);
                        if (cp) end = e + 1;
                        if (!cp && !name.empty() && kind == Kind::Text && !depth) {
                            refs_ = true;
                            if (pass_ == 3) {
                                if (!Piece(to, false)) return false;
                                EndNode();
                                ref_ = dense_.size() + 1;
                                i = e + 1;
                                continue;
                            }
                        }
                        if (it != entities_.end()) {
                            work_ += it->second.size() + 1;
                            if (depth >= 16 || work_ > cap_) return false;
                            if (kind == Kind::Attribute) {
                                std::string_view value = it->second;
                                if (drop_ && Lossy(value)) value.remove_suffix(1);
                                if (!Decode(value, kind, depth + 1, to)) return false;
                            } else {
                                again_ = true;
                                if (!Piece(to, false)) return false;
                                if (pass_ != 1) EndNode();
                                if (!Walk(it->second, depth + 1)) return false;
                                if (pass_ != 1) EndNode();
                            }
                            i = e + 1;
                            continue;
                        }
                        // Undeclared: libxml2 leaves it out when an external DTD could declare it; XmlDocument refuses the document.
                        if (!cp && external_ && !name.empty()) {
                            i = e + 1;
                            continue;
                        }
                    }
                }
            }
            const size_t len = end ? end - i : Utf8Char(s, i, &cp);
            if (!len || !XmlChar(cp)) *to += "\xEF\xBF\xBD";
            else if (cp == '&') *to += "&amp;";
            else if (cp == '<') *to += "&lt;";
            else if (cp == '>') *to += "&gt;";
            else if (cp == '"' && kind == Kind::Attribute) *to += "&quot;";
            else if (end && (cp >= 0x80 || (Ws(cp) && !pass_ && s[i + 2] != 'x'))) *to += "&#" + std::to_string(cp) + ";";
            else if (end) *to += static_cast<char>(cp);
            else to->append(s.substr(i, len));
            i += len ? len : 1;
        }
        return true;
    }

    // Moves a piece of text, escaped, into the text node being read. False when it cannot fit: Write adds all the text to
    // values_ at the end, in both readings, so the last Fits() would fail too, but only after entities had filled the memory.
    bool Piece(std::string* text, bool cdata) {
        if (text->empty()) return true;
        const bool preserve = pass_ != 3 && !open_.empty() && open_.back().preserve;  // blanks are no text node there either
        if (!cdata && !node_ && !preserve && text->find_first_not_of(" \t\r\n") == std::string::npos) {
            blank_ = true;
        } else {
            if (loose_.size() + values_.size() + dense_.size() + spaced_.size() + 2 * text->size() > cap_) return false;
            again_ |= !node_ && text->find_first_not_of(" \t\r\n&#;01239") == std::string::npos && text->find("&#") != std::string::npos;
            if (gap_) spaced_ += ' ';
            if (blank_) dense_ += ' ', spaced_ += ' ';
            runs_ += !node_;
            gap_ = blank_ = false;
            node_ = true;
            dense_ += *text;
            spaced_ += *text;
        }
        text->clear();
        return true;
    }

    void EndNode() {
        gap_ |= blank_;
        blank_ = node_ = false;
    }

    void Edges(const std::string& s, size_t from) {
        const std::string_view all = s;
        if (s.size() - from <= 2048) return Text(all.substr(from));
        Text(all.substr(from, Boundary(s, from + 1024) - from));
        Text(all.substr(Boundary(s, s.size() - 1024)));
    }

    // The text since these offsets, unless it is what went out last (an element whose text is all in one child), or pass 3
    // left no reference out of it.
    bool Emit(size_t dense, size_t spaced) {
        if ((dense == from_ && dense_.size() == to_) || (pass_ == 3 && ref_ <= dense)) return true;
        from_ = dense, to_ = dense_.size(), at_ = values_.size();
        Edges(dense_, dense);
        if (spaced_.size() - spaced != dense_.size() - dense) Edges(spaced_, spaced);
        return Fits();
    }
    bool Close() { return runs_ - open_.back().runs < (pass_ == 3 ? 1u : 2u) || Emit(open_.back().dense, open_.back().spaced); }
    void Pop() {
        --*open_.back().name;
        open_.pop_back();
    }
    // The text between two tags: one value to a reader, whatever comments and CDATA sections it is made of.
    bool Segment() { return (!all_ && pass_ != 3) || runs_ == segRuns_ || Emit(segDense_, segSpaced_); }

    // .NET leaves out the '&' or CR at the end of an entity's replacement text in the default of an attribute.
    static bool Lossy(std::string_view replacement) { return !replacement.empty() && (replacement.back() == '&' || replacement.back() == '\r'); }

    bool Attribute(std::string_view v) {
        if (sent_) return true;
        std::string text;
        if (!Decode(v, Kind::Attribute, 0, &text)) return false;
        if (text.empty()) return Fits();
        loose_.reserve(loose_.size() + text.size() + 10);  // else the last append can double it while text is still there
        loose_.append("<t v=\"").append(text).append("\"/>");
        return Fits();
    }

    bool Walk(std::string_view s, int depth) {
        const size_t n = s.size();
        auto past = [&s, n](std::string_view end, size_t i) {
            i = s.find(end, i);
            return i == std::string_view::npos ? n : i + end.size();
        };
        std::string text;
        for (size_t i = 0; i < n;) {
            if (s[i] != '<' || !XmlMarkup(s, i)) {
                if (s[i] == '<' && i + 1 == n) return true;  // cut before its name
                const size_t e = (std::min)(s.find('<', i + 1), n);
                if (!Decode(s.substr(i, e - i), Kind::Text, depth, &text)) return false;
                if (!Piece(&text, false)) return false;
                i = e;
                continue;
            }
            if (s[i + 1] != '!' && s[i + 1] != '?') {
                if (!Tag(s, &i)) return false;
                continue;
            }
            EndNode();
            if (s[i + 1] == '?') {
                i = past("?>", i + 2);
            } else if (s.substr(i, 4) == "<!--") {
                i = past("-->", i + 4);
            } else if (s.substr(i, 9) == "<![CDATA[") {
                const size_t b = i + 9, e = (std::min)(s.find("]]>", b), n);
                Decode(s.substr(b, e - b), Kind::Literal, depth, &text);
                if (!Piece(&text, true)) return false;
                EndNode();
                i = (std::min)(e + 3, n);
            } else if (depth || s.substr(i, 9) != "<!DOCTYPE") {
                i = past(">", i);
            } else if (!Doctype(s, &i)) {
                return false;
            }
        }
        return true;
    }

    bool Tag(std::string_view s, size_t* at) {
        const size_t n = s.size();
        const bool end = s[*at + 1] == '/';
        size_t j = *at + 1 + end;
        auto name = [&] {
            const size_t b = j;
            while (j < n && !Ws(s[j]) && s[j] != '/' && s[j] != '>' && s[j] != '=') ++j;
            return s.substr(b, j - b);
        };
        auto blank = [&] {
            while (j < n && Ws(s[j])) ++j;
            return j == n;
        };
        EndNode();
        if (!Segment()) return false;
        if (end) {
            // Elements it closes besides its own (HTML's "<p>a<br>b</p>") are no value to an XML reader, which stops there.
            const auto it = names_.find(name());
            if (it != names_.end() && it->second) {
                while (open_.back().name != &it->second) Pop();
                if (!Close()) return false;
                Pop();
            }
            j = (std::min)(s.find('>', j), n);
        } else {
            const std::string_view element = name();
            const auto space = spaces_.find(element);
            bool preserve = space == spaces_.end() ? !open_.empty() && open_.back().preserve : space->second;
            for (;;) {
                while (j < n && (Ws(s[j]) || s[j] == '/')) ++j;
                if (j == n || s[j] == '>') break;
                const std::string_view attr = name();
                if (blank()) break;
                if (s[j] != '=') continue;
                ++j;
                if (blank()) break;
                const size_t b = j;
                std::string_view v;
                if (s[j] == '"' || s[j] == '\'') {
                    j = (std::min)(s.find(s[b], b + 1), n);
                    v = s.substr(b + 1, j - b - 1);
                    j += j < n;
                } else {
                    while (j < n && !Ws(s[j]) && s[j] != '>') ++j;
                    v = s.substr(b, j - b);
                }
                if (attr == "xml:space") {
                    std::string text;
                    if (!Decode(v, Kind::Attribute, 0, &text)) return false;
                    preserve = Preserve(text);
                }
                if (all_ && !Attribute(v)) return false;
            }
            if (s[j - 1] != '/') {
                // 24 bytes for "<a>" is 8 times the body: only tags from entities can be more.
                if (open_.size() * sizeof(Open) > cap_ / 2) return false;
                unsigned* count = &names_[element];
                ++*count;
                open_.push_back({static_cast<unsigned>(dense_.size()), static_cast<unsigned>(spaced_.size() + gap_),
                                 static_cast<unsigned>(runs_), preserve, count});
            }
        }
        segDense_ = dense_.size(), segSpaced_ = spaced_.size() + gap_, segRuns_ = runs_;
        *at = (std::min)(j + 1, n);
        return true;
    }

    // An attack to the CRS (941130) for the word in it.
    static bool XhtmlId(std::string_view id) {
        return id == "-//W3C//DTD XHTML 1.0 Strict//EN" || id == "-//W3C//DTD XHTML 1.0 Transitional//EN" ||
               id == "-//W3C//DTD XHTML 1.0 Frameset//EN" || id == "-//W3C//DTD XHTML 1.1//EN";
    }

    // Past the DOCTYPE at s[*at], its internal subset read as far as it gives the document text: entities and default
    // attribute values. shortcut: what an external DTD or entity adds is not read (the client chose that URL), rules see
    // the URL only, let the application refuse DTDs.
    bool Doctype(std::string_view s, size_t* at) {
        const size_t n = s.size();
        size_t i = *at + 9;
        std::vector<std::string_view> defaults;
        // Its values only: "<!DOCTYPE" in a value is an attack to the CRS (941100), and every HTML page starts with it.
        auto show = [&](std::string_view v) {
            if (!all_ || sent_ || v.empty()) return;
            std::string text;
            Decode(v, Kind::Literal, 0, &text);
            loose_.append("<t>").append(text).append("</t>");
        };
        auto literal = [&] {  // the quoted value at s[i]
            const size_t b = i + 1, e = (std::min)(s.find(s[i], b), n);
            i = (std::min)(e + 1, n);
            return s.substr(b, e - b);
        };
        auto quote = [&] { return i < n && (s[i] == '"' || s[i] == '\''); };
        auto token = [&] {
            while (i < n && Ws(s[i])) ++i;
            const size_t b = i;
            while (i < n && !Ws(s[i]) && s[i] != '>' && !quote()) ++i;
            return s.substr(b, i - b);
        };
        for (bool subset = false; i < n && (subset || s[i] != '>');) {
            if (!subset) {
                if (quote()) {
                    external_ = true;
                    const std::string_view id = literal();
                    if (!XhtmlId(id)) show(id);
                } else if (s[i++] == '[') {
                    if (doctype_) return false;
                    subset = doctype_ = true;
                    ignored_ = IgnoredSubset(s, i);
                }
            } else if (s[i] == ']') {
                subset = false;
                ++i;
            } else if (s[i] == '%') {  // a parameter entity: it can declare anything
                return false;
            } else if (s[i] != '<') {
                ++i;
            } else if (s.substr(i, 4) == "<!--" || s.substr(i, 2) == "<?") {
                const bool comment = s[i + 1] == '!';
                const size_t e = s.find(comment ? "-->" : "?>", i + (comment ? 4 : 2));
                i = e == std::string_view::npos ? n : e + (comment ? 3 : 2);
            } else {
                const bool entity = s.substr(i, 8) == "<!ENTITY", attlist = s.substr(i, 9) == "<!ATTLIST";
                i += entity ? 8 : attlist ? 9 : 1;
                const std::string_view name = token();
                if (entity) {
                    std::string value;  // empty for an external one, as readers that do not fetch it take it (and for "% name")
                    if (token().empty() && quote()) {
                        value = Replacement(literal());
                        show(value);
                        lossy_ |= Lossy(value);
                    }
                    entities_.emplace(name, value);
                }
                std::string_view attr;  // of an ATTLIST: the attribute being declared
                while (i < n && s[i] != '>') {
                    if (!quote()) {
                        const std::string_view word = token();
                        const bool none = word == "#IMPLIED" || word == "#REQUIRED";
                        if (none && attr == "xml:space") spaces_.emplace(name, false);
                        if (none || attr.empty()) attr = none ? std::string_view() : word;
                        continue;
                    }
                    const std::string_view v = literal();
                    if (!attlist) {
                        show(v);
                        continue;
                    }
                    defaults.push_back(v);
                    std::string text;
                    if (attr == "xml:space") spaces_.emplace(name, Decode(v, Kind::Attribute, 0, &text) && Preserve(text));
                    attr = {};
                }
                i += i < n;
            }
        }
        *at = i = (std::min)(i + 1, n);
        same_ |= ignored_ == i;
        // It ends there to that reader too, which then differs only in having no default xml:space.
        if (ignored_ == i && std::none_of(spaces_.begin(), spaces_.end(), [](const auto& e) { return e.second; })) ignored_ = std::string_view::npos;
        if (!all_ || sent_) return true;
        for (std::string_view v : defaults) {
            if (!Attribute(v)) return false;
            drop_ = lossy_;
            const bool ok = !drop_ || Attribute(v);
            drop_ = false;
            if (!ok) return false;
        }
        return Fits();
    }

    // Past the DOCTYPE whose internal subset starts at s[i], as XmlReader with DtdProcessing.Ignore finds its end: at the first
    // ']' outside quotes, even in a comment or a declaration. npos when that reader refuses the document there.
    static size_t IgnoredSubset(std::string_view s, size_t i) {
        for (char in = 0; i < s.size(); ++i) {  // in: the quote it is in, '-' for a comment, '?' for a processing instruction
            const char c = s[i];
            if (c == ']' && in != '"' && in != '\'') {
                i = s.find_first_not_of(" \t\r\n", i + 1);
                return i != std::string_view::npos && s[i] == '>' ? i + 1 : std::string_view::npos;
            }
            if (in) {
                if (in == '-' ? s.substr(i, 3) == "-->" : in == '?' ? s.substr(i, 2) == "?>" : c == in) in = 0;
            } else if (c == '"' || c == '\'') {
                in = c;
            } else if (s.substr(i, 4) == "<!--") {
                in = '-';
                i += 3;
            } else if (s.substr(i, 2) == "<?") {
                in = '?';
                ++i;
            }
        }
        return std::string_view::npos;
    }

    // An entity's replacement text: character references are read once in its declaration, and what they give is read again
    // where the entity is used ("&#38;#108;" is "l"). One over U+007F means the same either way.
    static std::string Replacement(std::string_view v) {
        std::string out;
        for (size_t i = 0; i < v.size();) {
            unsigned long cp = 0;
            size_t e = v.substr(i, 2) == "&#" ? SkipCharRef(v, i, &cp) : 0;
            if (e && cp < 0x80) {
                out += static_cast<char>(cp);
            } else {
                if (!e) e = i + 1;
                out += v.substr(i, e - i);
            }
            i = e;
        }
        return out;
    }

    const bool all_, cut_;
    const size_t cap_;
    std::string_view body_;
    std::map<std::string_view, std::string> entities_;  // general; the first declaration counts
    std::map<std::string_view, bool> spaces_;           // the elements with an xml:space default: "preserve"; the first counts
    std::map<std::string_view, unsigned> names_;        // how many elements of a name are open
    std::vector<Open> open_;
    std::string loose_;                                      // the DOCTYPE and the attributes
    std::string values_;                                     // the texts
    std::string dense_, spaced_;                             // the body's text so far, escaped, in both readings
    size_t runs_ = 0;                                        // the pieces of text in it
    size_t segDense_ = 0, segSpaced_ = 0, segRuns_ = 0;      // where the text since the last tag starts
    size_t from_ = std::string::npos, to_ = from_, at_ = 0;  // the last text sent: its place in dense_ and in values_
    size_t work_ = 0;                                        // bytes of entity text read
    bool gap_ = false;                                       // a blank node since the last piece: a space to spaced_ only
    bool blank_ = false, node_ = false;                      // the text node so far is whitespace only, is in the text
    int pass_ = 0;                                           // 1, 2: another reading of blanks; again_: it can differ
    bool again_ = false;
    bool refs_ = false;                                      // the text has a reference to an entity: pass 3 leaves them out
    size_t ref_ = 0;                                         // in pass 3: one past the last one's place in dense_, 0: none
    bool same_ = false, repeat_ = false;                     // the document goes on at ignored_ in both walks: one pass 3 will do
    bool sent_ = false;                                      // loose_ is complete
    bool lossy_ = false, drop_ = false;                      // see Lossy: an entity is, leave it out
    bool doctype_ = false;                                   // one with an internal subset was read
    bool external_ = false;                                  // one with an external id was read
    size_t ignored_ = std::string_view::npos;                // where the document goes on to DtdProcessing.Ignore, if it can differ
};

// Cuts a values document into XML readings of at most limit bytes, between two values. A longer value goes in a CDATA section,
// where nothing grows ("]]>" as "]] >", a byte that is no UTF-8 as '?'), so only entities can make it too long: false, as when
// it takes more than kMaxReadings.
bool XmlReadings(std::string_view values, size_t limit, std::vector<Reading>* out) {
    while (!values.empty()) {
        size_t n = values.size() <= limit ? values.size() : values.rfind("<t", limit);  // a '<' only starts a tag
        std::string text(values.substr(0, n));
        if (!n) {
            n = (std::min)(values.find("<t", 1), values.size());
            const bool attribute = values[2] == ' ';
            const std::string_view v = values.substr(attribute ? 6 : 3, n - (attribute ? 9 : 7));
            text = "<t><![CDATA[";
            for (size_t i = 0; i < v.size();) {
                static const std::pair<std::string_view, const char*> kShort[] = {
                    {"&amp;", "&"}, {"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"\xEF\xBF\xBD", "?"}};
                const auto it = std::find_if(std::begin(kShort), std::end(kShort), [&](const auto& s) { return v.substr(i, s.first.size()) == s.first; });
                if (it != std::end(kShort)) {
                    if (*it->second == '>' && EndsWith(text, "]]")) text += ' ';
                    text += it->second;
                    i += it->first.size();
                } else if (v[i] == '&') {
                    unsigned long cp = 0;
                    std::string pct;
                    i = SkipCharRef(v, i, &cp);
                    AppendPctUtf8(&pct, cp);
                    text += DecodeName(pct);
                } else {
                    text += v[i++];
                }
            }
            text += "]]></t>";
        }
        if (out->size() == kMaxReadings || text.size() > limit) return false;
        out->push_back({"", std::move(text), "application/xml"});
        values.remove_prefix(n);
    }
    return true;
}

bool IsXmlType(const std::string& sent) { return StartsWithI(sent, "application/xml") || StartsWithI(sent, "text/xml"); }
}  // namespace

size_t Utf8CutLength(std::string_view s) {
    for (size_t k = 1; k <= 3 && k <= s.size(); ++k) {
        unsigned char c = static_cast<unsigned char>(s[s.size() - k]);
        if ((c & 0xC0) == 0x80) continue;  // continuation byte: look further back for its lead
        size_t need = c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        return need > k ? s.size() - k : s.size();
    }
    return s.size();
}

bool JsonCopy(const std::string& contentType, std::string_view body, bool truncated, size_t limit, std::string* out) {
    JsonNames found;
    if (truncated) body = body.substr(0, limit - 1);  // room for the quote below
    if (!StartsWithI(Trim(AppsecContentType(Trim(contentType))), "application/json") || UnsafeJson(body, truncated, &found)) return true;
    std::string closed;
    if (found.cut) {
        closed.assign(body.substr(0, found.cut)).append("\"");
        body = closed;
    }
    const auto& hidden = found.hidden;
    if (hidden.empty()) {
        if (found.cut) *out = std::move(closed);
        return true;
    }
    if (found.merge || found.entries + hidden.size() > 1000) {
        // Apart they would take the body over SecArgumentsLimit or the budget: every unusual name once, in one member.
        std::sort(found.odd.begin(), found.odd.end());
        found.odd.erase(std::unique(found.odd.begin(), found.odd.end()), found.odd.end());
        std::string member = "\"";
        for (std::string_view name : found.odd) member.append(name).append(",");
        member.back() = '"';
        member += ":\"\",";
        if (member.size() > limit - (std::min)(limit, body.size())) return false;
        out->assign(body.substr(0, hidden[0].first)).append(member).append(body.substr(hidden[0].first));
        return true;
    }
    size_t size = body.size(), at = 0;
    for (const auto& k : hidden) size += k.second - k.first + 4;
    if (size > limit) return false;
    std::string copy;
    copy.reserve(size);
    for (const auto& k : hidden) {
        copy += body.substr(at, k.second - at);  // up to and with the key
        copy += ":\"\",";
        at = k.first;  // and the member itself
    }
    copy += body.substr(at);
    *out = std::move(copy);
    return true;
}

bool XmlCopy(const std::string& contentType, std::string_view body, bool truncated, size_t limit, std::string* out,
             std::vector<Reading>* rest) {
    std::string values, tail;
    if (!IsXmlType(Trim(AppsecContentType(Trim(contentType)))) || UnsafeXml(body, truncated, &tail)) return true;
    if (!XmlValues(body, false, truncated).Write(&values)) return false;
    if (values.size() > limit - (std::min)(limit, body.size() + tail.size())) {
        if (!XmlReadings(values, limit, rest)) return false;
        values.clear();
    }
    if (!values.empty() || !tail.empty()) out->assign(values).append(body).append(tail);
    return true;
}

bool UnsafeStructuredBody(const std::string& contentType, std::string_view body, bool truncated) {
    if (body.empty()) return false;
    std::string sent = Trim(AppsecContentType(Trim(contentType)));
    if (StartsWithI(sent, "application/json")) return UnsafeJson(body, truncated);
    if (IsXmlType(sent)) return UnsafeXml(body, truncated);
    return false;
}

std::string SniffBodyType(const std::string& contentType, std::string_view* inspected) {
    const std::string sent = Trim(AppsecContentType(Trim(contentType)));
    if (StartsWithI(sent, "application/json") || StartsWithI(sent, "multipart")) return "";
    const bool xml = IsXmlType(sent);
    std::string_view body = *inspected;
    if (body.substr(0, 3) == "\xEF\xBB\xBF") body.remove_prefix(3);  // .NET's readers skip it, AppSec's JSON parser fails on it
    std::string type;
    const size_t i = body.find_first_not_of(" \t\r\n");
    const char c = i == std::string_view::npos ? '\0' : body[i];
    if (c == '{' || c == '[') {
        JsonNames found;
        // Over SecArgumentsLimit (1000) AppSec would block, as JSON, a body that passes as text.
        if (!UnsafeJson(body, false, &found) && found.entries + !found.hidden.empty() <= 1000) type = "application/json";
    } else if (c == '<' && !xml && !UnsafeXml(body, false)) {
        type = "application/xml";
    }
    if (!type.empty()) *inspected = body;
    return type;
}

// The body as UTF-8 when DataContractJsonSerializer reads it as UTF-16 without a mark (one of its first two bytes is NUL; the
// same with '<' is a detection, see UnsafeBodyEncoding), else "".
static std::string FromUtf16(std::string_view body) {
    if (body.size() < 2 || !body[0] == !body[1]) return "";
    const size_t low = body[0] ? 0 : 1;
    std::wstring w(body.size() / 2, L'\0');
    for (size_t i = 0; i < w.size(); ++i)
        w[i] = static_cast<wchar_t>(static_cast<unsigned char>(body[2 * i + low]) | static_cast<unsigned char>(body[2 * i + 1 - low]) << 8);
    std::string out(3 * w.size(), '\0');
    out.resize(WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], static_cast<int>(out.size()), nullptr, nullptr));
    return out;
}

// The body as UTF-8 when Python's json.loads reads it as UTF-32 without a mark, else "".
static std::string FromUtf32(std::string_view body) {
    if (body.size() < 4 || body[1] || (body[0] && (body[2] || body[3]))) return "";
    const size_t flip = body[0] ? 3 : 0;  // little-endian
    std::string pct;
    for (size_t i = 0; i + 4 <= body.size(); i += 4) {
        unsigned long cp = 0;
        for (size_t k = 0; k < 4; ++k) cp = cp << 8 | static_cast<unsigned char>(body[i + (k ^ flip)]);
        AppendPctUtf8(&pct, cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) ? 0xFFFD : cp);
    }
    return DecodeName(pct);
}

// The readings of a body under a type its content does not say.
static bool TypedReadings(const std::string& contentType, std::string_view body, bool bodyCut, size_t limit, std::vector<Reading>* out) {
    std::string_view typed = body;
    const std::string type = bodyCut ? std::string() : SniffBodyType(contentType, &typed);
    if (!type.empty()) {
        const size_t at = out->size();
        out->push_back({"", "", type});
        std::string copy;
        if (!JsonCopy(type, typed, false, limit, &copy) || !XmlCopy(type, typed, false, limit, &copy, out)) return false;
        if (copy.empty()) copy = typed;
        if (copy.size() > limit) return false;  // UTF-16 can grow by half
        (*out)[at].body = std::move(copy);
        return true;
    }
    const std::string sent = Trim(AppsecContentType(Trim(contentType)));
    if (StartsWithI(sent, "application/json") || StartsWithI(sent, "multipart")) return true;
    typed.remove_prefix(SkipBlanks(typed, 0));  // as a StreamReader and string.Trim() do
    if (typed.empty() || typed[0] != '<' || !XmlMarkup(typed, 0)) return FlatJson(typed, limit).Write(out);
    if (IsXmlType(sent)) return true;
    std::string values;
    if (!XmlValues(typed, true, bodyCut).Write(&values)) return false;  // its buffers are gone before the readings are made
    return XmlReadings(values, limit, out);
}

bool ExtraReadings(const RequestInfo& ri, const Headers& headers, std::string_view body, bool bodyCut, size_t limit,
                   unsigned allow, std::string* copy, std::vector<Reading>* out) {
    std::string contentType;
    for (const auto& h : headers)
        if (Lower(h.first) == "content-type") contentType = h.second;
    copy->clear();
    out->clear();
    const std::string_view query = std::string_view(ri.uri).substr((std::min)(ri.uri.find('?'), ri.uri.size() - 1) + 1);
    std::vector<Reading> lists;
    size_t jarBytes = 0;
    bool spent = false;
    QueryCopy(query, headers, ri.script, &lists, &jarBytes, &spent);
    if (DecodeName(EscapeStrayPercent(query)).find("][") != std::string::npos) {
        // MVC's "x.index" pair in the body also names pairs of the query.
        bool index = IsFormUrlencoded(contentType) && HasIndex(EscapeStrayPercent(body, false));
        Fields fields;
        if (!UnsafeMultipart(contentType, body, bodyCut, &fields))
            for (const Field& f : fields) index = index || IndexName(f.name);
        ArgList without, with;
        without.args = with.args = EscapeStrayPercent(query);
        AddViews(&without, query, 0, true, false, limit);
        if (index) AddViews(&with, query, 0, true, true, limit);
        for (const std::string& view : with.views)
            if (std::find(without.views.begin(), without.views.end(), view) == without.views.end()) lists.push_back({view, "", ""});
    }
    bool ok = !spent && lists.size() <= kMaxReadings;
    for (const Reading& list : lists)
        if (out->size() < kMaxReadings) out->push_back({std::string(NoAmp(list.query)), "", "", list.cookies});
    if (body.empty()) return ok;
    std::vector<Reading> rest;
    if (IsFormUrlencoded(contentType))
        ok = ok && FormCopy(body, query, headers, limit, copy, ri.script, &rest);
    else
        ok = ok && MultipartCopy(contentType, body, bodyCut, query, headers, limit, copy, ri.script, &rest) &&
             JsonCopy(contentType, body, bodyCut, limit, copy) &&
             ((allow & kCheckStructured) || XmlCopy(contentType, body, bodyCut, limit, copy, &rest));
    const std::string wide = FromUtf16(body), wider = FromUtf32(body);  // both: "{" and a NUL starts either
    const std::string_view bodies[] = {body, wide, wider};
    for (std::string_view b : bodies) ok = ok && TypedReadings(contentType, b, bodyCut, limit, &rest);
    ok = ok && out->size() + rest.size() <= kMaxReadings;
    if (ok) {
        out->insert(out->end(), std::make_move_iterator(rest.begin()), std::make_move_iterator(rest.end()));
    } else {
        copy->clear();
        // Padding that makes the copy fail must not hide, under allow=form_copy, a body sent under another type.
        for (std::string_view b : bodies) {
            const std::string type = bodyCut ? std::string() : SniffBodyType(contentType, &b);
            if (!type.empty() && b.size() <= limit && out->size() < kMaxReadings) out->push_back({"", std::string(b), type});
        }
    }
    return ok;
}

bool NeedsSecondLook(const Look& first, const Look& now, bool compareHeaders) {
    // Field by field: a decoded path "/a?id=1" without a query is not the path "/a" with one.
    auto differ = [](const Headers& a, const Headers& b) {
        auto next = [](const Headers& h, size_t i) {  // URL Rewrite adds X-Original-URL to every request it changes
            while (i < h.size() && Lower(h[i].first) == "x-original-url") ++i;
            return i;
        };
        size_t i = next(a, 0), j = next(b, 0);
        for (; i < a.size() && j < b.size() && a[i] == b[j]; i = next(a, i + 1)) j = next(b, j + 1);
        return i < a.size() || j < b.size();
    };
    return now.raw_path != first.raw_path || now.query != first.query || (now.script & ~first.script) != 0 ||
           std::any_of(now.paths.begin(), now.paths.end(), [&first](const std::string& p) {
               return std::find(first.paths.begin(), first.paths.end(), p) == first.paths.end();
           }) ||
           (compareHeaders && differ(first.headers, now.headers));
}

bool PrematureEof(unsigned long contentLength, bool chunked, unsigned long bodyLen) {
    return !chunked && bodyLen < contentLength;
}

}  // namespace csb
