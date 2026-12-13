#include "logic.h"

#include <cstdlib>
#include <sstream>

namespace csb {
namespace {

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

// Values go into an HTTP header block: drop control bytes, and send bytes >= 0x80 as %XX so the
// block is 7-bit ASCII (WinHTTP narrows it through the ANSI code page and fails the whole request
// on a char that code page cannot hold, which a client could use to skip inspection).
std::string HeaderValue(const std::string& s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (char c : s) {
        unsigned char u = static_cast<unsigned char>(c);
        if (IsCtl(c)) continue;
        if (u >= 0x80) {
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

// RFC 7230 token (tchar): what a header field name may contain.
bool IsToken(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s) {
        bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alnum && std::string("!#$%&'*+-.^_`|~").find(c) == std::string::npos) return false;
    }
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
    auto err = [&](const std::string& m) { if (errors) errors->push_back("line " + std::to_string(n) + ": " + m); };
    while (std::getline(in, line)) {
        ++n;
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
        } else if (key == "appsec_failure_action") {
            std::string l = Lower(val);
            if (l == "passthrough") c.failure_blocks = false;
            else if (l == "ban") c.failure_blocks = true;
            else err("appsec_failure_action must be passthrough or ban");
        } else if (key == "log_only") {
            if (!ParseBool(val, &c.log_only)) err("log_only must be true or false");
        } else if (key == "max_body_bytes") {
            if (!ParseUInt(val, 0, 16 * 1024 * 1024, &c.max_body_bytes)) err("max_body_bytes must be 0-16777216");
        } else {
            err("unknown key '" + key + "'");
        }
    }
    return c;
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

std::string BuildAppsecHeaders(const RequestInfo& r, const Headers& original, const std::string& apiKey) {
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
    add("X-Crowdsec-Appsec-Uri", EscapeStrayPercent(uri));
    add("X-Crowdsec-Appsec-Host", r.host);
    add("X-Crowdsec-Appsec-Verb", r.verb);
    add("X-Crowdsec-Appsec-Api-Key", apiKey);
    add("X-Crowdsec-Appsec-User-Agent", r.user_agent);
    add("X-Crowdsec-Appsec-Http-Version", std::to_string(r.http_version));

    // Host and User-Agent travel in the X-Crowdsec-Appsec-* headers; WinHTTP sets its own
    // Host/Content-Length; hop-by-hop headers must not reach the AppSec connection.
    static const char* const skip[] = {"host", "user-agent", "content-length", "connection", "keep-alive",
                                       "transfer-encoding", "te", "trailer", "upgrade", "expect",
                                       "proxy-connection"};
    for (const auto& h : original) {
        std::string name = Lower(h.first);
        if (!IsToken(h.first)) continue;
        if (StartsWithI(name, "x-crowdsec-appsec-")) continue;  // client must not set our verdict inputs
        bool skipped = false;
        for (const char* s : skip) skipped |= (name == s);
        if (skipped) continue;
        // Never drop a header for its value: IIS and ASP.NET still use it (ASP.NET prefix-matches
        // Content-Type), so AppSec must see it too, minus the control bytes AppSec would reject.
        b += h.first + ": " + HeaderValue(h.second) + "\r\n";
    }
    return b;
}

namespace {

// Value of the 4 hex digits at s[i], or -1.
long Hex4(const std::string& s, size_t i) {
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

}  // namespace

std::string EscapeStrayPercent(const std::string& uri, bool escapeHash) {
    std::string out;
    for (size_t i = 0; i < uri.size(); ++i) {
        char c = uri[i];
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
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            long lo = (i + 7 < uri.size() && uri[i + 6] == '%' && uri[i + 7] == 'u') ? Hex4(uri, i + 8) : -1;
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                used = 12;
            } else {
                cp = -1;
            }
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            cp = -1;  // lone low surrogate
        }
        if (cp < 0) {
            out += "%25";
            continue;
        }
        AppendPctUtf8(&out, static_cast<unsigned long>(cp));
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

bool NeedsCookedCheck(const std::string& rawPath, const std::string& cookedUtf8) {
    std::string d;
    for (size_t i = 0; i < rawPath.size(); ++i) {
        char c = rawPath[i];
        if (c == '%' && i + 2 < rawPath.size() && HexVal(rawPath[i + 1]) >= 0 && HexVal(rawPath[i + 2]) >= 0) {
            d += static_cast<char>(HexVal(rawPath[i + 1]) * 16 + HexVal(rawPath[i + 2]));
            i += 2;
        } else {
            d += c;  // a backslash stays: http.sys reads it as '/', so it needs the cooked check
        }
    }
    return d != cookedUtf8;
}

Verdict MapStatus(unsigned status) {
    if (status == 200) return Verdict::Allow;
    if (status == 403) return Verdict::Block;
    return Verdict::Failure;  // 401 bad key, 500 engine error, 0 timeout/unreachable, anything unexpected
}

bool IsFormUrlencoded(const std::string& contentType) {
    return StartsWithI(Trim(contentType), "application/x-www-form-urlencoded");  // ASP.NET prefix-matches too
}

namespace {
bool SafeCharset(const std::string& lower) {
    return lower == "utf-8" || lower == "us-ascii" || lower == "iso-8859-1" || lower == "windows-1252";
}
}  // namespace

bool UnsafeBodyCharset(const std::string& contentType) {
    // ASP.NET skips any Char.IsWhiteSpace (U+0085, U+00A0, CR, LF...) around '=': a Content-Type with a
    // byte outside printable ASCII plus tab is not parsed here, it is unsafe.
    for (unsigned char u : contentType)
        if (u >= 0x7F || (u < 0x20 && u != '\t')) return true;
    // Looser than ASP.NET's own lookup (any "charset" then '='), so it never finds fewer than ASP.NET.
    std::string l = Lower(contentType);
    int found = 0;
    bool unsafe = false;
    for (size_t at = l.find("charset"); at != std::string::npos; at = l.find("charset", at + 1)) {
        size_t i = l.find_first_not_of(" \t", at + 7);
        if (i == std::string::npos || l[i] != '=') continue;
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
    }
    return unsafe;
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

bool PrematureEof(unsigned long contentLength, bool chunked, unsigned long bodyLen) {
    return !chunked && bodyLen < contentLength;
}

}  // namespace csb
