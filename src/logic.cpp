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

}  // namespace

std::string EscapeStrayPercent(std::string_view uri, bool escapeHash) {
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
    // Aliases .NET's Encoding.GetEncoding also accepts; every name here is an ASCII superset.
    return lower == "utf-8" || lower == "us-ascii" || lower == "iso-8859-1" || lower == "windows-1252" ||
           lower == "utf8" || lower == "ascii" || lower == "latin1" || lower == "cp1252";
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

bool UnsafeBodyEncoding(std::string_view body) {
    // UTF-16/32 byte-order marks and the prefixes XmlReader's DetectEncoding switches to UTF-16/UCS-4 on:
    // a '<' next to a NUL is enough, no declaration needed. A bare 00 00 is not flagged (ICO, MP4...).
    static const std::string_view kPrefixes[] = {
        {"\xFF\xFE", 2},     {"\xFE\xFF", 2},     {"<\0", 2},             {"\0<", 2},
        {"\0\0\xFE\xFF", 4}, {"\0\0\xFF\xFE", 4}, {"\0\0<\0", 4},         {"\0\0\0<", 4}};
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
    return e == std::string::npos || !SafeCharset(decl.substr(i + 1, e - i - 1));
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
bool IsTokenChar(char c) {
    bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    return alnum || std::string("!#$%&'*+-.^_`|~").find(c) != std::string::npos;
}

size_t SkipWs(const std::string& s, size_t i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    return i;
}

size_t TokenEnd(const std::string& s, size_t i) {
    while (i < s.size() && IsTokenChar(s[i])) ++i;
    return i;
}

struct Param {
    std::string name, value;  // name lower-cased
    bool quoted = false;
    size_t start = 0, end = 0;  // index of the name, index just past the value
};

// Reads "; name=value" parameters from s[i] to the end, stricter than Go's mime.ParseMediaType: false on
// anything Go rejects or reads differently from ASP.NET (duplicates, RFC 2231 "name*", backslash escapes).
// fileBackslash allows a backslash in a quoted filename (IE and IE mode send "C:\dir\x.txt"): both still
// see a file, unless it comes before '"' or another backslash, where Go would end the value elsewhere.
bool ParseParams(const std::string& s, size_t i, std::vector<Param>* out, bool fileBackslash = false) {
    for (;;) {
        i = SkipWs(s, i);
        if (i == s.size()) return true;
        if (s[i] != ';') return false;
        i = SkipWs(s, i + 1);
        if (i == s.size()) return true;  // Go ignores a trailing ';'
        size_t e = TokenEnd(s, i);
        if (e == i) return false;
        Param p;
        p.start = i;
        p.name = Lower(s.substr(i, e - i));
        if (p.name.find('*') != std::string::npos) return false;
        // Real headers carry 1-3 parameters; a cap keeps the duplicate check below from going quadratic.
        if (out->size() >= 16) return false;
        for (const Param& q : *out)
            if (q.name == p.name) return false;
        i = SkipWs(s, e);
        if (i == s.size() || s[i] != '=') return false;
        i = SkipWs(s, i + 1);
        if (i < s.size() && s[i] == '"') {
            size_t c = s.find('"', i + 1);
            if (c == std::string::npos) return false;
            p.value = s.substr(i + 1, c - i - 1);
            if (p.value.find('\\') != std::string::npos &&
                !(fileBackslash && p.name == "filename" && p.value.back() != '\\' &&
                  p.value.find("\\\\") == std::string::npos))
                return false;
            p.quoted = true;
            i = c + 1;
        } else {
            e = TokenEnd(s, i);
            if (e == i) return false;
            p.value = s.substr(i, e - i);
            i = e;
        }
        p.end = i;
        out->push_back(p);
    }
}

// One 2- or 3-byte UTF-8 sequence that .NET's Char.IsWhiteSpace (so String.Trim) takes as whitespace.
bool UnicodeWs(const std::string& s) {
    if (s == "\xC2\x85" || s == "\xC2\xA0" || s == "\xE1\x9A\x80" || s == "\xE2\x80\xA8" || s == "\xE2\x80\xA9" ||
        s == "\xE2\x80\xAF" || s == "\xE2\x81\x9F" || s == "\xE3\x80\x80")
        return true;
    return s.size() == 3 && s[0] == '\xE2' && s[1] == '\x80' && static_cast<unsigned char>(s[2]) <= 0x8A;
}

// True when ASP.NET's Trim() could change v. A bare 0x85 or 0xA0 byte counts (NEL and NBSP when the body
// is decoded as Latin-1), even where it ends a longer UTF-8 character.
bool TrimChanges(const std::string& v) {
    if (v.empty()) return false;
    auto ws = [](unsigned char c) { return c <= ' ' || c == 0x85 || c == 0xA0; };
    if (ws(static_cast<unsigned char>(v.front())) || ws(static_cast<unsigned char>(v.back()))) return true;
    for (size_t n = 2; n <= 3 && n <= v.size(); ++n)
        if (UnicodeWs(v.substr(0, n)) || UnicodeWs(v.substr(v.size() - n))) return true;
    return false;
}

// Where ASP.NET's GetAttributeFromHeader finds attr in a lower-cased line, quoted values included: the
// first match with ';', ',' or whitespace before it and '=' or whitespace after it.
size_t AspNetAttr(const std::string& lower, const std::string& attr) {
    for (size_t i = lower.find(attr, 1); i != std::string::npos; i = lower.find(attr, i + attr.size())) {
        size_t n = i + attr.size();
        if (n >= lower.size()) break;
        char p = lower[i - 1], c = lower[n];
        if ((p == ';' || p == ',' || p == ' ' || p == '\t') && (c == '=' || c == ' ' || c == '\t')) return i;
    }
    return std::string::npos;
}

// Where classic ASP.NET's multipart parser (System.Web ExtractValueFromContentDispositionHeader) finds attr
// in a lower-cased line from index from, quoted values included: the first " attr=", else the first
// ";attr=", else the first "attr=". Returns the index of attr itself.
size_t SystemWebAttr(const std::string& lower, size_t from, const std::string& attr) {
    size_t i = lower.find(" " + attr + "=", from);
    if (i == std::string::npos) i = lower.find(";" + attr + "=", from);
    if (i != std::string::npos) return i + 1;
    return lower.find(attr + "=", from);
}

// A part's Content-Disposition line: Go treats a part as a file (its value not in ARGS_POST) when it
// finds a filename, ASP.NET only for a quoted filename="..." (RFC 2231 filename* is unknown to it). Both
// must also read the same field name. *isFile: ASP.NET Core takes the part as a file only when the
// filename is not empty (filename="" is a form field it decodes with the part charset).
bool UnsafeDisposition(const std::string& line, bool* isFile) {
    const size_t n = sizeof("content-disposition") - 1;
    if (line.size() <= n || line[n] != ':') return true;
    for (char ch : line) {
        unsigned char c = static_cast<unsigned char>(ch);
        if ((c < ' ' && c != '\t') || c == 0x7F) return true;
    }
    size_t i = SkipWs(line, n + 1);
    size_t e = TokenEnd(line, i);
    std::vector<Param> ps;
    // Go's Part.FormName() is "" unless the type is form-data; ASP.NET ignores the type.
    if (e == i || Lower(line.substr(i, e - i)) != "form-data" || !ParseParams(line, e, &ps, true)) return true;
    const Param* name = nullptr;
    const Param* file = nullptr;
    for (const Param& p : ps) {
        if (p.name == "name") name = &p;
        if (p.name == "filename") file = &p;
    }
    if (!name || (file && !file->quoted)) return true;
    // System.Web reads a value as quoted only when '"' directly follows '=' (name= "cmd" is "\"cmd\"" there).
    for (const Param* p : {name, file})
        if (p && p->quoted && line[p->end - 3 - p->value.size()] != '=') return true;
    *isFile = file && !file->value.empty();
    // ASP.NET reads an unquoted value up to a space or ',' and trims a quoted one; Go does neither.
    if (name->quoted ? TrimChanges(name->value) : (name->end < line.size() && line[name->end] != ' ')) return true;
    // ASP.NET finds name and filename by text search, quoted values included: the first match must be the
    // parameter Go reads. Its search is culture-sensitive (ligatures, ignorable characters), so no
    // non-ASCII byte may come before the later of the two.
    std::string lower = Lower(line);
    if (AspNetAttr(lower, "name") != name->start ||
        AspNetAttr(lower, "filename") != (file ? file->start : std::string::npos))
        return true;
    size_t last = file && file->start > name->start ? file->start : name->start;
    for (size_t k = 0; k < last; ++k)
        if (static_cast<unsigned char>(line[k]) >= 0x80) return true;
    // System.Web searches differently (" name=" anywhere first), so its first match must be Go's too.
    if (SystemWebAttr(lower, n + 1, "name") != name->start ||
        SystemWebAttr(lower, n + 1, "filename") != (file ? file->start : std::string::npos))
        return true;
    // Its search is culture-sensitive as well (a soft hyphen in "na\xADme=" is ignored): a non-ASCII byte
    // may only sit in the quoted name or filename value, and that value may not hold the '=' every pattern
    // ends with, unless both parameters exist and follow a space: then the first-tried " attr=" pattern
    // matches each real parameter, which (by the check above) comes before any value holding non-ASCII.
    bool spaced = file && line[name->start - 1] == ' ' && line[file->start - 1] == ' ';
    for (size_t k = n + 1; k < line.size(); ++k) {
        if (static_cast<unsigned char>(line[k]) < 0x80) continue;
        const Param* in = nullptr;
        for (const Param* p : {name, file})
            if (p && p->quoted && k >= p->end - 1 - p->value.size() && k < p->end - 1) in = p;
        if (!in || (!spaced && in->value.find('=') != std::string::npos)) return true;
    }
    return false;
}
}  // namespace

bool UnsafeMultipart(const std::string& contentType, std::string_view body) {
    std::string ct = Trim(contentType);
    if (!StartsWithI(ct, "multipart/")) return false;
    size_t i = TokenEnd(ct, 10);
    std::vector<Param> ps;
    if (i == 10 || !ParseParams(ct, i, &ps)) return true;
    const Param* b = nullptr;
    for (const Param& p : ps)
        if (p.name == "boundary") b = &p;
    // RFC 2046 caps a boundary at 70 characters; a longer one only makes the delimiter search below cost
    // body size x boundary length.
    if (b && b->value.size() > 70) return true;
    // ASP.NET searches the header for the text "boundary", quoted values included: the first one must be
    // the parameter Go reads. ASP.NET also trims the value, so it may not start or end with a space.
    if (!b || Lower(ct).find("boundary") != b->start || b->value.empty() || b->value.front() == ' ' ||
        b->value.back() == ' ')
        return true;
    for (char c : b->value) {
        bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alnum && std::string("'()+_,-./:=? ").find(c) == std::string::npos) return true;
    }
    // ASP.NET reads an unquoted value up to a space or ',', Go up to any separator ("x;y": "x;y" vs "x").
    if (!b->quoted && b->end < ct.size() && ct[b->end] != ' ') return true;

    // Delimiter lines, then each part's header block (up to the first empty line). ASP.NET takes a
    // delimiter only as the exact line ("--b" or "--b--", CR optional); Go also takes one followed by
    // spaces or tabs, ends a part at "--b-", and fixes CRLF or LF from the first one, so any other
    // framing could split the body differently. Bytes cut by max_body_bytes are not judged.
    const std::string delim = "--" + b->value;
    std::string_view nl;
    size_t pos = 0;
    while ((pos = body.find(delim, pos)) != std::string_view::npos) {
        size_t start = pos, after = pos + delim.size();
        pos = after;
        if (start != 0 && body[start - 1] != '\n') {
            // Before the first delimiter ASP.NET Core matches "--b" anywhere (no leading CRLF), Go only at a
            // line start, so a mid-line first delimiter opens parts Go skips as preamble.
            if (nl.empty()) return true;
            continue;  // both read it as content
        }
        std::string_view rest = body.substr(after);
        bool final = rest.substr(0, 2) == "--";
        if (final) rest.remove_prefix(2);
        std::string_view want = !nl.empty() ? nl : rest.substr(0, 2) == "\r\n" ? "\r\n" : "\n";
        if (rest.substr(0, want.size()) != want) {
            if (want.substr(0, rest.size()) == rest || rest == "-") break;  // cut by max_body_bytes
            return true;
        }
        if (final) break;  // both stop here
        if (nl.empty())
            nl = want;
        else if (nl.size() == 2 && body[start - 2] != '\r')
            return true;  // a delimiter to ASP.NET, content to Go in CRLF mode
        int dispositions = 0;
        bool file = false, badCharset = false, ended = false;
        size_t ls = after + want.size();
        while (ls < body.size()) {
            size_t le = body.find('\n', ls);
            if (le == std::string_view::npos) break;
            std::string line(body.substr(ls, le - ls));
            ls = le + 1;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) {
                ended = true;
                break;
            }
            // Go folds a line starting with whitespace into the one before and rejects a name that is not
            // a token; ASP.NET does neither. Go decodes Content-Transfer-Encoding: quoted-printable (a raw
            // control byte is then a read error that hides every later field); ASP.NET ignores it.
            size_t colon = TokenEnd(line, 0);
            std::string hname = colon == 0 || colon == line.size() ? std::string() : Lower(line.substr(0, colon));
            if (hname.empty() || line[colon] != ':' || hname == "content-transfer-encoding") return true;
            if (StartsWithI(line, "content-disposition")) {
                if (++dispositions > 1 || UnsafeDisposition(line, &file)) return true;
            }
            if (hname == "content-type") badCharset |= UnsafeBodyCharset(line.substr(colon + 1));
        }
        // ASP.NET Core decodes a form field (not a file) with the part's own charset, or with the charset
        // of a UTF-16/32 byte-order mark at the start of its value; AppSec reads the raw bytes.
        if (ended && !file) {
            std::string_view v = body.substr(ls);
            if (badCharset || v.substr(0, 2) == "\xFF\xFE" || v.substr(0, 2) == "\xFE\xFF" ||
                v.substr(0, 4) == std::string_view("\0\0\xFE\xFF", 4))
                return true;
        }
        if (ls > pos) pos = ls;  // each header block is read once, so this stays linear
    }
    return false;
}

bool PrematureEof(unsigned long contentLength, bool chunked, unsigned long bodyLen) {
    return !chunked && bodyLen < contentLength;
}

}  // namespace csb
