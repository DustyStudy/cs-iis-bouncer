// libFuzzer harness for src/logic.cpp (never module.cpp). Build and run: tests\fuzz\fuzz.cmd.
// Input: byte 0 picks the target (low 7 bits mod kTargets; bit 0x80 = the truncated flag of UnsafeMultipart and UnsafeStructuredBody),
// the rest is the attacker-controlled data. Nothing here catches exceptions except std::bad_alloc:
// logic.cpp throws nothing by design, so anything else (std::out_of_range from a bad substr...) is a bug,
// even though module.cpp would turn it into the failure action.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <string>
#include <string_view>

#include "../../src/logic.h"

using namespace csb;

namespace {

enum Target {
    kParseConfig, kToOriginForm, kBuildAppsecHeaders, kEscapeHash, kEscapeNoHash, kIsFormUrlencoded,
    kUnsafeBodyCharset, kUnsafeDevcapCharset, kUnsafeBodyEncoding, kUnsafeContentEncoding,
    kSpoofedAppsecHeader, kUnsafeMultipart, kPercentEncodePath, kNeedsCookedCheck, kAmbiguousBodyType,
    kRepeatedArgs, kParamsArgs, kFormCopy, kUnsafeStructuredBody, kPathSpellings,
    kMultipartCopy, kClientIp, kPolicyFor, kLogText, kUnsafeAscii, kJsonCopy, kSniffBodyType,
    kXmlCopy, kExtraReadings, kNeedsSecondLook, kTargets
};

// Splits s at the first byte found in delims: (before, after). No delimiter: (s, "").
std::pair<std::string_view, std::string_view> Split(std::string_view s, std::string_view delims) {
    size_t i = s.find_first_of(delims);
    if (i == std::string_view::npos) return {s, {}};
    return {s.substr(0, i), s.substr(i + 1)};
}

// One "name:value" header per '\n'-separated line; a line without ':' is a name with an empty value.
Headers ParseHeaders(std::string_view s) {
    Headers h;
    while (!s.empty()) {
        size_t nl = s.find('\n');
        auto [name, value] = Split(s.substr(0, nl), ":");
        h.emplace_back(std::string(name), std::string(value));
        if (nl == std::string_view::npos) break;
        s.remove_prefix(nl + 1);
    }
    return h;
}

// UnsafeStructuredBody for a reading. In a CDATA section "&#30;" is five plain characters to every XML reader, but
// UnsafeStructuredBody refuses it anywhere in a document.
bool UnsafeReading(const Reading& r) {
    std::string body = r.body;
    if (body.compare(0, 12, "<t><![CDATA[") == 0)
        for (size_t i = 0; (i = body.find("&#", i)) != std::string::npos;) body[i] = ' ';
    return UnsafeStructuredBody(r.type, body, false);
}

// Whatever the client sent, AppSec's parser reads each document written for it, and a query's reading has nothing else.
void CheckReadings(const std::vector<Reading>& readings, size_t limit) {
    if (readings.size() > kMaxReadings) abort();
    for (const Reading& r : readings)
        if (r.type.empty() ? r.query.empty() || !r.body.empty() || r.cookies > r.query.size() + 1  // 1: the '?'
                           : !r.query.empty() || r.body.empty() || r.body.size() > limit || UnsafeReading(r))
            abort();
}

void Run(uint8_t sel, std::string_view d) {
    const std::string s(d);
    switch ((sel & 0x7F) % kTargets) {
    case kParseConfig: {
        std::vector<std::string> errors;
        ParseConfig(s, &errors);
        ParseConfig(s, nullptr);
        break;
    }
    case kToOriginForm: ToOriginForm(s); break;
    case kBuildAppsecHeaders: {
        // Lines 1-6: ip, uri, host, verb, user agent, api key; the rest are client headers.
        RequestInfo r;
        std::string* fields[] = {&r.ip, &r.uri, &r.host, &r.verb, &r.user_agent};
        std::string_view rest = d;
        for (std::string* f : fields) {
            auto [line, next] = Split(rest, "\n");
            *f = std::string(line);
            rest = next;
        }
        auto [key, headers] = Split(rest, "\n");
        r.script = ScriptOf(r.uri);
        size_t cookies = 0;
        const std::string block = BuildAppsecHeaders(r, ParseHeaders(headers), std::string(key), Reading(), &cookies);
        if (cookies > block.size()) abort();
        for (size_t i = 0; i < block.size(); ++i) {  // whole CRLF lines of printable ASCII and tabs
            const unsigned char c = static_cast<unsigned char>(block[i]);
            if (c == '\r' ? block.compare(i, 2, "\r\n") != 0 : c == '\n' ? i == 0 || block[i - 1] != '\r' : (c < 0x20 && c != '\t') || c >= 0x7F) abort();
        }
        break;
    }
    case kEscapeHash: EscapeStrayPercent(d, true); break;
    case kEscapeNoHash:
        EscapeStrayPercent(d, false);
        EscapeStrayPercent(d, false, 1252);  // classic ASP
        break;
    case kIsFormUrlencoded: IsFormUrlencoded(s); break;
    case kUnsafeBodyCharset: UnsafeBodyCharset(s); break;
    case kUnsafeDevcapCharset: UnsafeDevcapCharset(ParseHeaders(d)); break;
    case kUnsafeBodyEncoding: UnsafeBodyEncoding(d); break;
    case kUnsafeContentEncoding: UnsafeContentEncoding(ParseHeaders(d)); break;
    case kSpoofedAppsecHeader: SpoofedAppsecHeader(ParseHeaders(d)); break;
    case kUnsafeMultipart: {
        auto [ct, body] = Split(d, std::string_view("\0\n", 2));
        UnsafeMultipart(std::string(ct), body, (sel & 0x80) != 0);
        break;
    }
    case kUnsafeStructuredBody: {  // Content-Type NUL or LF body; bit 0x80: truncated
        auto [ct, body] = Split(d, std::string_view("\0\n", 2));
        UnsafeStructuredBody(std::string(ct), body, (sel & 0x80) != 0);
        size_t n = Utf8CutLength(body);  // and the cut body module.cpp inspects
        if (n > body.size() || body.size() - n > 3) std::abort();
        UnsafeStructuredBody(std::string(ct), body.substr(0, n), true);
        break;
    }
    case kPathSpellings: {
        std::vector<std::string> out;
        PathSpellings(s, &out);
        if (out.empty() || out.size() > 5 || out[0] != s) abort();
        break;
    }
    case kPercentEncodePath: PercentEncodePath(s); break;
    case kNeedsCookedCheck: {
        auto [raw, cooked] = Split(d, std::string_view("\0", 1));
        std::vector<std::string> readings;
        const bool elsewhere = AmbiguousPath(std::string(raw), std::string(cooked), &readings);
        if (NeedsCookedCheck(std::string(raw), std::string(cooked)) && !elsewhere) abort();
        if (elsewhere && !readings.empty()) abort();
        break;
    }
    case kAmbiguousBodyType: AmbiguousBodyType(s); AmbiguousBodyType(s, kScriptAsp); break;
    case kRepeatedArgs: RepeatedArgs(d); break;
    case kParamsArgs: {  // query NUL form NUL headers
        auto [query, rest] = Split(d, std::string_view("\0", 1));
        auto [form, headers] = Split(rest, std::string_view("\0", 1));
        ParamsArgs(query, form, ParseHeaders(headers));
        break;
    }
    case kFormCopy: {  // query NUL form NUL headers; a limit that lets some copies through and stops others; bit 0x80: scripts
        auto [query, rest] = Split(d, std::string_view("\0", 1));
        auto [form, headers] = Split(rest, std::string_view("\0", 1));
        std::string out;
        // The module's limit for a max_body_bytes of the form's size: an ordinary form fits, a crafted one may not.
        size_t limit = FormCopyLimit(static_cast<unsigned>(form.size()));
        std::vector<Reading> more;
        if (FormCopy(form, query, ParseHeaders(headers), limit, &out, sel & 0x80 ? kScriptAsp | kScriptPhp : 0, &more)) {
            if (out.size() > limit) abort();
            CheckReadings(more, limit);
        }
        break;
    }
    case kMultipartCopy: {  // query NUL headers NUL Content-Type NUL body; bit 0x80: truncated
        auto [query, rest] = Split(d, std::string_view("\0", 1));
        auto [headers, rest2] = Split(rest, std::string_view("\0", 1));
        auto [ct, body] = Split(rest2, std::string_view("\0", 1));
        std::string out;
        std::vector<Reading> more;
        size_t limit = FormCopyLimit(static_cast<unsigned>(body.size()));
        bool ok = MultipartCopy(std::string(ct), body, (sel & 0x80) != 0, query, ParseHeaders(headers), limit, &out, headers.size() % 4, &more);
        if (ok) CheckReadings(more, limit);
        // A copy is within the limit and is extra parts, then the untouched body.
        if (!ok && !out.empty()) abort();
        if (!out.empty() && (out.size() > limit || std::string_view(out).substr(out.size() - body.size()) != body)) abort();
        break;
    }
    case kClientIp: {  // peer LF trusted_proxies LF headers
        auto [peer, rest] = Split(d, "\n");
        auto [proxies, headers] = Split(rest, "\n");
        Config c = ParseConfig("trusted_proxies: " + std::string(proxies) + "\n", nullptr);
        std::string ip = ClientIp(std::string(peer), c, ParseHeaders(headers));
        unsigned char a[16];
        if (ip != peer && !ParseIp(ip, a)) abort();  // only the peer or an address
        break;
    }
    case kPolicyFor: {  // site LF path LF config
        auto [site, rest] = Split(d, "\n");
        auto [path, config] = Split(rest, "\n");
        Config c = ParseConfig(std::string(config), nullptr);
        Policy loose = PolicyFor(c, std::string(site), std::string(path), false);
        Policy strict = PolicyFor(c, std::string(site), std::string(path), true);
        if ((strict.off && !loose.off) || (strict.log_only && !loose.log_only) || (strict.allow & ~loose.allow)) abort();
        break;
    }
    case kUnsafeAscii: {  // Content-Type LF query NUL body
        auto [ct, rest] = Split(d, "\n");
        auto [query, body] = Split(rest, std::string_view("\0", 1));
        bool bad = UnsafeAscii(std::string(ct), {}, body, query);
        // Only a byte >= 0x80, raw or as %XX, makes it unsafe.
        const bool high = std::any_of(d.begin(), d.end(), [](char c) { return static_cast<uint8_t>(c) >= 0x80; });
        if (bad && !high && d.find('%') == std::string_view::npos) abort();
        break;
    }
    case kJsonCopy: {  // body; bit 0x80: truncated
        std::string out;
        if (!JsonCopy("application/json", d, (sel & 0x80) != 0, 2 * d.size(), &out)) abort();  // never over 2x
        if (out.empty()) break;
        // Shorter only when a cut body lost a partial escape at its end.
        if ((!(sel & 0x80) && out.size() <= d.size()) || out.size() > 2 * d.size()) abort();
        for (std::string_view b : {d, std::string_view(out)})  // a refused body has no copy, and AppSec reads the copy
            if (UnsafeStructuredBody("application/json", b, (sel & 0x80) != 0)) abort();
        break;
    }
    case kSniffBodyType: {  // Content-Type LF body
        auto [ct, body] = Split(d, "\n");
        const std::string type = SniffBodyType(std::string(ct), &body);
        // AppSec's parser reads what it is sent as that type.
        if (!type.empty() && UnsafeStructuredBody(type, body, false)) abort();
        break;
    }
    case kXmlCopy: {  // body; bit 0x80: truncated
        std::string out;
        std::vector<Reading> rest;
        const bool cut = (sel & 0x80) != 0, unsafe = UnsafeStructuredBody("text/xml", d, cut);
        const size_t limit = FormCopyLimit(static_cast<unsigned>(d.size()));
        if (!XmlCopy("text/xml", d, cut, limit, &out, &rest)) break;
        if (unsafe && (!out.empty() || !rest.empty())) abort();
        // AppSec reads the copy, a cut tag completed, and the application's bytes are all in it.
        if (!out.empty() && (UnsafeStructuredBody("text/xml", out, cut) || out.find(d) == std::string::npos)) abort();
        if (out.size() > limit + 3) abort();  // 3: the completed tag
        CheckReadings(rest, limit);
        break;
    }
    case kExtraReadings: {  // Content-Type LF query LF Cookie LF body; bit 0x80: cut
        auto [ct, rest] = Split(d, "\n");
        auto [query, rest2] = Split(rest, "\n");
        auto [cookie, body] = Split(rest2, "\n");
        RequestInfo r;
        r.uri = "/a?" + std::string(query);
        r.script = static_cast<unsigned>(query.size() % 8);
        std::string copy;
        std::vector<Reading> out;
        const size_t limit = FormCopyLimit(static_cast<unsigned>(body.size()));
        const Headers h = {{"Content-Type", std::string(ct)}, {"Cookie", std::string(cookie)}};
        const unsigned allow = query.size() & 8 ? unsigned{kCheckStructured} : 0;  // the only bit it reads
        const bool ok = ExtraReadings(r, h, body, (sel & 0x80) != 0, limit, allow, &copy, &out);
        if (copy.size() > limit + 3) abort();  // 3: a completed XML tag
        // Refused: no copy, and of the body at most what SniffBodyType recognises, as sent and as UTF-16 or UTF-32.
        if (!ok && (!copy.empty() || std::count_if(out.begin(), out.end(), [](const Reading& x) { return !x.type.empty(); }) > 2)) abort();
        CheckReadings(out, limit);
        break;
    }
    case kNeedsSecondLook: {  // path LF raw path LF query LF processor LF headers
        auto [path, rest] = Split(d, "\n");
        auto [rawPath, rest2] = Split(rest, "\n");
        auto [query, rest3] = Split(rest2, "\n");
        auto [processor, headers] = Split(rest3, "\n");
        Look a;
        PathSpellings(std::string(path), &a.paths);
        a.raw_path = std::string(rawPath);
        a.query = std::string(query);
        a.script = ScriptOf(std::string(path), std::string(processor));
        a.headers = ParseHeaders(headers);
        if (NeedsSecondLook(a, a, true)) abort();
        Look b = a;
        b.query += "x";
        if (!NeedsSecondLook(a, b, false)) abort();
        break;
    }
    case kLogText: {
        std::string v = LogValue(LogUri(s, static_cast<LogQuery>(s.size() % 3)));
        for (size_t i = 1; i + 1 < v.size(); ++i) {  // no unescaped quote inside, no control byte
            if (v[i] == '\\') ++i;
            else if (v[i] == '"' || static_cast<unsigned char>(v[i]) < 0x20) abort();
        }
        break;
    }
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    try {
        Run(data[0], std::string_view(reinterpret_cast<const char*>(data) + 1, size - 1));
    } catch (const std::bad_alloc&) {  // only out-of-memory is expected; ASan reports huge allocations itself
    }
    return 0;
}
