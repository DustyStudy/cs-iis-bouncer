// Unit tests for src/logic.cpp. Build and run with build.cmd; exits non-zero on failure.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>  // and windows.h: GetACP

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <set>

#include "../src/logic.h"

using namespace csb;

static int g_fails = 0;
#define CHECK(c)                                                          \
    do {                                                                  \
        if (!(c)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);      \
            ++g_fails;                                                    \
        }                                                                 \
    } while (0)

// Seconds f takes. Quadratic work on a 1 MB input takes minutes, linear work milliseconds: 5 s tells them apart anywhere.
template <class F>
static double Seconds(F f) {
    auto t = std::chrono::steady_clock::now();
    f();
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
}

// The largest single allocation since it was set to 0: a buffer that grows without a limit shows in it.
static size_t g_largest = 0;
void* operator new(size_t n) {
    g_largest = (std::max)(g_largest, n);
    if (void* p = std::malloc(n ? n : 1)) return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }

static bool Has(const std::string& s, const std::string& sub) { return s.find(sub) != std::string::npos; }
// True when some header line starts with name (so "X-Crowdsec-Appsec-Host:" does not count as "Host:").
static bool HasLine(const std::string& block, const std::string& name) {
    return block.compare(0, name.size(), name) == 0 || Has(block, "\r\n" + name);
}

int main() {
    // Config: full file with BOM, CRLF, quotes and a trailing comment.
    std::vector<std::string> errs;
    Config c = ParseConfig(
        "\xEF\xBB\xBF# comment\r\n"
        "appsec_url: http://127.0.0.1:7422/\r\n"
        "api_key: \"abc123\"\r\n"
        "appsec_timeout_ms: 350\r\n"
        "appsec_failure_action: ban\r\n"
        "log_only: false  # enforce\r\n"
        "max_body_bytes: 1024\r\n",
        &errs);
    CHECK(errs.empty());
    CHECK(c.appsec_url == "http://127.0.0.1:7422/");
    CHECK(c.api_key == "abc123");
    CHECK(c.appsec_timeout_ms == 350);
    CHECK(c.failure_blocks);
    CHECK(!c.log_only);
    CHECK(c.max_body_bytes == 1024);

    // Config: defaults are safe (log only; once enforcing, an AppSec failure blocks).
    errs.clear();
    c = ParseConfig("", &errs);
    CHECK(errs.empty());
    CHECK(c.log_only);
    CHECK(c.failure_blocks);
    CHECK(c.body_limit == BodyLimit::Log);
    CHECK(c.appsec_timeout_ms == 200);
    CHECK(c.max_body_bytes == 65536);
    CHECK(c.api_key.empty());

    // Config: bad values are reported and leave defaults in place.
    errs.clear();
    c = ParseConfig("log_only: maybe\nappsec_timeout_ms: abc\nfoo: bar\nappsec_failure_action: explode\n"
                    "appsec_url: ftp://x\nnocolon\nappsec_timeout_ms: 5\n",
                    &errs);
    CHECK(errs.size() == 7);
    CHECK(c.log_only);
    CHECK(c.appsec_timeout_ms == 200);
    CHECK(c.failure_blocks);
    CHECK(c.appsec_url == "http://127.0.0.1:7422/");

    // Origin form (engine 1.8.3 mishandles absolute-form URIs, crowdsec#4903).
    CHECK(ToOriginForm("http://example.com/a?b=1") == "/a?b=1");
    CHECK(ToOriginForm("HTTPS://example.com") == "/");
    CHECK(ToOriginForm("/a/b?c") == "/a/b?c");
    CHECK(ToOriginForm("") == "/");
    CHECK(ToOriginForm("/(X(A))/x%E2%80%9D?q") == "/(X(A))/x%E2%80%9D?q");
    CHECK(ToOriginForm("http://h?q=1") == "/?q=1");  // no path: the query must survive
    CHECK(ToOriginForm("http://h?x=/a") == "/?x=/a");
    CHECK(ToOriginForm("http://h") == "/");
    CHECK(ToOriginForm("HTTP://h/p?q") == "/p?q");

    // AppSec header block.
    RequestInfo r;
    r.ip = "192.0.2.10";
    r.uri = "/x?y=1";
    r.host = "test.local";
    r.verb = "GET";
    r.user_agent = "Mozilla/5.0";
    r.http_version = 11;
    Headers h = {{"Host", "test.local"},
                 {"Accept", "*/*"},
                 {"X-Crowdsec-Appsec-Ip", "1.2.3.4"},
                 {"x-crowdsec-appsec-api-key", "spoofed"},
                 {"Content-Length", "5"},
                 {"Connection", "keep-alive"},
                 {"Transfer-Encoding", "chunked"},
                 {"User-Agent", "Mozilla/5.0"},
                 {"Cookie", "a=b"},
                 {"Evil", "x\r\nX-Injected: 1"}};
    std::string b = BuildAppsecHeaders(r, h, "KEY");
    CHECK(Has(b, "X-Crowdsec-Appsec-Ip: 192.0.2.10\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-Uri: /x?y=1\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-Host: test.local\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-Verb: GET\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-Api-Key: KEY\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-User-Agent: Mozilla/5.0\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-Http-Version: 11\r\n"));
    CHECK(HasLine(b, "Accept: */*\r\n"));
    CHECK(HasLine(b, "Cookie: a=b\r\n"));
    CHECK(!Has(b, "1.2.3.4"));
    CHECK(!Has(b, "spoofed"));
    CHECK(!HasLine(b, "Host:"));
    CHECK(!HasLine(b, "User-Agent:"));
    CHECK(!HasLine(b, "Content-Length:"));
    CHECK(!HasLine(b, "Connection:"));
    CHECK(!HasLine(b, "Transfer-Encoding:"));
    CHECK(HasLine(b, "Evil: x  X-Injected: 1\r\n"));  // CR/LF replaced: one line, no injected header
    CHECK(!HasLine(b, "X-Injected:"));
    CHECK(b.size() >= 2 && b.compare(b.size() - 2, 2, "\r\n") == 0);

    // CR/LF in request fields cannot inject header lines.
    r.uri = "/a\r\nX-Bad: 1";
    b = BuildAppsecHeaders(r, {}, "KEY");
    CHECK(!HasLine(b, "X-Bad:"));

    // Other control bytes (0x01, 0x7F) make AppSec answer 400: a space takes their place, so "union\vselect" does not
    // reach AppSec as one word (a header is never dropped for its value: IIS and ASP.NET still use it). Names that
    // are not tokens are dropped.
    r.uri = "/x";
    r.user_agent = std::string("ua\x01") + "x\x7F" + "y";
    b = BuildAppsecHeaders(r,
                           {{"Ok", "fine"},
                            {"Bad1", std::string("a\x01") + "b"},
                            {"Bad2", "a\x7F"},
                            {"Content-Type", "application/x-www-form-urlencoded\x01"},
                            {"Cookie", "a=b\x7F"},
                            {"Bad Name", "v"},
                            {"Tab", "a\tb"}},
                           "KEY");
    CHECK(Has(b, "X-Crowdsec-Appsec-User-Agent: ua x y\r\n"));
    CHECK(HasLine(b, "Ok: fine\r\n"));
    CHECK(HasLine(b, "Tab: a\tb\r\n"));
    CHECK(HasLine(b, "Bad1: a b\r\n"));
    CHECK(HasLine(b, "Bad2: a \r\n"));
    CHECK(HasLine(b, "Content-Type: application/x-www-form-urlencoded \r\n"));
    CHECK(HasLine(b, "Cookie: a=b \r\n"));
    CHECK(!Has(b, "Bad Name"));
    for (char ch : b) CHECK(ch != '\x01' && ch != '\x7F');
    CHECK(HasLine(BuildAppsecHeaders(r, {{"Cookie", "id=1\vunion\fselect\r\nX: y"}}, "KEY"), "Cookie: id=1 union select  X: y\r\n"));

    // Hop-by-hop headers stay off the AppSec connection, but the application reads them: a value no client sends
    // goes under another name.
    b = BuildAppsecHeaders(r, {{"Connection", "keep-alive, Upgrade"}, {"Upgrade", "websocket"}, {"TE", "trailers"},
                               {"Expect", "100-Continue"}, {"Transfer-Encoding", "chunked"}, {"Proxy-Connection", "Keep-Alive"},
                               {"Keep-Alive", ""}, {"Content-Length", "5"}}, "KEY");
    CHECK(!Has(b, "X-Client-"));
    for (const char* n : {"Connection", "Keep-Alive", "TE", "Trailer", "Upgrade", "Expect", "Proxy-Connection"}) {
        b = BuildAppsecHeaders(r, {{n, "close, ${jndi:x}\r\nX: y"}}, "KEY");
        CHECK(HasLine(b, std::string("X-Client-") + n + ": close, ${jndi:x}  X: y\r\n") && !HasLine(b, std::string(n) + ":") && !HasLine(b, "X:"));
    }

    // api_key with a control byte is rejected.
    errs.clear();
    c = ParseConfig("api_key: ab\x7F" "c\n", &errs);
    CHECK(errs.size() == 1);
    CHECK(c.api_key.empty());

    // Cooked path: percent-encoding for the second AppSec call.
    CHECK(PercentEncodePath("/Telerik.Web.UI.WebResource.axd") == "/Telerik.Web.UI.WebResource.axd");
    CHECK(PercentEncodePath("/a b/\xC3\xA9") == "/a%20b/%C3%A9");
    CHECK(PercentEncodePath("/x%y?z") == "/x%25y%3Fz");
    CHECK(PercentEncodePath("") == "");

    // Cooked path: a second call only when http.sys's path differs from the plainly decoded raw one.
    CHECK(NeedsCookedCheck("/Telerik.Web.UI.WebResource%u002Eaxd", "/Telerik.Web.UI.WebResource.axd"));
    CHECK(NeedsCookedCheck("/api\\..\\x/handler.axd", "/x/handler.axd"));
    CHECK(NeedsCookedCheck("/a/./b", "/a/b"));
    // PathSpellings: IIS runs a handler segment and reads the rest as PATH_INFO. Which one depends on what is mapped
    // on the server ("/x.php/" selects nothing without PHP), so AppSec gets every cut.
    using Paths = std::vector<std::string>;
    auto spell = [](const std::string& cooked) {
        Paths out;
        return PathSpellings(cooked, &out) ? out : Paths{"over"};
    };
    CHECK(spell("/upload.aspx/a") == Paths({"/upload.aspx/a", "/upload.aspx"}));
    CHECK(spell("/Telerik.Web.UI.WebResource.axd/") == Paths({"/Telerik.Web.UI.WebResource.axd/", "/Telerik.Web.UI.WebResource.axd"}));
    CHECK(spell("/v1.0/upload.aspx/x/y") == Paths({"/v1.0/upload.aspx/x/y", "/v1.0/upload.aspx"}));
    CHECK(spell("/a/B.AsMx/x")[1] == "/a/B.AsMx" && spell("/s.svc/js")[1] == "/s.svc");
    CHECK(spell("/a.ashx/b.aspx/c") == Paths({"/a.ashx/b.aspx/c", "/a.ashx", "/a.ashx/b.aspx"}));
    CHECK(spell("/x.php/T.axd/z") == Paths({"/x.php/T.axd/z", "/x.php", "/x.php/T.axd"}));
    CHECK(spell("/T.axd/y.php/z") == Paths({"/T.axd/y.php/z", "/T.axd", "/T.axd/y.php"}));
    // Four cuts are asked about; a path with more is a detection.
    CHECK(spell("/a.asp/b.asp/c.asp/d.asp/e").size() == 5 && spell("/a.asp/b.asp/c.asp/d.asp/e.asp/f") == Paths({"over"}));
    // A cookieless group left in the path: System.Web takes one more out after its native filter did.
    CHECK(spell("/admin/upl/(S(x))oad.aspx") == Paths({"/admin/upl/(S(x))oad.aspx", "/admin/upload.aspx"}));
    CHECK(spell("/a/(S(x)F(y-_1))/b.aspx/c") == Paths({"/a/(S(x)F(y-_1))/b.aspx/c", "/a/b.aspx/c", "/a/(S(x)F(y-_1))/b.aspx", "/a/b.aspx"}));
    CHECK(spell("/(S(x))/a/(S(x))")[1] == "/a");
    for (const char* x : {"/wiki/Foo_(bar)", "/a/(b)/c", "/f(x)/g", "/(1(x))/a", "/(S(x)", "/(S(x)/a", "/(", "/(S", "/((x))/a", "/p/Do(S(x))c", "/a/b.aspx",
                          "/x.aspxfoo/y", "/", "", "/a/b/c", "/files/setup.exe", "/example.com/x"})
        CHECK(spell(x) == Paths({x}));
    CHECK(Seconds([&] {
              std::string p;
              for (int i = 0; i < 100000; ++i) p += "/(S(x)a(y)";
              spell(p + "/b");
              spell(std::string(1000000, '(') + "/(" + std::string(1000000, 'a'));
          }) < 5);
    for (const char* x : {"/x.cshtml/p", "/x.vbhtml/p", "/x.rem/p", "/x.soap/p", "/x.axd/p", "/x.cshtm/p", "/x.vbhtm/p",
                          "/x.xamlx/p", "/x.xoml/p", "/x.rules/p", "/wp/xmlrpc.php/x", "/a/Default.ASP/x",
                          "/app/x.dll/a", "/cgi/x.EXE/a", "/x.cfm/a", "/x.cfc/a", "/x.cfml/a"})
        CHECK(spell(x) == Paths({x, std::string(x).substr(0, std::string(x).size() - 2)}));
    CHECK(!NeedsCookedCheck("/a/b.aspx", "/a/b.aspx"));
    CHECK(!NeedsCookedCheck("/a%2Fb%41%c3%a9", "/a/bA\xC3\xA9"));
    CHECK(NeedsCookedCheck("/a\\b", "/a/b"));  // AppSec must also see the '/' form http.sys routes on
    CHECK(!NeedsCookedCheck("/%zz%4", "/%zz%4"));  // malformed escapes stay literal

    // A '%' without two hex digits after it is escaped, so AppSec's URL parser accepts the URI;
    // %uXXXX becomes the UTF-8 bytes ASP.NET decodes it to; '#' is escaped.
    CHECK(EscapeStrayPercent("/x%u002Eaxd") == "/x%2Eaxd");
    CHECK(EscapeStrayPercent("/a%2Fb") == "/a%2Fb");
    CHECK(EscapeStrayPercent("/a%") == "/a%25");
    CHECK(EscapeStrayPercent("/a%4") == "/a%254");
    CHECK(EscapeStrayPercent("/a?q=%zz&r=%41") == "/a?q=%25zz&r=%41");
    CHECK(EscapeStrayPercent("?id=%u0027") == "?id=%27");
    CHECK(EscapeStrayPercent("%u20AC") == "%E2%82%AC");
    CHECK(EscapeStrayPercent("%u00e9") == "%C3%A9");
    CHECK(EscapeStrayPercent("%uD83D%uDE00") == "%F0%9F%98%80");
    CHECK(EscapeStrayPercent("%uD800") == "%25uD800");
    CHECK(EscapeStrayPercent("%uD800%u0041") == "%25uD800%41");
    CHECK(EscapeStrayPercent("%uDC00") == "%25uDC00");
    CHECK(EscapeStrayPercent("%u00") == "%25u00");
    CHECK(EscapeStrayPercent("%U0027") == "%25U0027");  // ASP.NET decodes lowercase %u only
    CHECK(EscapeStrayPercent("/a?q=1#x=' or 1=1") == "/a?q=1%23x=' or 1=1");
    // Classic ASP: Windows' best fit in the page's code page, as data ("&" and "%" too); raw whitespace and stray '%' dropped.
    CHECK(EscapeStrayPercent("id=1%uFF07&q=%uFF1Cs%uff1E&w=%uFF53elect", false, 1252) == "id=1%27&q=%3Cs%3E&w=%73elect");
    CHECK(EscapeStrayPercent("%u02BC%uFF06%uFF05%u0041%u2019%u00e9", false, 1252) == "%27%26%25%41%E2%80%99%C3%A9");
    CHECK(EscapeStrayPercent("%uFF07%uD83D%uDE00", false) == "%EF%BC%87%F0%9F%98%80");
    // No ANSI code page has a surrogate: '?' for each, lone or in a pair. Broken hex digits are still a stray '%'.
    CHECK(EscapeStrayPercent("%uFF1C%uD83Dphp", false, 1252) == "%3C%3Fphp" && EscapeStrayPercent("%uFF1C%uDE00php", false, 1252) == "%3C%3Fphp");
    CHECK(EscapeStrayPercent("%uD83D%uDE00", false, 1252) == "%3F%3F" && EscapeStrayPercent("%uD83D%uD83D%uDE00%uD83D%u0041", false, 1252) == "%3F%3F%3F%3F%41");
    CHECK(EscapeStrayPercent("%uD83", false, 1252) == "uD83" && EscapeStrayPercent("%uD83D%uDE0", false, 1252) == "%3FuDE0");
    CHECK(EscapeStrayPercent("a=UN\r\nI\x0B\x0CO\tN +%20%0A%\n41%zz", false, 1252) == "a=UNION+%20%0A41zz");
    CHECK(EscapeStrayPercent("UN\r\nI ON", false) == "UN\r\nI ON");
    r.uri = "/x%u002Eaxd?q=%u0027";
    b = BuildAppsecHeaders(r, {}, "KEY");
    CHECK(Has(b, "X-Crowdsec-Appsec-Uri: /x%2Eaxd?q=%27\r\n"));
    // Cooked call: a well-formed path plus the raw query, which is escaped too.
    r.uri = PercentEncodePath("/x.axd") + "?q=%u0027";
    b = BuildAppsecHeaders(r, {}, "KEY");
    CHECK(Has(b, "X-Crowdsec-Appsec-Uri: /x.axd?q=%27\r\n"));

    // Leading slashes collapse to one: Go reads "//host/..." as authority form.
    r.uri = "//a:b/?q";
    CHECK(Has(BuildAppsecHeaders(r, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /a:b/?q\r\n"));
    r.uri = "///x";
    CHECK(Has(BuildAppsecHeaders(r, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /x\r\n"));
    r.uri = "//";
    CHECK(Has(BuildAppsecHeaders(r, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /\r\n"));
    r.uri = PercentEncodePath("//admin/x.aspx");  // cooked form of "/\admin/x.aspx"
    CHECK(Has(BuildAppsecHeaders(r, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /admin/x.aspx\r\n"));
    CHECK(NeedsCookedCheck("//admin/x.aspx", "/admin/x.aspx"));  // raw path itself is not collapsed

    // Bytes >= 0x80 go as %XX: WinHTTP fails on chars the ANSI code page cannot hold.
    r.uri = "/\xE2\x82\xAC%";
    r.host = "h\xFF";
    r.user_agent = "q\x85q";
    b = BuildAppsecHeaders(r, {{"Cookie", "a=\x80\xE2\x82\xAC"}, {"X-Any", "q\x85q"}}, "KEY");
    CHECK(Has(b, "X-Crowdsec-Appsec-Uri: /%E2%82%AC%25\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-Host: h%FF\r\n"));
    CHECK(Has(b, "X-Crowdsec-Appsec-User-Agent: q%85q\r\n"));
    CHECK(HasLine(b, "Cookie: a=%80%E2%82%AC\r\n"));
    CHECK(HasLine(b, "X-Any: q%85q\r\n"));
    for (char ch : b) CHECK(static_cast<unsigned char>(ch) < 0x80);

    // A Content-Type ASP.NET reads as JSON or XML goes to AppSec in the one spelling CrowdSec's base-config
    // parses (case-sensitive ^application/json, ^application/xml); otherwise json.*/XML fields stay empty.
    auto ctSent = [&r](const std::string& ct) { return BuildAppsecHeaders(r, {{"Content-Type", ct}}, "KEY"); };
    CHECK(HasLine(ctSent("Application/JSON; charset=utf-8"), "Content-Type: application/json; charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("text/json"), "Content-Type: application/json\r\n"));
    CHECK(HasLine(ctSent("TEXT/JSON;charset=utf-8"), "Content-Type: application/json;charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("application/vnd.api+json"), "Content-Type: application/json\r\n"));
    CHECK(HasLine(ctSent("application/+json"), "Content-Type: application/json\r\n"));     // .NET: suffix "json"
    CHECK(HasLine(ctSent("text/x+JSON"), "Content-Type: application/json\r\n"));          // minimal APIs: any +json
    CHECK(HasLine(ctSent("application / json ; x=1"), "Content-Type: application/json ; x=1\r\n"));  // .NET skips the spaces
    CHECK(HasLine(ctSent("Application/XML"), "Content-Type: application/xml\r\n"));
    CHECK(HasLine(ctSent("Text/Xml; charset=utf-8"), "Content-Type: application/xml; charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("text/xml"), "Content-Type: application/xml\r\n"));
    CHECK(HasLine(ctSent("application/soap+xml; action=\"a\""), "Content-Type: application/xml; action=\"a\"\r\n"));
    // The suffix after the last '+' wins, whatever the prefix: base-config matched these by prefix, the wrong way.
    CHECK(HasLine(ctSent("application/xml+json"), "Content-Type: application/json\r\n"));
    CHECK(HasLine(ctSent("text/xml+json"), "Content-Type: application/json\r\n"));
    CHECK(HasLine(ctSent("application/json+xml"), "Content-Type: application/xml\r\n"));
    // ASP.NET Core MVC reads the first type/subtype tokens and ignores the rest.
    CHECK(HasLine(ctSent("text/json, application/xml"), "Content-Type: application/json, application/xml\r\n"));
    CHECK(HasLine(ctSent("Application/XML, x"), "Content-Type: application/xml, x\r\n"));
    CHECK(HasLine(ctSent("text/json (c)"), "Content-Type: application/json (c)\r\n"));
    CHECK(HasLine(ctSent("application/vnd.api+json x"), "Content-Type: application/json x\r\n"));
    CHECK(HasLine(ctSent("text/json\"x\""), "Content-Type: application/json\"x\"\r\n"));
    CHECK(HasLine(ctSent("text/ json"), "Content-Type: application/json\r\n"));
    // Left as sent: already parsed, not JSON/XML, or not a media type ASP.NET parses.
    CHECK(HasLine(ctSent("application/json"), "Content-Type: application/json\r\n"));
    CHECK(HasLine(ctSent("application/json; charset=utf-8"), "Content-Type: application/json; charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("text/plain, text/json"), "Content-Type: text/plain, text/json\r\n"));
    CHECK(HasLine(ctSent("/json"), "Content-Type: /json\r\n"));
    CHECK(HasLine(ctSent("text/plain; charset=utf-8"), "Content-Type: text/plain; charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("Multipart/Form-Data; boundary=b"), "Content-Type: Multipart/Form-Data; boundary=b\r\n"));
    CHECK(HasLine(ctSent("application/jsonx"), "Content-Type: application/jsonx\r\n"));
    CHECK(HasLine(ctSent("application/js on"), "Content-Type: application/js on\r\n"));
    CHECK(HasLine(ctSent("%{(#a)}+json"), "Content-Type: %{(#a)}+json\r\n"));
    CHECK(HasLine(ctSent("json"), "Content-Type: json\r\n"));
    CHECK(HasLine(BuildAppsecHeaders(r, {{"X-Type", "Text/Json"}}, "KEY"), "X-Type: Text/Json\r\n"));
    CHECK(HasLine(ctSent(" \tText/Json"), "Content-Type: application/json\r\n"));
    CHECK(HasLine(ctSent("Text/Json; a=\"x;y/z\"; b=1"), "Content-Type: application/json; a=\"x;y/z\"; b=1\r\n"));
    // Classic MVC reads JSON from any Content-Type starting with "application/json", in any case.
    CHECK(HasLine(ctSent("Application/JSONx"), "Content-Type: application/jsonx\r\n"));
    CHECK(HasLine(ctSent("APPLICATION/JSON-patch; q=1"), "Content-Type: application/json-patch; q=1\r\n"));
    CHECK(HasLine(ctSent(" Application/Jsonp"), "Content-Type: application/jsonp\r\n"));
    // A form to System.Web (prefix match) that ASP.NET Core reads as JSON/XML, or JSON to classic MVC that
    // ASP.NET Core reads as XML: AppSec can parse only one of them.
    CHECK(AmbiguousBodyType("application/json+xml"));
    CHECK(AmbiguousBodyType("Application/JSONx+XML; charset=utf-8"));
    CHECK(!AmbiguousBodyType("Application/JSONx"));
    CHECK(!AmbiguousBodyType("application/json, application/xml"));
    CHECK(!AmbiguousBodyType("text/json+xml"));
    CHECK(AmbiguousBodyType("application/x-www-form-urlencoded+json"));
    CHECK(AmbiguousBodyType("Application/X-WWW-Form-Urlencoded+XML; charset=utf-8"));
    CHECK(!AmbiguousBodyType("application/x-www-form-urlencoded"));
    CHECK(!AmbiguousBodyType("application/x-www-form-urlencoded; charset=utf-8"));
    CHECK(!AmbiguousBodyType("application/json"));
    CHECK(!AmbiguousBodyType("text/json"));
    CHECK(!AmbiguousBodyType("application/x-www-form-urlencoded, application/json"));  // MVC: a form too
    // Round 3: ASP.NET Core and Web API 2 read a spaced form type as a form (AppSec: raw body); WCF webHttp
    // reads text/html as XML.
    CHECK(HasLine(ctSent("application /x-www-form-urlencoded"), "Content-Type: application/x-www-form-urlencoded\r\n"));
    CHECK(HasLine(ctSent("Application/ X-WWW-Form-Urlencoded; charset=utf-8"),
                  "Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("application\t/x-www-form-urlencoded"), "Content-Type: application/x-www-form-urlencoded\r\n"));
    CHECK(HasLine(ctSent("Text/HTML; charset=utf-8"), "Content-Type: application/xml; charset=utf-8\r\n"));
    CHECK(HasLine(ctSent("application/x-www-form-urlencodedx"), "Content-Type: application/x-www-form-urlencodedx\r\n"));
    CHECK(!AmbiguousBodyType("Application/X-WWW-Form-Urlencoded; charset=utf-8"));
    CHECK(!AmbiguousBodyType("application /x-www-form-urlencoded"));
    CHECK(!AmbiguousBodyType("application/x-www-form-urlencodedx"));
    CHECK(!AmbiguousBodyType("text/html"));
    // asp.dll looks for the form type anywhere in the lower-cased header.
    for (const char* ct : {"text/plain; application/x-www-form-urlencoded", "text/plain, Application/X-WWW-Form-Urlencoded", "xapplication/x-www-form-urlencoded",
                           "multipart/form-data; boundary=\"application/x-www-form-urlencoded\"", "application/json; x=application/x-www-form-urlencoded"})
        CHECK(AmbiguousBodyType(ct, kScriptAsp) && AmbiguousBodyType(ct, kScriptAsp | kScriptNet) && !AmbiguousBodyType(ct, kScriptPhp | kScriptNet));
    for (const char* ct : {"", "text/plain", "application/x-www-form-urlencoded; charset=utf-8", " Application/X-WWW-Form-Urlencoded", "application /x-www-form-urlencoded",
                           "multipart/form-data; boundary=x", "application/json"})
        CHECK(!AmbiguousBodyType(ct, kScriptAsp));
    CHECK(UnsafeMultipart("multipart/form-data+json; boundary=b", "--b--", false));  // already refused

    // Verdicts.
    CHECK(MapStatus(200) == Verdict::Allow);
    CHECK(MapStatus(403) == Verdict::Block);
    CHECK(MapStatus(431) == Verdict::Block);  // headers too large for AppSec: client-made, never a pass
    CHECK(MapStatus(401) == Verdict::Failure);
    CHECK(MapStatus(500) == Verdict::Failure);
    CHECK(MapStatus(0) == Verdict::Failure);
    CHECK(MapStatus(404) == Verdict::Failure);
    // Redirects are not followed, so a 3xx from AppSec is a failure, never an allow.
    CHECK(MapStatus(301) == Verdict::Failure);
    CHECK(MapStatus(302) == Verdict::Failure);
    CHECK(MapStatus(307) == Verdict::Failure);
    CHECK(MapStatus(308) == Verdict::Failure);

    // Premature EOF: only a known Content-Length that was not reached.
    CHECK(PrematureEof(100, false, 40));
    CHECK(!PrematureEof(100, false, 100));
    CHECK(!PrematureEof(100, true, 40));  // chunked: EOF is the end
    CHECK(!PrematureEof(0, false, 0));    // no Content-Length (HTTP/2): EOF is the end
    CHECK(!PrematureEof(0, false, 7));

    // Config: YAML comments after a tab or a quoted value must not change the value.
    errs.clear();
    c = ParseConfig("appsec_failure_action: ban\t# fail closed\nlog_only: 'false' # enforce\n"
                    "api_key: \"KEY\" # from cscli\nappsec_timeout_ms: 300#x\n",
                    &errs);
    CHECK(errs.size() == 1);  // "300#x": '#' after no space is part of the value
    CHECK(c.failure_blocks);
    CHECK(!c.log_only);
    CHECK(c.api_key == "KEY");
    errs.clear();
    c = ParseConfig("api_key: \"KEY\" trailing\napi_key: \"open\nlog_only: false\t\n", &errs);
    CHECK(errs.size() == 2);
    CHECK(c.api_key.empty());
    CHECK(!c.log_only);
    // A lone CR ends a line, as it does for install.ps1's -Enforce check (ReadAllLines).
    errs.clear();
    c = ParseConfig("log_only: false\rmax_body_bytes: 4096\r\nappsec_timeout_ms: 300\r", &errs);
    CHECK(errs.empty());
    CHECK(!c.log_only);
    CHECK(c.max_body_bytes == 4096);
    CHECK(c.appsec_timeout_ms == 300);

    // Form bodies: %uXXXX translated as ASP.NET's Request.Form decodes it; '#' kept.
    CHECK(EscapeStrayPercent("q=%u003Cx%u003E#a", false) == "q=%3Cx%3E#a");
    CHECK(EscapeStrayPercent("id=1%u0027%20OR", false) == "id=1%27%20OR");
    CHECK(EscapeStrayPercent("a#b") == "a%23b");
    {  // the output is reserved up front: at most 3x the input, never regrown
        std::string pct(1000, '%');
        std::string out = EscapeStrayPercent(pct, false);
        CHECK(out.size() == 3000 && out.capacity() < 3100);
        out = EscapeStrayPercent(std::string(1000, '%') + "u0800", false);
        CHECK(out.capacity() < 3100);
    }
    CHECK(IsFormUrlencoded(" Application/X-WWW-Form-Urlencoded; charset=utf-8"));
    CHECK(IsFormUrlencoded("application/x-www-form-urlencodedXYZ"));  // ASP.NET prefix-matches
    CHECK(!IsFormUrlencoded("multipart/form-data; boundary=x"));
    CHECK(!IsFormUrlencoded(""));
    CHECK(IsFormUrlencoded("application / x-www-form-urlencoded"));
    CHECK(IsFormUrlencoded("Application\t/X-WWW-Form-Urlencoded; charset=utf-8"));
    CHECK(!IsFormUrlencoded("application/x-www-form-urlencoded+json"));
    CHECK(!IsFormUrlencoded("text/x-www-form-urlencoded"));

    // Repeated names: ASP.NET joins their values with ','; AppSec gets the joined value too.
    CHECK(RepeatedArgs("id=1(&ID=)union(&i%64=)select&x=1") == "&id=1(,)union(,)select");
    CHECK(RepeatedArgs("a=1&b=2&c") == "");
    // Pairs without '=' have a null name to System.Web, which joins them (checked on .NET 4.8), apart from "=v".
    CHECK(RepeatedArgs("c&c&=1&=2") == "&=c,c&=1,2");
    CHECK(RepeatedArgs("1/*&*/u&&x=1&*/s") == "&=1/*,*/u,,*/s");
    CHECK(RepeatedArgs("123&x=1&") == "" && RepeatedArgs("&a=1&&b=2&") == "" && RepeatedArgs("1697&_=2") == "");
    // .NET (OrdinalIgnoreCase) keeps U+0130 and the Kelvin sign apart from i and k, Go does not: both joins.
    CHECK(RepeatedArgs("id=a&%C4%B0d=x&id=b") == "&id=a,x,b&id=a,b");
    CHECK(RepeatedArgs("k=a&%E2%84%AA=x&k=b&z=1") == "&k=a,x,b&k=a,b");
    CHECK(RepeatedArgs("%C3%A9=1&%C3%89=2") == "&%C3%A9=1,2" && RepeatedArgs("%C3%A9=1&b=2") == "");
    {  // memory and time: one entry of 8 bytes a pair, and sorting
        std::string many, same;
        for (int i = 0; i < 300000; ++i) many += "a" + std::to_string(i) + "=&", same += i % 2 ? "%C3%A9=&" : "\xE2\x84\xAA=&";
        CHECK(Seconds([&] { CHECK(RepeatedArgs(many) == ""); }) < 5);
        CHECK(Seconds([&] { RepeatedArgs(same); }) < 5);
        std::string out;
        CHECK(Seconds([&] { CHECK(FormCopy(many, "", {}, 1 << 24, &out) && out == many); }) < 5);
    }
    CHECK(RepeatedArgs("a+b=1&a%20b=2&a=%41") == "&a+b=1,2");
    CHECK(RepeatedArgs("") == "" && RepeatedArgs("&&&") == "" && RepeatedArgs("%=1&%=2") == "&%=1,2");
    CHECK(RepeatedArgs("k=1&k=") == "&k=1," && RepeatedArgs("k%4=1&k%4=2&k%=3") == "&k%4=1,2");
    {
        RequestInfo rq = r;
        rq.uri = "/s?q=a&q=b&%u0071=c";
        CHECK(Has(BuildAppsecHeaders(rq, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /s?q=a&q=b&%71=c&q=a,b,c\r\n"));
        rq.uri = "/s?q=a&r=b";
        CHECK(Has(BuildAppsecHeaders(rq, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /s?q=a&r=b\r\n"));
        // Request.Params: query, then cookies.
        rq.uri = "/s?id=1(&q=a&q=b";
        CHECK(Has(BuildAppsecHeaders(rq, {{"Cookie", "x=1; ID=)select("}}, "KEY"),
                  "X-Crowdsec-Appsec-Uri: /s?id=1(&q=a&q=b&q=a,b&id=1(,%29select%28\r\n"));
        rq.uri = "/s";
        CHECK(Has(BuildAppsecHeaders(rq, {{"Cookie", "id=1; b=2"}}, "KEY"), "X-Crowdsec-Appsec-Uri: /s\r\n"));
        // One cookie name twice is one Request.Params value, also without a query.
        const Headers twice = {{"Cookie", "id=1/*; b=2; ID=*/union"}};
        CHECK(Has(BuildAppsecHeaders(rq, twice, "KEY"), "X-Crowdsec-Appsec-Uri: /s?id=1%2F%2A,%2A%2Funion\r\n"));
        rq.uri = "/s?q=1";
        CHECK(Has(BuildAppsecHeaders(rq, twice, "KEY"), "X-Crowdsec-Appsec-Uri: /s?q=1&id=1%2F%2A,%2A%2Funion\r\n"));
    }
    // Request.Params joins across query, form and cookies (System.Web, .NET 4.8): names in 2+ of them, or in 2+ cookies.
    CHECK(ParamsArgs("id=1(", "ID=)union(", {{"Cookie", "id=)select("}}) == "&id=1(,)union(,%29select%28");
    CHECK(ParamsArgs("a=1&a=2", "b=1&b=2", {{"Cookie", "c=1; c=2"}}) == "&c=1,2");
    CHECK(ParamsArgs("", "a=1", {{"cookie", " a = x ; \x0B" "a=%41+&b; =z"}, {"Cookie", "a=y"}}) ==
          "&a=1,%2541%2B%26b,y");  // "a " is another name; cookies are not URL-decoded
    CHECK(ParamsArgs("i%64=1", "", {{"Cookie", "%69d=2;id=3"}}) == "&i%64=1,3");
    CHECK(ParamsArgs("", "", {{"Cookie", "a=1;a=2;b=3"}}) == "&a=1,2" && ParamsArgs("a=1", "a=2", {}) == "&a=1,2");
    CHECK(ParamsArgs("1&a=2", "3&b=4", {{"Cookie", "c=5"}}) == "&=1,3" && ParamsArgs("1", "b=4&", {}) == "");
    // A cookie whose name starts with a non-ASCII letter or a control byte is another name to .NET, which trims
    // whitespace only: the join without it goes too.
    CHECK(ParamsArgs("id=1", "", {{"Cookie", "\xC3\xA9id=x; id=2"}}) == "&id=1,2&id=1,x,2");
    CHECK(ParamsArgs("id=1", "", {{"Cookie", "\x01id=x; \xC2\xA0\t id=2\xE3\x80\x80"}}) == "&id=1,2&id=1,x,2");
    CHECK(ParamsArgs("id=1", "", {{"Cookie", "\xA0id=2"}}) == "&id=1,2");  // Latin-1's no-break space
    // The form copy, capped: past AppSec's body limit it would be dropped, cut (joins lost) or skipped.
    {
        const std::string want = "id=1&id=%41&x=%25&id=1,%41&id=q%25,1,%41&x=%25,c";
        const Headers ck = {{"Cookie", "x=c"}};
        std::string out = "old";
        CHECK(FormCopy("id=1&id=%u0041&x=%", "id=q%&y", ck, want.size(), &out) && out == want);
        out = "old";
        CHECK(!FormCopy("id=1&id=%u0041&x=%", "id=q%&y", ck, want.size() - 1, &out) && out == "old");  // no rest: refused
        std::vector<Reading> rest;
        CHECK(FormCopy("id=1&id=%u0041&x=%", "id=q%&y", ck, want.size() - 1, &out, 0, &rest) && out == "id=1&id=%41&x=%25" && rest.size() == 1);
        CHECK(rest[0].body == "id=1,%41&id=q%25,1,%41&x=%25,c" && rest[0].type == "application/x-www-form-urlencoded" && rest[0].query.empty());
        out = "old";
        CHECK(!FormCopy("id=1&id=%u0041&x=%", "", ck, 16, &out) && out == "old");  // escaped body alone is 17
        // About 9x: a stray '%' triples, then the Form and the Params joins repeat the values.
        const std::string pct = "a=" + std::string(1000, '%') + "&a=";
        CHECK(FormCopy(pct, "a=", {}, 1 << 20, &out) && out.size() > 9 * pct.size() - 100);
        CHECK(!FormCopy(pct, "a=", {}, 3000, &out, 0, &rest));
        auto copy = [&out](const char* body) { return FormCopy(body, "", {}, 1 << 20, &out) ? out : "fail"; };
        // Coraza's form parser keeps one value list per lower-cased name, in Go map order: names Go folds together
        // go as their first spelling, so a later spelling cannot overwrite the value with the payload.
        CHECK(copy("cmd=ls&CMD=x") == "cmd=ls&cmd=x&cmd=ls,x");
        CHECK(copy("k=1&%E2%84%AA=2") == "k=1&k=2&k=1,2");                    // Kelvin sign: Go lower-cases it to k
        CHECK(copy("i=1&%C4%B0=2") == "i=1&i=2&i=1,2");                       // U+0130: Go's i, not .NET's
        CHECK(copy("%C3%A9=1&%C3%89=2") == "%C3%A9=1&%C3%A9=2&%C3%A9=1,2");
        CHECK(copy("x%FF=1&X%FF=2") == "x%FF=1&x%FF=2&x%FF=1,2");             // invalid UTF-8: U+FFFD for both
        CHECK(copy("id=a&%C4%B0d=x&id=b") == "id=a&id=x&id=b&id=a,x,b&id=a,b");
        CHECK(copy("cmd=1&x&CMD=2&%63md=3&X=4") == "cmd=1&x&cmd=2&%63md=3&x=4&cmd=1,2,3");
        // A long text sent as a form (curl -d @file) is pairs without '=': over the limit their join is another call.
        CHECK(copy("a b&c") == "a b&c&=a b,c");
        const std::string text = std::string(500, 'x') + "&" + std::string(499, 'y');
        rest.clear();
        CHECK(FormCopy(text, "", {}, 2000, &out, 0, &rest) && out == text && rest.size() == 1);
        CHECK(rest[0].body == "=" + std::string(500, 'x') + "," + std::string(499, 'y'));
        CHECK(copy("a&A=1") == "a&a=1" && copy("id=1") == "id=1");
        // ASP.NET Core's jQuery names: x[] and [x] bind x, x[y] binds x.y; indexes and malformed names stay.
        CHECK(copy("jk[]=1") == "jk[]=1&jk=1" && copy("jk%5B%5D=1") == "jk%5B%5D=1&jk=1" && copy("[jk]=1") == "[jk]=1&jk=1");
        CHECK(copy("a[b]=1") == "a[b]=1&a.b=1&a=1" && copy("a[b=1") == "a[b=1" && copy(".x=1") == ".x=1");
        // MVC binds ids[0] to the collection ids, items[0].cmd to its elements' cmd; after an "ids.index" any key does.
        CHECK(copy("ids[0]=1&ids%5B1%5D=2") == "ids[0]=1&ids%5B1%5D=2&ids=1&ids=2");
        CHECK(copy("items[0].cmd=1") == "items[0].cmd=1&items.cmd=1" && copy("[0].cmd=1") == "[0].cmd=1&cmd=1" && copy("[0]=1") == "[0]=1");
        CHECK(copy("m[0][1]=1") == "m[0][1]=1&m=1" && copy("i[0][n]=1") == "i[0][n]=1&i%5B0%5D.n=1&i.n=1");
        CHECK(copy("ids.Index=k&ids[k]=1") == "ids.Index=k&ids[k]=1&ids.k=1&ids=1");
        // That pair can be in the URL and the element in the form, or the other way around. jQuery's nested names stay.
        CHECK(copy("items[k].cmd=1") == "items[k].cmd=1&items.k.cmd=1&items.cmd=1" && copy("ids[k]=1") == "ids[k]=1&ids.k=1&ids=1");
        CHECK(copy("c[0][s][v]=1") == "c[0][s][v]=1&c%5B0%5D.s.v=1&c.s.v=1" && copy("c[a][b]=1") == "c[a][b]=1&c.a.b=1");
        // An "index" of something else takes no property's name away.
        CHECK(copy("items[0][cmd]=1&index=1") == "items[0][cmd]=1&index=1&items%5B0%5D.cmd=1&items.cmd=1&items=1");
        {  // what does not fit into 1000 arguments goes as complete lists, each name replaced by the one read so
            auto pairs = [](const std::string& b) { return 1 + std::count(b.begin(), b.end(), '&'); };
            auto calls = [&](const std::string& body, unsigned s = 0, const Headers& h = {}, const std::string& query = "", size_t limit = 1 << 20) {
                std::vector<Reading> more;
                std::string first;
                CHECK(FormCopy(body, query, h, limit, &first, s, &more));
                std::vector<std::string> all = {first};
                for (const Reading& x : more) all.push_back(x.body);
                for (const std::string& b : all) CHECK(pairs(b) <= 1000 && b.size() <= limit);
                return all;
            };
            auto pad = [](int n) {
                std::string b;
                for (int i = 0; i < n; ++i) b += "&p" + std::to_string(i) + "=1";
                return b;
            };
            // Padding takes no name away, for a rule on two arguments neither: both are in one call.
            for (int n : {990, 997, 998}) {
                auto one = calls("mode=run&cmd[0]=whoami" + pad(n));
                CHECK(one.size() == (n == 990 || n == 997 ? 1u : 2u) && Has(one.back(), "mode=run&") && Has(one.back(), "&cmd=whoami"));
                CHECK(Has(one[0], "&cmd[0]=whoami") && pairs(one[0]) == (one.size() == 1 ? n + 3 : n + 2));
            }
            auto both = calls("mode=run&a[]=x&i[0][n]=whoami&q=un&q=ion" + pad(994));  // 999 pairs
            CHECK(both.size() == 3 && both[0].find("mode=run&a[]=x&i[0][n]=whoami&q=un&q=ion&p0=1") == 0 && pairs(both[0]) == 1000 && Has(both[0], "&q=un,ion"));
            both = calls("mode=run&a[]=x&i[0][n]=whoami&q=un&q=ion" + pad(995));  // 1000: no room for the join either
            CHECK(both.size() == 4 && pairs(both[0]) == 1000 && !Has(both[0], "un,ion"));
            CHECK(both[1].find("mode=run&a=x&i%5B0%5D.n=whoami&q=un&q=ion&p0=1") == 0 && both[2].find("mode=run&a=x&i.n=whoami&") == 0);
            CHECK(both[3].find("mode=run&a[]=x&i[0][n]=whoami&p0=1") == 0 && Has(both[3], "&q=un,ion"));
            CHECK(calls("i.index=a&c[0][k]=whoami" + pad(998))[3].find("i.index=a&c=whoami&") == 0);
            // PHP's names, and the values classic ASP reads.
            CHECK(calls("mode=run&+cmd=whoami" + pad(998), kScriptPhp).back().find("mode=run&cmd=whoami&p0=1") == 0);
            both = calls("mode=run&id=un%ion&id=x" + pad(997), kScriptAsp);
            CHECK(both.size() == 4 && both[1].find("mode=run&id=union&id=x&") == 0 && Has(both[2], "&id=union,x") && Has(both[3], "&id=un%25ion,x"));
            // The join over the query and the cookies counts too; what only those two share is in the URI.
            both = calls("id=ion&z=1" + pad(998), 0, {{"Cookie", "id=x; k=2"}}, "id=un&k=1");
            CHECK(both.size() == 2 && Has(both[1], "&id=un,ion,x") && !Has(both[1], "k=1,2") && Has(both[1], "z=1"));
            // An ordinary form of one kind of names takes one more call.
            std::string grid = "Tok=t&Id=5", perms = "x=1", ids = "x=1", dotted = "x=1";
            for (int i = 0; i < 499; ++i) grid += "&Lines[" + std::to_string(i) + "].Qty=1";
            CHECK(calls(grid, 0, {{"Cookie", "Tok=t"}}, "Id=5").size() == 2);
            for (int i = 0; i < 600; ++i) {
                perms += "&perm[k" + std::to_string(i) + "]=1";
                ids += "&ids%5B%5D=7";
                dotted += "&a.b" + std::to_string(i) + "=1";
            }
            CHECK(calls(perms).size() == 3 && calls(ids).size() == 2 && calls(dotted).size() == 1 && calls(dotted, kScriptPhp).size() == 2);
            RequestInfo q;
            q.uri = "/x.php?" + dotted;
            q.script = kScriptPhp;
            std::vector<Reading> more;
            std::string first, head = BuildAppsecHeaders(q, {}, "KEY");
            CHECK(std::count(head.begin(), head.end(), '&') == 600 && ExtraReadings(q, {}, "", false, 1, 0, &first, &more) && more.size() == 1);
            CHECK(more[0].query.find("x=1&a_b0=1&") == 0 && more[0].type.empty() && more[0].body.empty() && first.empty());
            CHECK(Has(BuildAppsecHeaders(q, {{"Content-Type", "a/b"}}, "KEY", more[0]), "Uri: /x.php?x=1&a_b0=1&"));
            CHECK(HasLine(BuildAppsecHeaders(q, {{"Content-Type", "a/b"}}, "KEY", more[0]), "Content-Type: a/b\r\n"));
            // Over the byte limit as well.
            both = calls("ids[0]=" + std::string(1000, 'x'), 0, {}, "", 1500);
            CHECK(both.size() == 2 && both[1] == "ids=" + std::string(1000, 'x'));
            // Time and memory stay linear.
            std::string many;
            while (many.size() < (1 << 20)) many += "a[0][b]=%&";
            CHECK(Seconds([&] { CHECK(!FormCopy(many, "", {}, 1300000, &first, 7, &more)); }) < 5);
            CHECK(Seconds([&] { CHECK(FormCopy(many, "", {}, 8 << 20, &first, 7, &more)); }) < 10);
        }
        // PHP and classic ASP read names and '%' in their own way: only for paths they run.
        CHECK(ScriptOf("/a/x.PHP") == kScriptPhp && ScriptOf("/x.php/a") == kScriptPhp && ScriptOf("/x.asp") == kScriptAsp);
        CHECK(ScriptOf("/x.aspx") == kScriptNet && ScriptOf("/a.ASHX/b") == kScriptNet && ScriptOf("/php/a") == 0 && ScriptOf("/") == 0 && ScriptOf("") == 0);
        auto script = [&out](const char* body, unsigned s) { return FormCopy(body, "", {}, 1 << 20, &out, s) ? out : "fail"; };
        CHECK(script("+cmd=1", kScriptPhp) == "+cmd=1&cmd=1" && script("cmd%00x=1", kScriptPhp) == "cmd%00x=1&cmd=1");
        CHECK(script("my.pa+ram=1", kScriptPhp) == "my.pa+ram=1&my_pa_ram=1" && script("my[pa.ram=1", kScriptPhp) == "my[pa.ram=1&my_pa_ram=1");
        CHECK(script("+a.b[c.d][]z=1", kScriptPhp) == "+a.b[c.d][]z=1&%20a.b.c.dz=1&a_b%5Bc.d%5D%5B%5D=1&a_b.c.d=1");
        CHECK(script("cmd=1&a_b=2&x", kScriptPhp) == "cmd=1&a_b=2&x" && script("+=1&.[=2", kScriptPhp) == "+=1&.[=2&__=2");
        CHECK(script("+cmd=1&my.x=2", 0) == "+cmd=1&my.x=2" && script("+cmd=1", kScriptAsp) == "+cmd=1");
        CHECK(script("id=%un%ion+%S%E%L&b=1", kScriptAsp) == "id=%25un%25ion+%25S%25E%25L&b=1&id=union+SEL");
        CHECK(script("a%=%u0041%41%%41%", kScriptAsp) == "a%25=%41%41%25%41%25&a=%41%41%41");
        CHECK(script("id=1/%*&id=*%/x", kScriptAsp) == "id=1/%25*&id=*%25/x&id=1/%25*,*%25/x&id=1/*&id=*/x&id=1/*,*/x");
        CHECK(script("id=100%25&x=%u00e9", kScriptAsp) == "id=100%25&x=%C3%A9" && script("id=1%", 0) == "id=1%25");
        CHECK(script("id=1+UN\r\nION+SEL\tECT+p w&x=%\n41", kScriptAsp) == "id=1+UN\r\nION+SEL\tECT+p w&x=%25\n41&id=1+UNION+SELECT+pw&x=41");
        CHECK(script("id=UN\r\nION", kScriptPhp | kScriptNet) == "id=UN\r\nION" && script("id=a+b%20c%0D%0Ad", kScriptAsp) == "id=a+b%20c%0D%0Ad");
        if (GetACP() == 1252 || GetACP() == 65001) CHECK(script("id=1%uFF07", kScriptAsp) == "id=1%EF%BC%87&id=1%27" && script("id=1%uFF07", kScriptPhp) == "id=1%EF%BC%87");
        // Classic ASP cuts a name and a value at a decoded NUL; names equal after that are joined.
        CHECK(script("cmd%00x=pay&b=1%002", kScriptAsp) == "cmd%00x=pay&b=1%002&cmd=pay&b=1" && script("cmd%u0000x=a=%00b=c", kScriptAsp) == "cmd%00x=a=%00b=c&cmd=a=");
        CHECK(script("tok=saml2%u0000z&b=%002&c=3", kScriptAsp) == "tok=saml2%00z&b=%002&c=3&tok=saml2&b=" && script("tok=saml2%00z", 0) == "tok=saml2%00z");
        // Only '=' ends a name there, so a cut one goes on over '&'.
        CHECK(script("a=1&cmd%00&x=pay&b=2", kScriptAsp) == "a=1&cmd%00&x=pay&b=2&cmd=pay" && script("cmd%u0000&x&y=pay", kScriptAsp) == "cmd%00&x&y=pay&=cmd%00,x&cmd=pay");
        CHECK(script("cmd%00&x", kScriptAsp) == "cmd%00&x&=cmd%00,x&cmd" && script("a=1%00&x=2", kScriptAsp) == "a=1%00&x=2&a=1");
        CHECK(script("id%00x=un&id%00y=ion", kScriptAsp) == "id%00x=un&id%00y=ion&id=un&id=ion&id=un,ion" && script("cmd%00x=pay", 0) == "cmd%00x=pay");
        // A raw NUL ends the whole form there, and only there.
        const std::string nul("a=1&tok=saml2\0z&b=2", 19);
        CHECK(FormCopy(nul, "", {}, 1 << 20, &out, kScriptAsp) && out == nul + "&tok=saml2");
        CHECK(FormCopy(nul, "", {}, 1 << 20, &out, 0) && out == nul);
        // Classic ASP reads no multipart form: the text of its fields goes to AppSec once.
        const char* const fields = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nun ion\r\n--b--\r\n";
        std::string parts;
        CHECK(MultipartCopy("multipart/form-data; boundary=b", fields, false, "", {}, 1 << 20, &parts, kScriptAsp) && parts.empty());
        RequestInfo sq;
        sq.uri = "/s.php?+cmd=1&#=%x";
        sq.script = kScriptPhp | kScriptAsp;
        CHECK(Has(BuildAppsecHeaders(sq, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /s.php?+cmd=1&%23=%25x&%23=x&cmd=1\r\n"));
        sq.script = 0;
        RequestInfo jq;
        jq.uri = "/s?jk[]=1&Q=1&q=2";
        CHECK(Has(BuildAppsecHeaders(jq, {}, "KEY"), "X-Crowdsec-Appsec-Uri: /s?jk[]=1&Q=1&q=2&Q=1,2&jk=1\r\n"));
    }

    // Round 6 (live test 19a): the copy is capped at 2x max_body_bytes (within AppSec's 10 MiB), and an AppSec
    // failure (timeout included) on a request that sends AppSec over 16 KiB blocks even under passthrough.
    {
        CHECK(FormCopyLimit(65536) == 131072);
        CHECK(FormCopyLimit(4194304) == 8388608);           // 19a: a= + 3.3 MB '%' + HPP is a 9.9 MB copy
        CHECK(FormCopyLimit(8u << 20) == 10u << 20);        // AppSec's default max_body_size
        CHECK(FormCopyLimit(16u << 20) == 16u << 20);       // README: AppSec's limit raised to max_body_bytes
        CHECK(FormCopyLimit(0xFFFFFFFFu) == 0xFFFFFFFFu);   // no overflow
        Config pass;
        pass.log_only = false;
        pass.failure_blocks = false;
        CHECK(!FailureBlocks(pass, 0));                     // bodiless: engine down still passes (live 0c/23a)
        CHECK(!FailureBlocks(pass, kFailClosedBytes));
        CHECK(FailureBlocks(pass, kFailClosedBytes + 1));
        CHECK(FailureBlocks(pass, 9900000));                // 19a: a timed-out 9.9 MB copy no longer passes
        CHECK(FailureBlocks(pass, 300, true));              // a small request queued behind slow ones times out
        CHECK(!FailureBlocks(pass, 300, false));            // engine stopped (connect refused): passes
        Config ban = pass;
        ban.failure_blocks = true;
        CHECK(FailureBlocks(ban, 0));
        Config lo;  // log_only never blocks
        lo.failure_blocks = true;
        CHECK(!FailureBlocks(lo, 9900000));
    }

    // Body charsets ASP.NET would decode but AppSec cannot read.
    CHECK(!UnsafeBodyCharset(""));
    CHECK(!UnsafeBodyCharset("application/json"));
    CHECK(!UnsafeBodyCharset("application/x-www-form-urlencoded; charset=UTF-8"));
    CHECK(!UnsafeBodyCharset("text/plain; charset=\"iso-8859-1\""));
    CHECK(!UnsafeBodyCharset("text/plain;charset = windows-1252"));
    CHECK(UnsafeBodyCharset("application/x-www-form-urlencoded; charset=ibm037"));
    CHECK(UnsafeBodyCharset("application/x-www-form-urlencoded, charset=utf-16"));
    CHECK(UnsafeBodyCharset("application/json; charset=\"utf-32\""));
    CHECK(UnsafeBodyCharset("text/plain; charset=utf-7"));
    CHECK(UnsafeBodyCharset("text/plain; charset="));
    CHECK(UnsafeBodyCharset("text/plain; charset=utf-8; charset=utf-8"));
    CHECK(UnsafeBodyCharset("application/x-www-form-urlencoded; charset\xA0=ibm037"));  // U+00A0 as Latin-1
    CHECK(UnsafeBodyCharset("application/x-www-form-urlencoded; charset\x85=ibm037"));
    CHECK(UnsafeBodyCharset("application/x-www-form-urlencoded; charset\v=ibm037"));
    CHECK(!UnsafeBodyCharset("text/plain;\tcharset=utf-8"));
    // ASMX: a parameter starting with "charset", value after its first '='.
    CHECK(UnsafeBodyCharset("text/xml; charset_=ibm037"));
    CHECK(UnsafeBodyCharset("text/xml; charsetx=utf-16"));
    CHECK(UnsafeBodyCharset("application/soap+xml; charset x=ibm037"));
    CHECK(UnsafeBodyCharset("text/xml; charset-a = \"ibm037\""));
    CHECK(!UnsafeBodyCharset("text/xml; charset_=utf-8"));
    CHECK(!UnsafeBodyCharset("text/xml; charset; a=b"));
    {  // repeated charset= without a delimiter: still unsafe, and linear (no copy of the rest per repeat)
        std::string ct = "a/b; ";
        for (int i = 0; i < 20000; ++i) ct += "charset=";
        CHECK(UnsafeBodyCharset(ct));
        // Without '=' too, also when one ';' ends the value: each repeat must not look for its delimiter again.
        ct = "a/b; ";
        for (int i = 0; i < 300000; ++i) ct += "charset";
        CHECK(Seconds([&] { CHECK(!UnsafeBodyCharset(ct) && !UnsafeBodyCharset(ct + ";")); }) < 5);
        CHECK(UnsafeBodyCharset(ct + ";charset=ibm037") && UnsafeBodyCharset(ct + "=ibm037"));
        CHECK(UnsafeBodyCharset("a/b; charset;charset=utf-7") && !UnsafeBodyCharset("a/b; charsetcharset;charset=utf-8"));
    }

    // x-up-devcap-post-charset: ASP.NET's other charset source, used even without a body.
    CHECK(!UnsafeDevcapCharset({{"User-Agent", "UP"}}));
    CHECK(!UnsafeDevcapCharset({{"X-Up-Devcap-Post-Charset", " UTF-8 "}}));
    CHECK(UnsafeDevcapCharset({{"x-up-devcap-post-charset", "ibm037"}}));
    CHECK(UnsafeDevcapCharset({{"X-UP-DEVCAP-POST-CHARSET", ""}}));
    CHECK(UnsafeDevcapCharset({{"x-up-devcap-post-charset", "utf-8"}, {"x-up-devcap-post-charset", "utf-8"}}));

    // us-ascii: .NET decodes each byte >= 0x80 as '?', which AppSec does not see (run on .NET Framework 4.8).
    {
        const std::string ascii = "text/xml; charset=us-ascii", form = "application/x-www-form-urlencoded; charset=\"ASCII\"";
        const Headers none, up = {{"X-Up-Devcap-Post-Charset", " US-ASCII"}};
        CHECK(!UnsafeAscii(ascii, none, "<a>x?</a>", "a=1&b=%3F%7f") && !UnsafeAscii(form, none, "a=100%&b=%41+%zz", ""));
        CHECK(UnsafeAscii(ascii, none, "<?a \xC3\xA9><s:Envelope/>", "") && UnsafeAscii("application/json; charset=ascii", none, "\"<\xFFphp\"", ""));
        CHECK(UnsafeAscii(form, none, "u=https://evil.example%FF.trusted.example/", "") && UnsafeAscii(form, none, "u=%c3%a9", ""));
        CHECK(!UnsafeAscii("application/json; charset=us-ascii", none, "\"100%ff\"", ""));  // %XX is text outside a form
        // The query: "<%FFphp" reads "<?php"; UTF-8 there is any URL library's, whatever the body's charset.
        CHECK(UnsafeAscii(ascii, none, "", "a=%3C%FFphp") && UnsafeAscii(ascii, none, "", "a=<\xFFphp") && !UnsafeAscii(ascii, none, "", "q=caf%C3%A9&r=\xC3\xA9"));
        CHECK(UnsafeAscii("", up, "", "a=%80") && UnsafeAscii("text/plain", up, "\xC3\xA9", "") && !UnsafeAscii("text/plain", up, "x", "y"));
        // Any other charset: those bytes stay non-ASCII to .NET too.
        for (const char* ct : {"", "text/xml", "text/xml; charset=utf-8", "text/plain; charset=windows-1252", "text/plain; charset=utf-8; note=ascii"})
            CHECK(!UnsafeAscii(ct, none, "\xC3\xA9\xFF", "a=%FF"));
    }

    // A body that names its own charset: UTF-16/32 byte-order marks, XML auto-detect, XML encoding=.
    {
        using sv = std::string_view;
        CHECK(!UnsafeBodyEncoding(sv()));
        CHECK(!UnsafeBodyEncoding(sv("{\"q\":1}")));
        CHECK(!UnsafeBodyEncoding(sv("\xEF\xBB\xBF{\"q\":1}")));  // UTF-8 BOM is fine
        CHECK(!UnsafeBodyEncoding(sv("<?xml version=\"1.0\"?><a/>")));
        CHECK(!UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding='UTF-8'?><a/>")));
        CHECK(!UnsafeBodyEncoding(sv("\xEF\xBB\xBF<?xml version=\"1.0\" encoding = \"windows-1252\"?>")));
        CHECK(!UnsafeBodyEncoding(sv("<a>\0</a>", 8)));
        CHECK(UnsafeBodyEncoding(sv("\xFF\xFE{\0\"\0", 6)));        // UTF-16LE BOM
        CHECK(UnsafeBodyEncoding(sv("\xFE\xFF\0{", 4)));            // UTF-16BE BOM
        CHECK(UnsafeBodyEncoding(sv("\xFF\xFE\0\0{\0\0\0", 8)));    // UTF-32LE BOM
        CHECK(UnsafeBodyEncoding(sv("\0\0\xFE\xFF\0\0\0{", 8)));    // UTF-32BE BOM
        CHECK(UnsafeBodyEncoding(sv("\xFF\xFE", 2)));
        CHECK(UnsafeBodyEncoding(sv("<\0?\0x\0", 6)));              // XML UTF-16LE, no BOM
        CHECK(UnsafeBodyEncoding(sv("\0<\0?\0x", 6)));              // XML UTF-16BE
        CHECK(UnsafeBodyEncoding(sv("\0\0\0<\0\0\0?", 8)));         // XML UTF-32BE
        CHECK(UnsafeBodyEncoding(sv("<\0\0\0?\0\0\0", 8)));         // XML UTF-32LE
        CHECK(UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding=\"ibm037\"?>")));
        CHECK(UnsafeBodyEncoding(sv("<?xml version=\"1.0\" ENCODING=\"utf-16\"?>")));
        CHECK(UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding=utf-7?>")));
        CHECK(UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding=\"utf-8")));  // cut before "?>"
        CHECK(UnsafeBodyEncoding(sv("<\0a\0", 4)));                 // UTF-16LE, no declaration
        CHECK(UnsafeBodyEncoding(sv("\0<\0a", 4)));                 // UTF-16BE
        CHECK(UnsafeBodyEncoding(sv("\0\0<\0", 4)));                // UCS-4 2143
        CHECK(UnsafeBodyEncoding(sv("\0<\0\0", 4)));                // UCS-4 3412
        CHECK(UnsafeBodyEncoding(sv("\x4C\x6F\xA7\x94\x93\x40")));    // "<?xml " in EBCDIC (cp037, cp500, cp273, cp1140)
        CHECK(!UnsafeBodyEncoding(sv("Lorem")) && !UnsafeBodyEncoding(sv("Lo\xC2\xA7")));
        CHECK(!UnsafeBodyEncoding(sv("\0\0\1\0", 4)));              // ICO header: a bare 00 00 is fine
        CHECK(!UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding=\"utf8\"?><a/>")));
        CHECK(!UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding=\"Latin1\"?><a/>")));
        CHECK(UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding=\"shift_jis\"?><a/>")));
        CHECK(!UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding = 'us-ascii'?><a>x</a>")));
        CHECK(UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding = 'us-ascii'?><?a \xC3\xA9><a>x</a>")));
        CHECK(!UnsafeBodyEncoding(sv("<?xml version=\"1.0\" encoding='utf-8'?><a>\xC3\xA9</a>")));
        std::string padded = "<?xml version=\"1.0\"" + std::string(600, ' ') + "encoding=\"utf-8\"?>";
        CHECK(UnsafeBodyEncoding(padded));                          // no "?>" in the first 512 bytes
    }

    // Content-Encoding: AppSec would read the compressed bytes; only identity (or nothing) is safe.
    CHECK(!UnsafeContentEncoding({{"Content-Type", "text/plain"}}));
    CHECK(!UnsafeContentEncoding({{"Content-Encoding", ""}}));
    CHECK(!UnsafeContentEncoding({{"Content-Encoding", " Identity "}}));
    CHECK(!UnsafeContentEncoding({{"content-encoding", "identity, identity"}}));
    CHECK(UnsafeContentEncoding({{"Content-Encoding", "gzip"}}));
    CHECK(UnsafeContentEncoding({{"CONTENT-ENCODING", " BR "}}));
    CHECK(UnsafeContentEncoding({{"Content-Encoding", "identity, deflate"}}));
    CHECK(UnsafeContentEncoding({{"Content-Encoding", "identity"}, {"Content-Encoding", "gzip"}}));
    CHECK(UnsafeContentEncoding({{"Content-Encoding", "identity\v"}}));

    // Client X-Crowdsec-Appsec-* headers are dropped from the AppSec call, so they are a detection.
    CHECK(!SpoofedAppsecHeader({{"Accept", "*/*"}, {"X-Crowdsec-Appsec", "x"}, {"X-Crowdsec-Appsecx", "x"}}));
    CHECK(SpoofedAppsecHeader({{"X-Crowdsec-Appsec-Note", "' UNION SELECT 1--"}}));
    CHECK(SpoofedAppsecHeader({{"Accept", "*/*"}, {"x-crowdsec-appsec-ip", "1.2.3.4"}}));

    // Config: quoted values keep YAML's escaped quotes.
    {
        std::vector<std::string> qe;
        Config qc = ParseConfig("api_key: 'it''s'\nappsec_url: \"http://h/a\\\"b\\\\c\"  # x\n", &qe);
        CHECK(qe.empty());
        CHECK(qc.api_key == "it's");
        CHECK(qc.appsec_url == "http://h/a\"b\\c");
        qe.clear();
        ParseConfig("api_key: 'abc\n", &qe);
        CHECK(qe.size() == 1);
    }

    // Multipart: only the canonical form browsers, curl and .NET HttpClient send is accepted.
    {
        auto bad = [](const std::string& ct, const std::string& body) { return UnsafeMultipart(ct, body, false); };
        auto badCut = [](const std::string& ct, const std::string& body) { return UnsafeMultipart(ct, body, true); };
        const std::string mp = "multipart/form-data; boundary=";
        const std::string field = "--b1\r\nContent-Disposition: form-data; name=\"cmd\"\r\n\r\nx\r\n--b1--\r\n";
        auto part = [](const std::string& headers) { return "--b1\r\n" + headers + "\r\n\r\nx\r\n--b1--\r\n"; };
        auto cd = [&](const std::string& value) { return bad(mp + "b1", part("Content-Disposition: " + value)); };
        CHECK(!bad("application/json", "{}"));
        CHECK(!bad("text/plain", "--b1\r\nx"));

        // Real clients: accepted.
        const std::string wk = "----WebKitFormBoundary7MA4YWxkTrZu0gW";
        CHECK(!bad(mp + wk, "--" + wk + "\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--" + wk +
                                "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n\r\n--" + wk +
                                "\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"caf\xC3\xA9 1.png\"\r\n"
                                "Content-Type: image/png\r\n\r\n\x89PNG\r\n\x1A\n\x01--x\r\n--" + wk + "--\r\n"));  // Chrome/Edge
        const std::string ff = "----geckoformboundary4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c";
        CHECK(!bad(mp + ff, "--" + ff + "\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n\xE5\x90\x8D\r\n--" + ff +
                                "\r\nContent-Disposition: form-data; name=\"f1\"; filename=\"\"\r\n"
                                "Content-Type: application/octet-stream\r\n\r\n\r\n--" + ff + "--\r\n"));  // Firefox, empty file
        const std::string cu = "------------------------d74496d66958873e";
        CHECK(!bad(mp + cu, "--" + cu + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n"
                                "Content-Type: text/plain\r\n\r\nhello\nworld\n\r\n--" + cu + "--\r\n"));  // curl -F
        const std::string net = "3f2a6c1e-8b4d-4e2f-9a1b-0c7d5e6f8a9b";
        // .NET HttpClient MultipartFormDataContent / pwsh Invoke-WebRequest -Form, bytes as .NET 10 writes them.
        const std::string netBody = "--" + net + "\r\nContent-Type: text/plain; charset=utf-8\r\n"
                                    "Content-Disposition: form-data; name=x\r\n\r\nvalue\r\n--" + net +
                                    "\r\nContent-Type: application/octet-stream\r\n"
                                    "Content-Disposition: form-data; name=file; filename=a.bin; filename*=utf-8''a.bin"
                                    "\r\n\r\n\x01\x02\x03\r\n--" + net + "\r\n"
                                    "Content-Disposition: form-data; name=\"my field\"; filename=\"a b.txt\"; "
                                    "filename*=utf-8''a%20b.txt\r\n\r\nz\r\n--" + net + "--\r\n";
        CHECK(!bad(mp + "\"" + net + "\"", netBody));
        // OkHttp / Retrofit: Content-Length per part.
        CHECK(!bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Length: 5\r\n\r\nAlpha\r\n"
                              "--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n"
                              "Content-Type: text/plain; charset=utf-8\r\nContent-Length: 2\r\n\r\nhi\r\n--b1--\r\n"));
        // Guzzle / Laravel Http.
        CHECK(!bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"x\"\r\nContent-Length: 1\r\n\r\n1\r\n--b1--\r\n"));
        // Apache HttpClient 4.x MultipartEntityBuilder, STRICT mode.
        const std::string apache = "--b1\r\nContent-Disposition: form-data; name=\"x\"\r\n"
                                   "Content-Type: text/plain; charset=ISO-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
                                   "1\r\n--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n"
                                   "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n"
                                   "\xFF\x01\r\n--b1--\r\n";
        CHECK(!bad(mp + "b1", apache));
        // ISO-8859-1 (or us-ascii) form field: ASP.NET Core decodes with it, Go keeps bytes, so ASCII only.
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"x\"\r\n"
                             "Content-Type: text/plain; charset=ISO-8859-1\r\n\r\n\xBC\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"x\"\r\n"
                             "Content-Type: text/plain; charset=us-ascii\r\n\r\n\xC2\xBC\r\n--b1--\r\n"));
        CHECK(badCut(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"x\"\r\n"
                                "Content-Type: text/plain; charset=iso-8859-1\r\n\r\nab\xE9"));
        // Other part headers stay limited.
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Length: 1\r\nContent-Length: 1")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Length: -1")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Length: 1 ")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Length:")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: 8bit\r\n"
                                  "Content-Transfer-Encoding: binary")));
        // Spring RestTemplate / WebClient: no space after ';' in Content-Type headers.
        CHECK(!bad("multipart/form-data;boundary=Rk2x_9-abc",
                   "--Rk2x_9-abc\r\nContent-Disposition: form-data; name=\"x\"\r\nContent-Type: text/plain;charset=UTF-8\r\n"
                   "Content-Length: 1\r\n\r\n1\r\n--Rk2x_9-abc--\r\n"));
        // curl -F 'f=@plain.txt;type=text/plain;charset=utf-8'.
        CHECK(!bad(mp + cu, "--" + cu + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"plain.txt\"\r\n"
                                "Content-Type: text/plain;charset=utf-8\r\n\r\nhi\r\n--" + cu + "--\r\n"));
        CHECK(!bad("Multipart/Form-Data; boundary=\"b1\"; charset=UTF-8", field));
        CHECK(!bad("multipart/form-data; charset=utf-8; boundary=b1", field));
        CHECK(!bad(mp + "\"a'()+_-./:=?Z9\"", "--a'()+_-./:=?Z9\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"
                                                "\r\n--a'()+_-./:=?Z9--"));  // all bchars but ','; no CRLF after the close
        CHECK(!bad(mp + std::string(70, '-'), "--" + std::string(70, '-') + "\r\nContent-Disposition: form-data; "
                                              "name=\"a\"\r\n\r\nx\r\n--" + std::string(70, '-') + "--\r\n"));
        CHECK(!bad(mp + "b1", part("content-disposition:form-data; name=\"a\"\r\nCONTENT-TYPE: text/plain; charset=us-ascii")));
        CHECK(!bad(mp + "b1", part("Content-Disposition: form-data; name=\"f\"; filename=\"my name=1.txt\"")));
        // Truncated by max_body_bytes: the prefix is judged, a missing close is fine.
        CHECK(!badCut(mp + "b1", ""));
        CHECK(!badCut(mp + "b1", "--b"));
        CHECK(!badCut(mp + "b1", "--b1\r\nContent-Disposition: form-da"));
        CHECK(!badCut(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nsome val"));
        CHECK(!badCut(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1"));
        CHECK(!badCut(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1-"));
        CHECK(!badCut(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1--\r"));
        CHECK(badCut(mp + "b1", "x--b1\r\n"));                                  // still judged up to the cut
        CHECK(badCut(mp + "b1", "--b1\r\nX-Foo: y\r\nContent-Disp"));
        CHECK(badCut(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b1\r\n"));
        CHECK(badCut(mp + "b1", "--b1\r\n" + std::string(9000, 'a')));         // header block over 8 KB
        CHECK(badCut("multipart/mixed; boundary=b1", ""));
        CHECK(bad(mp + "b1", ""));                                              // not truncated: no close

        // Rule 1: Content-Type.
        CHECK(bad("multipart/mixed; boundary=b1", field));
        CHECK(bad("multipart/form-data-x; boundary=b1", field));
        CHECK(bad("multipart /form-data; boundary=b1", field));
        CHECK(bad("multipart/form-data", field));
        CHECK(bad(mp, field));
        CHECK(bad(mp + "\"\"", field));
        CHECK(bad(mp + "\" \"", field));
        CHECK(bad(mp + "b1; boundary=b1", field));                             // duplicate
        CHECK(bad("multipart/form-data; boundary=\"b1\"; BOUNDARY=b1", field));
        CHECK(bad("multipart/form-data; boundary*=utf-8''b1", field));         // RFC 2231
        CHECK(bad("multipart/form-data; boundary=\"b1\"; charset*=utf-8''utf-8", field));
        CHECK(bad("multipart/form-data; boundary=\"b1\"; foo=bar", field));
        CHECK(bad("multipart/form-data; a=\"; boundary=b1\"; boundary=b1", field));
        CHECK(bad("multipart/form-data; boundary=\"b1\"; charset=utf-16", field));
        CHECK(bad("multipart/form-data; boundary=\"b1\"; charset=utf-8; charset=utf-8", field));
        CHECK(bad(mp + "\"b\\1\"", "--b\\1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b\\1--\r\n"));
        CHECK(bad(mp + "\"b1 \"", "--b1 \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1 --\r\n"));
        CHECK(bad(mp + "\"a b\"", ""));
        CHECK(bad(mp + "a@b", ""));
        CHECK(bad(mp + "\"a@b\"", ""));
        CHECK(bad(mp + "a:b", ""));                                             // ':' only quoted
        CHECK(bad(mp + std::string(71, '-'), ""));
        // Unquoted boundary then charset (Apache HttpClient 4 setCharset(UTF_8)): System.Web reads "b1;..." and
        // sees no parts; "--b1;" in the body is refused by the delimiter rule.
        CHECK(!bad(mp + "b1;charset=utf-8", field));
        CHECK(!bad(mp + "b1; charset=utf-8", field));
        const std::string hc = "Ab3_-xYz9Qw-_8812KkLmNoPqRsT";
        CHECK(!bad(mp + hc + "; charset=UTF-8",
                   "--" + hc + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--" + hc + "--\r\n"));
        CHECK(bad(mp + "b1; charset=utf-8", "--b1;\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b1--\r\n"));
        // ',' in a quoted boundary: System.Web finds the charset inside it and decodes the form as us-ascii.
        const std::string cb = "a,charset=us-ascii,b";
        CHECK(bad(mp + "\"" + cb + "\"", "--" + cb + "\r\nContent-Disposition: form-data; name=\"returnUrl\"\r\n\r\n"
                                         "https://evil.example\xFF.trusted.example/\r\n--" + cb + "--\r\n"));
        CHECK(bad(mp + "\"a,b\"", "--a,b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--a,b--\r\n"));
        CHECK(!bad(mp + "\"a=b:c\"", "--a=b:c\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--a=b:c--\r\n"));
        CHECK(bad(mp + "b1 ; charset=utf-8", field));
        CHECK(bad(mp + "b1;y", field));
        CHECK(bad(mp + "b1,y", field));
        CHECK(bad(mp + "b1;", field));
        CHECK(!bad("multipart/form-data;boundary=b1", field));                  // Spring sends no space
        CHECK(!bad("multipart/form-data;charset=utf-8;boundary=b1", field));
        CHECK(bad("multipart/form-data;  boundary=b1", field));
        CHECK(bad("multipart/form-data; boundary =b1", field));
        CHECK(bad("multipart/form-data; boundary= b1", field));
        // Rule 2: the body starts with the first delimiter.
        CHECK(bad(mp + "b1", "preamble\r\n" + field));
        CHECK(bad(mp + "b1", "\r\n" + field));
        CHECK(bad(mp + "b1", "--b1 \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\nContent-Disposition: form-data; name=\"a\"\n\nx\n--b1--\n"));  // LF only
        // An empty form (FormData with no entries; Go's Writer.Close() with no parts).
        CHECK(!bad(mp + wk, "--" + wk + "--\r\n"));
        CHECK(!bad(mp + "b1", "--b1--"));
        CHECK(!badCut(mp + "b1", "--b1-"));  // empty form cut inside its close delimiter
        CHECK(bad(mp + "b1", "--b1-"));
        CHECK(!bad(mp + "b1", "\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1--x"));
        CHECK(bad(mp + "b1", "--b1--\r\n\r\n"));
        CHECK(bad(mp + "b1", "\r\n\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "\r\n--b1--\r\n--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "x--b1\r\n filename=x\r\n"));                      // mid-line first delimiter
        CHECK(bad(mp + "b", "x--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n"
                            "' UNION SELECT password FROM users-- \r\n--b--\r\n"));
        // Rule 3: "--B" only right after CRLF, followed by CRLF or "--".
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx--b1\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b1\r\n"
                             "Content-Disposition: form-data; name=\"b\"\r\n\r\ny\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx\r\n--b1 \r\n"
                             "Content-Disposition: form-data; name=\"z\"; filename=\"a\"\r\n\r\n' OR 1=1--\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1\t\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1x\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1-\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--b1\r\n"
                             "Content-Disposition: form-data; name=\"b\"\r\n\r\ny\r\n--b1--\r\n"));  // no CRLF before
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1\r"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a\"\r\n\r\n"
                             "\xFF\xFE" "x--b1y\r\n--b1--\r\n"));  // file content is checked too
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"; filename=\"--b1\"")));
        CHECK(bad(mp + "b1", "--b1\r\n" + field));                             // "--b1" as a header line
        // Rule 4: part headers.
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\n"
                                  "Content-Transfer-Encoding: quoted-printable")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nX-Foo: y")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nX{: y")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"cmd\"\r\n filename=\"x\"")));  // folded
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\n"
                                  "Content-Disposition: form-data; name=\"b\"")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n"
                                  "Content-Type: text/plain")));
        CHECK(bad(mp + "b1", part("Content-Type: text/plain")));                // no Content-Disposition
        CHECK(bad(mp + "b1", part("Content-Disposition : form-data; name=\"a\"")));
        CHECK(bad(mp + "b1", part("Content-Disposition:\tform-data; name=\"a\"")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\x01")));
        CHECK(bad(mp + "b1", part(std::string("Content-Disposition: form-data; name=\"a\0\"", 41))));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\rContent-Type: text/plain")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"\nContent-Type: text/plain")));
        CHECK(bad(mp + "b1", part("garbage")));
        CHECK(bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"; filename=\"" + std::string(8200, 'a') + "\"")));
        // Rule 5: Content-Disposition.
        CHECK(!cd("form-data; name=filename"));                                // unquoted token (.NET)
        CHECK(!cd("form-data; name=\"cmd\"; filename=x"));
        CHECK(!cd("form-data; name=\"cmd\"; filename=\"x\"; filename*=utf-8''x"));  // .NET adds this for files
        CHECK(!cd("form-data; name=f; filename=\"caf\xC3\xA9.txt\"; filename*=UTF-8''caf%c3%A9.txt"));
        CHECK(cd("form-data; name=a@b"));                                      // unquoted: token only
        // PHP takes a single quote for a quote: the fields cmd, "a';" and cmd, none of them a file.
        CHECK(cd("form-data; name='cmd'") && cd("form-data; name=a'; filename=b'") && cd("form-data; name='cmd''; filename=b'"));
        CHECK(cd("form-data; name=it's"));                                     // known false positive (limits.md)
        CHECK(!cd("form-data; name=x; filename=it's.pdf") && !cd("form-data; name=\"a'b\"") && !cd("form-data; name=\"it's\"; filename=\"b'\""));
        CHECK(cd("form-data; name=a b"));
        CHECK(cd("form-data; name=\"a\"; filename="));
        CHECK(cd("form-data; name=\"a\"; filename=x;"));
        CHECK(cd("form-data; name=\"cmd\"; filename*=UTF-8''x"));              // filename* alone
        CHECK(cd("form-data; name=\"f\"; filename=\"a.txt\"; filename*=utf-8''shell.aspx"));  // filename* differs
        CHECK(cd("form-data; name=\"f\"; filename=\"\"; filename*=utf-8''"));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\"; filename*=\"utf-8''a\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\"; filename*=iso-8859-1''a"));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\"; filename*=utf-8'en'a"));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\"; filename*=utf-8''%6"));
        CHECK(cd("form-data; name=\"f\"; filename=\"a%\"; filename*=utf-8''a%"));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\"; filename*=utf-8''a; x=1"));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\"; filename*=utf-8''a; filename*=utf-8''a"));
        // RFC 2047 encoded-word filename: ASP.NET Core decodes it ("" = form field, or another name), Go does not.
        CHECK(cd("form-data; name=\"q\"; filename=\"=?utf-8?B??=\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"=?utf-8?B?c2hlbGwuYXNweA==?=\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"a=?b\""));
        // .NET HttpClient with a non-ASCII file name: the word must decode to the filename* bytes.
        const std::string nb = "0123456789abcdef0123456789abcdef";
        CHECK(!bad(mp + "\"" + nb + "\"", "--" + nb + "\r\nContent-Type: application/octet-stream\r\n"
                   "Content-Disposition: form-data; name=file; filename=\"=?utf-8?B?5YaZ55yfLmpwZw==?=\"; "
                   "filename*=utf-8''%E5%86%99%E7%9C%9F.jpg\r\n\r\nxx\r\n--" + nb + "--\r\n"));
        CHECK(!cd("form-data; name=f; filename=\"=?UTF-8?B?w6k=?=\"; filename*=utf-8''%C3%A9"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?5YaZ55yfLmpwZw==?=\"; filename*=utf-8''shell.aspx"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?c2hlbGwuYXNweA==?=\"; filename*=utf-8''shell.aspx.txt"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B??=\"; filename*=utf-8''"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?Q?a?=\"; filename*=utf-8''a"));
        CHECK(cd("form-data; name=f; filename=\"=?iso-8859-1?B?6Q==?=\"; filename*=utf-8''%E9"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?YQ?=\"; filename*=utf-8''a"));        // no padding
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?YR==?=\"; filename*=utf-8''a"));      // non-zero pad bits
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?Y===?=\"; filename*=utf-8''a"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?YQ==?=x\"; filename*=utf-8''a"));
        CHECK(cd("form-data; name=f; filename=\"x=?utf-8?B?YQ==?=\"; filename*=utf-8''a"));
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?ImEi?=\"; filename*=utf-8''%22a%22"));  // '"' decoded
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?YQ0K?=\"; filename*=utf-8''a%0D%0A"));  // CRLF decoded
        CHECK(cd("form-data; name=f; filename=\"=?utf-8?B?YQ==?=\""));                            // no filename*
        // Go mime/multipart and Ruby escape '"' and backslash with a backslash: known false positive (README).
        CHECK(cd("form-data; name=\"f\"; filename=\"a\\\"b.txt\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"a\\\\b.txt\""));
        CHECK(bad(mp + "X", "--X\r\nContent-Disposition: form-data; name=\"q\"; filename=\"=?utf-8?B??=\"\r\n\r\n"
                            "' UNION SELECT password FROM users--\r\n--X--\r\n"));
        // Disposition type must be lowercase: ASP.NET Core drops a "Form-Data" part, Go reads it.
        CHECK(cd("Form-Data; name=\"q\""));
        CHECK(cd("FORM-DATA; name=\"q\""));
        // Non-ASCII in a name: System.Web's NLS IndexOf matches U+FE66 as '=' and U+FB01 as "fi", so a fake
        // " filename=" inside the name renames the file (ok.jpg to AppSec, shell.aspx to the app).
        CHECK(bad(mp + "B", "--B\r\nContent-Disposition: form-data; name=\"a filename\xEF\xB9\xA6shell.aspx;\"; "
                            "filename=\"ok.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n<%@ Page %>\r\n--B--\r\n"));
        CHECK(cd("form-data; name=\"a fi\xC2\xADlename\xEF\xB9\xA6shell.aspx;\"; filename=\"ok.jpg\""));  // soft hyphen
        CHECK(cd("form-data; name=\"a filename\xEF\xB9\xA6shell.aspx;\""));  // no real filename: a file only to System.Web
        CHECK(bad(mp + "B", "--B\r\nContent-Disposition: form-data; name=\"q \xEF\xAC\x81lename\xEF\xB9\xA6X\"; "
                            "filename=ok.jpg\r\n\r\n' or 1=1--\r\n--B--\r\n"));  // U+FB01: a field to System.Web
        CHECK(cd("form-data; name=\"\xE5\x90\x8D" "1\""));  // any non-ASCII name: known false positive (README)
        // Known false positives kept, each would open a parser differential (README lists them).
        // Jersey puts filename (and modification-date, size) before name.
        CHECK(bad("multipart/form-data;boundary=Boundary_1_123456_1700000000000",
                  "--Boundary_1_123456_1700000000000\r\nContent-Type: text/plain\r\nContent-Disposition: form-data; "
                  "filename=\"a.txt\"; modification-date=\"Sun, 13 Dec 2026 10:00:00 GMT\"; size=2; name=\"file\"\r\n"
                  "\r\nhi\r\n--Boundary_1_123456_1700000000000--\r\n"));
        CHECK(cd("form-data; filename=\"a.txt\"; name=\"file\""));
        // Shift_JIS/Big5/GBK trail byte 0x5C (SJIS U+8868 = 95 5C): Go reads it as a quoted-string escape.
        CHECK(cd("form-data; name=\"f\"; filename=\"\x95\x5C.txt\""));
        CHECK(cd("form-data; name=\"\x83\x5Cx\""));
        // A raw backslash in a browser file name (macOS/Linux): the same escape differential.
        CHECK(cd("form-data; name=\"f\"; filename=\"Q1\\Q2 report.pdf\""));
        // Apache HttpClient addTextBody, default charset ISO-8859-1, non-ASCII value.
        CHECK(bad(mp + "abcDEF_123-xyz", "--abcDEF_123-xyz\r\nContent-Disposition: form-data; name=\"n\"\r\n"
                  "Content-Type: text/plain; charset=ISO-8859-1\r\n\r\nJos\xE9\r\n--abcDEF_123-xyz--\r\n"));
        // A UTF-8 BOM CSV sent as a field without filename (curl -F 'csv=<file.csv'); as a file it is accepted.
        CHECK(bad(mp + cu, "--" + cu + "\r\nContent-Disposition: form-data; name=\"csv\"\r\n\r\n\xEF\xBB\xBF"
                  "a,b\r\n1,2\r\n\r\n--" + cu + "--\r\n"));
        CHECK(!bad(mp + cu, "--" + cu + "\r\nContent-Disposition: form-data; name=\"csv\"; filename=\"e.csv\"\r\n"
                   "\r\n\xEF\xBB\xBF" "a,b\r\n--" + cu + "--\r\n"));
        // A quoted value ending in a byte >= 0x80: a DBCS lead byte eats System.Web's closing quote.
        CHECK(cd("form-data; name=\"q\"; filename=\"x\x81\""));
        CHECK(cd("form-data; name=\"q\x81\"; filename=\"x\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"\xE3\x81\x82\""));         // known false positive: non-ASCII last
        // Known false positives (README): a browser field name or extensionless file name ending in non-ASCII.
        // A UTF-8 continuation byte 0x81-0xBF is also a shift_jis/gbk/big5 lead byte, so it stays refused.
        CHECK(cd("form-data; name=\"\xD0\xB8\xD0\xBC\xD1\x8F\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"\xE5\x86\x99\xE7\x9C\x9F\""));
        CHECK(!cd("form-data; name=\"f\"; filename=\"\xE3\x81\x82.txt\""));
        CHECK(cd("form-data; name*=UTF-8''cmd"));
        CHECK(cd("form-data; name=\"a\"; name=\"b\""));
        CHECK(cd("form-data; name=\"a\"; filename=\"x\"; filename=\"y\""));
        CHECK(cd("form-data; filename=\"a.txt\"; name=\"f\""));
        CHECK(cd("form-data; filename=\"a.txt\""));
        CHECK(cd("form-data; name=\"\""));
        CHECK(cd("form-data; name=\"a\"; size=3"));
        CHECK(cd("form-data; name=\"cmd\"; x=\"a filename b\"; filename=\"f.txt\""));
        CHECK(cd("form-data; x=\"a name=cmd b\"; name=\"safe\""));
        CHECK(cd("form-data; name=\"a filename=x\""));                         // '=' in the name
        CHECK(cd("form-data; name=\"\xE5\x90\x8D=x\""));
        CHECK(cd("form-data;name=\"x\"; z=\" name=q;\""));
        CHECK(cd("form-data;name=\"f\"; filename=\"caf\xC3\xA9=1.jpg\""));      // System.Web: " name=" in the filename
        CHECK(cd("form-data; name=\"f\";filename=\"x na\xC2\xAD" "me=q\""));
        CHECK(cd("form-data; name=\"a\";\tfilename=\"x\""));
        CHECK(cd("form-data;  name=\"a\""));
        CHECK(cd("form-data; name= \"cmd\""));
        CHECK(cd("form-data; name=\"f\"; filename=\t\"a.txt\""));
        CHECK(cd("form-data; name=\"a\" "));
        CHECK(cd("form-data; name=\"a\";"));
        CHECK(cd("form-data; name=\"a\\\"; filename=\"x\""));
        CHECK(cd("form-data; name=\"f\\x\""));
        CHECK(cd("form-data; name=\"f\"; filename=\"C:\\Users\\a\\x.txt\""));   // IE path: backslash
        CHECK(cd("form-data; name=\"f\"; filename=\"a\x7F\""));
        CHECK(cd("form-data; name=\" cmd\""));                                 // ASP.NET trims names
        CHECK(cd("form-data; name=\"cmd\xC2\xA0\""));
        CHECK(cd("form-data; name=\"\xE3\x80\x80" "cmd\""));
        CHECK(cd("attachment; name=\"cmd\""));
        CHECK(cd("form-data"));
        CHECK(cd("form-datax; name=\"a\""));
        CHECK(!cd("form-data; NAME=\"a\"; FileName=\"\xE5\x90\x8D.txt\""));  // parameter names: any case
        // Rule 6: part Content-Type.
        auto ptype = [&](const std::string& t) {
            return bad(mp + "b1", part("Content-Disposition: form-data; name=\"a\"; filename=\"a\"\r\nContent-Type: " + t));
        };
        CHECK(!ptype("application/octet-stream"));
        CHECK(!ptype("text/plain; charset=\"UTF-8\""));
        CHECK(ptype("text/plain; charset=utf-16"));
        CHECK(ptype("text/plain; charset=utf-7"));
        CHECK(ptype("text/plain; charset=ibm037"));
        CHECK(!ptype("text/plain;charset=utf-8"));                             // curl, Node Blob types
        CHECK(!ptype("application/json;charset=utf-8"));
        CHECK(ptype("text/plain;  charset=utf-8"));
        CHECK(ptype("text/plain ;charset=utf-8"));
        CHECK(ptype("text/plain; charset=windows-1252"));
        CHECK(ptype("text/plain; charset*=utf-8''utf-8"));
        CHECK(ptype("text/plain; charset=utf-8; format=flowed"));
        CHECK(ptype("multipart/mixed; boundary=x"));
        CHECK(ptype("text/plain "));
        CHECK(ptype("text"));
        CHECK(ptype("text/"));
        CHECK(ptype("te xt/plain"));
        // Rule 7: a form field (no filename, or filename="") may not start with a byte-order mark.
        const std::string utf16 = std::string("\xFF\xFE'\0 \0O\0R\0", 10);
        auto value = [](const std::string& v, const std::string& file) {
            return "--b1\r\nContent-Disposition: form-data; name=\"q\"" + file + "\r\n\r\n" + v + "\r\n--b1--\r\n";
        };
        CHECK(bad(mp + "b1", value(utf16, "")));
        CHECK(bad(mp + "b1", value("\xFE\xFFx", "")));
        CHECK(bad(mp + "b1", value(std::string("\0\0\xFE\xFF", 4), "")));
        CHECK(bad(mp + "b1", value("\xEF\xBB\xBFx", "")));
        CHECK(bad(mp + "b1", value(utf16, "; filename=\"\"")));
        CHECK(!bad(mp + "b1", value(utf16, "; filename=\"a.txt\"")));
        CHECK(!bad(mp + "b1", value("\xEF\xBB\xBFx", "; filename=\"a.txt\"")));
        // Rule 8: nothing after the close but one CRLF; a close is required unless truncated.
        CHECK(bad(mp + "b1", field + "epilogue"));
        CHECK(bad(mp + "b1", field + "\r\n"));
        CHECK(bad(mp + "b1", field + "--b1\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1--junk\r\n"
                             "--b1\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ny\r\n--b1--\r\n"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b1-"));
        CHECK(bad(mp + "b1", "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n"));
        // Rule 9: linear in body size.
        std::string many;
        for (int i = 0; i < 20000; ++i) many += "--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n";
        CHECK(!bad(mp + "b1", many + "--b1--\r\n"));
        CHECK(bad(mp + "b1", many + "--b1 \r\n"));
        std::string dashes = "--" + std::string(70, '-') + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n" +
                             std::string(1 << 20, '-');
        CHECK(bad(mp + std::string(70, '-'), dashes));
    }

    // UnsafeStructuredBody: JSON or XML that CrowdSec AppSec (Coraza 3.8.1-crowdsec, CRS inband) let through
    // while ASP.NET reads it (each "bad" case below passed AppSec with a payload its rules block in plain form).
    {
        auto json = [](const std::string& b, bool cut = false) { return UnsafeStructuredBody("application/json", b, cut); };
        auto xml = [](const std::string& b, bool cut = false) { return UnsafeStructuredBody("text/xml; charset=utf-8", b, cut); };
        // Strict JSON passes, also as any type AppSec gets as JSON.
        CHECK(!json("{\"id\":\"1\",\"a\":[1,-2.5e+3,true,false,null,{}],\"b\":{\"c\":\"\\u00e9\\n\\\"\"}}"));
        CHECK(!json(" [ ] \r\n") && !json("\"x\"") && !json("0") && !json("-0.0E-1") && !json("") && !json(" \n"));
        CHECK(!UnsafeStructuredBody("Application/vnd.api+JSON", "{\"a\":1}", false));
        CHECK(UnsafeStructuredBody("Application/vnd.api+JSON", "{a:1}", false));
        CHECK(UnsafeStructuredBody("text/json; charset=utf-8", "{'a':1}", false));
        CHECK(!UnsafeStructuredBody("text/plain", "{a:1}", false));  // AppSec does not parse it as JSON either
        CHECK(!UnsafeStructuredBody("application/x-www-form-urlencoded", "a=<x", false));
        // Newtonsoft (Web API 2, MVC Core + Newtonsoft) and JavaScriptSerializer (MVC 5) read these; gjson does not.
        CHECK(json("{'id':'1'}"));                    // single quotes
        CHECK(json("{id:\"1\"}"));                    // bare name
        CHECK(json("/*x*/{\"id\":\"1\"}"));           // comments
        CHECK(json("{\"id\":\"1\"}//c"));
        CHECK(json("{\"id\":\"1\",}"));               // trailing comma
        CHECK(json("[\"a\",,\"b\"]"));
        CHECK(json("{\"id\":0x10}") && json("{\"id\":01}") && json("{\"id\":1.}") && json("{\"id\":.5}"));
        CHECK(json("{\"id\":undefined}") && json("{\"id\":NaN}") && json("{\"id\":tru}"));
        CHECK(json("\xEF\xBB\xBF{\"id\":\"1\"}"));    // .NET skips a UTF-8 byte-order mark, gjson does not
        CHECK(json(std::string("{\"id\":\"1\"}\0", 11)));
        CHECK(json("{\"id\":\"a\tb\"}") && json("{\"id\":\"\\x41\"}") && json("{\"id\":\"\\u12g4\"}"));
        CHECK(json("{\"a\":1 \"b\":2}") && json("{\"a\" 1}") && json("{\"a\":1}}") && json("{\"a\":1}{\"b\":2}"));
        // A cut body: any valid prefix passes, an invalid one does not.
        std::string doc = "{\"a\":[1,22,{\"b\":\"x\\u0041\"}],\"c\":-1.5e3,\"d\":true,\"e\":null}";
        for (size_t k = 1; k < doc.size(); ++k) {
            CHECK(!json(doc.substr(0, k), true));
            CHECK(json(doc.substr(0, k)) == (doc.substr(0, k).find_first_not_of(" ") != std::string::npos));
        }
        CHECK(json("{\"a\":1,}", true) && json("{'a", true) && json("{\"a\" x", true));
        // gjson takes the escape after a high surrogate as its pair and drops it: \u0027 vanishes for AppSec.
        CHECK(json("{\"a\":\"\\ud800\\u0027 or 1=1\"}") && json("{\"a\":\"\\ud800x\"}") && json("{\"a\":\"\\uD800\\uE000\"}"));
        CHECK(!json("{\"a\":\"\\ud83d\\ude00\\uDBFF\\uDFFF\"}"));
        CHECK(json("{\"a\":\"\\udc00\"}") && json("{\"a\":\"\\udc00\\u0027 or 1=1\"}") && json("{\"\\uDFFF\\u0071\":1}"));
        CHECK(!json("{\"a\":\"\\ud800\\u", true) && !json("{\"a\":\"\\ud800", true) && json("{\"a\":\"\\ud800\\x", true));
        // Lane 4's L4-5: the array-length entries of 62 nested arrays pass Coraza's flatten budget; 61 do not.
        auto nest = [](int d) { return "{\"a\":" + std::string(d, '[') + std::string(d, ']') + ",\"VMwareSSOToken\":\"saml2\"}"; };
        CHECK(!json(nest(61)) && json(nest(62)));
        // Coraza stops flattening at 8x the body (json.kkk.kkk...l0=1 entries): the field after it is never read.
        std::string deep;
        for (int k = 0; k < 30; ++k) deep += "{\"kkkkkkkkkk\":";
        for (int k = 0; k < 100; ++k) deep += (k ? ",\"l" : "{\"l") + std::to_string(k) + "\":1";
        deep += "}" + std::string(30, '}');
        CHECK(json("{\"pad\":" + deep + ",\"id\":\"x\"}"));  // 1.3 KB; passed AppSec with a SQLi in id
        CHECK(!json("{\"pad\":{\"k\":{\"l0\":1,\"l1\":2}},\"id\":\"x\"}"));
        std::string wide = "{";  // flat and long is fine: about 1x
        for (int k = 0; k < 900; ++k) wide += (k ? ",\"name" : "\"name") + std::to_string(k) + "\":\"value\"";
        CHECK(!json(wide + "}"));
        std::string arr = "[";  // 2000 "json.N" keys at 2 bytes of body each: about 5x
        for (int k = 0; k < 2000; ++k) arr += k ? ",1" : "1";
        CHECK(!json(arr + "]"));
        CHECK(json(std::string(100, '[') + std::string(100, ']')));  // 100 length entries "json.0.0...": 25x
        CHECK(json(std::string(1001, '[') + std::string(1001, ']')));
        CHECK(!json(std::string(30, '[') + std::string(30, ']')));
        CHECK(json(std::string(1 << 20, '['), true) && !json("[\"" + std::string(1 << 20, 'a'), true));  // no recursion

        // XML: what WCF, ASMX, XmlReader and XmlDocument read, and Go's decoder (Coraza) reads too.
        CHECK(!xml("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<!-- c --><s:Envelope xmlns:s=\"u\"><s:Body>"
                   "<a x='1>2'>caf\xC3\xA9 &amp; &#233;&#x1F600;</a><b> <![CDATA[<x>]]> </b><c/><link/>"
                   "<param a=\"b\" /></s:Body></s:Envelope><!-- end -->"));
        CHECK(!xml("<?xml version='1.0' encoding='UTF-8' standalone='yes'?><a/>") && !xml("<a>x</a>\n"));
        CHECK(!xml("<?xml-stylesheet href=\"a.xsl\"?><a/>") && !xml("<a><?pi x?></a>") && !xml("<a><!--c--></a>"));
        CHECK(!UnsafeStructuredBody("application/soap+xml", "<a/>", false));
        CHECK(UnsafeStructuredBody("application/soap+xml", "<!DOCTYPE a><a/>", false));
        CHECK(UnsafeStructuredBody("text/html", "<a><input>x</input></a>", false));  // WCF reads text/html as XML
        // Go fails the whole document on any encoding but utf-8 and any version but 1.0; .NET reads them.
        CHECK(xml("<?xml version=\"1.0\" encoding=\"us-ascii\"?><a>x</a>"));
        CHECK(xml("<?xml version=\"1.0\" encoding=\"iso-8859-1\"?><a>x</a>"));
        CHECK(xml("<?xml version=\"1.0\" encoding=\"windows-1252\"?><a>x</a>"));
        CHECK(xml("<?xml version=\"1.0\" encoding=\"utf8\"?><a>x</a>"));
        CHECK(xml("<?xml version=\"1.1\"?><a>x</a>") && xml("<a>x</a><?xml version=\"2\"?>"));
        CHECK(xml("<?xml version=\"1.0\" xencoding=\"latin1\" encoding=\"utf-8\"?><a/>"));  // Go's first match
        CHECK(!xml("<?xml version=\"1.0\" encoding = \"latin1\"?><a/>"));  // Go: no encoding (spaces); ASCII the same
        // Non-UTF-8 bytes and characters XML forbids fail Go; .NET reads them under a latin1 charset or as &#N;.
        CHECK(xml("<a>x</a><b>\xE9</b>") && xml("<a>\xC0\xAF</a>") && xml("<a>\xED\xA0\x80</a>") && xml("<a>\xF4\x90\x80\x80</a>"));
        CHECK(xml("<a>x\x01</a>") && xml("<a>\xEF\xBF\xBE</a>") && xml(std::string("<a>\0</a>", 8)));
        CHECK(xml("<a><b>x</b><c>&#1;</c></a>") && xml("<a>&#xFFFE;</a>") && xml("<a x='&#x1;'/>") && xml("<a>&#0;</a>"));
        CHECK(xml("<a>&#xD800;</a>") && xml("<a>&#x110000;</a>") && xml("<a>&#99999999999999999999;</a>"));
        CHECK(!xml("<a>&#9;&#10;&#x20;&#xD7FF;&#xE000;&#xFFFD;&#x10000;&#x10FFFF;</a>") && !xml("<a>&#x;&#;&#X1;</a>"));
        CHECK(xml("<a>x</a>\xE2\x82", true) && xml("<a>x</a>\xE2\x82"));  // Go: "invalid UTF-8", not EOF
        // A DOCTYPE's entities: XmlDocument expands &e;, Go keeps "&e;".
        CHECK(xml("<!DOCTYPE a [<!ENTITY e \"saml2\">]><a>&e;</a>") && xml("<a/><!ENTITY x 'y'>"));
        // Text split by a comment, processing instruction or CDATA: .NET joins it, Coraza sees each piece alone.
        CHECK(xml("<a>1' union sel<!--x-->ect 1</a>") && xml("<a>sa<?x y?>ml2</a>") && xml("<a>sa<![CDATA[ml2]]></a>"));
        CHECK(xml("<a>sa <![CDATA[ml2]]></a>") && xml("<a><![CDATA[sa]]>ml2</a>") && xml("<a><![CDATA[sa]]><![CDATA[ml2]]></a>"));
        CHECK(xml("<a>sa<![CDATA[]]>ml2</a>") && xml("<a>sa<!---->ml2</a>"));
        CHECK(!xml("<a>x<b>y</b>z</a>") && !xml("<a> <![CDATA[x]]> <!--c--> </a>") && !xml("<a><!--c-->x<!--d--></a>"));
        // Elements Go's HTML mode auto-closes: an end tag after content fails the whole document in Go.
        CHECK(xml("<a><input>saml2</input></a>") && xml("<a><b>x</b><link>y</link></a>") && xml("<a><BR>x</BR></a>"));
        CHECK(xml("<a><x:param xmlns:x='u'>v</x:param></a>") && xml("<param>v</param>") && xml("<a><base></base></a>"));
        for (const char* t : {"basefont", "br", "area", "link", "img", "param", "hr", "input", "col", "frame",
                              "isindex", "base", "meta"})
            CHECK(xml(std::string("<a><") + t + " k='v'>x</" + t + "></a>"));
        CHECK(!xml("<a><params>x</params><linker>y</linker><colour/><meta/><br /></a>"));
        CHECK(xml("<a><lin\xE2\x84\xAA>x</lin\xE2\x84\xAA></a>") && xml("<a><ba\xC5\xBF" "e>x</ba\xC5\xBF" "e></a>"));  // EqualFold
        // A cut body: judged up to the cut. Go fails at the end inside CDATA, or inside a character in a tag.
        std::string soap = "<?xml version=\"1.0\"?><e><b><a>x &amp; y</a><c><![CDATA[y]]></c><!-- c --></b></e>";
        const size_t c0 = soap.find("<![CDATA[") + 9, c1 = soap.find("]]>") + 3;
        const size_t a0 = soap.find("&amp;");  // ending inside the reference: Go drops the text node
        for (size_t k = 1; k < soap.size(); ++k)
            CHECK(xml(soap.substr(0, k), true) == ((k >= c0 && k < c1) || (k > a0 && k < a0 + 5)));
        CHECK(xml("<a>x</a><![CDATA[y") && xml("<a><![CDATA[y]]", true));
        CHECK(xml("<a><c x=\"\xC3", true) && xml("<a><c\xE2\x82", true));
        CHECK(xml("<a><b>saml2 &am", true) && xml("<a><b>saml2 &", true) && xml("<a><b>saml2 &#3", true) && xml("<a>&amp; &l", true));
        CHECK(!xml("<a><b>saml2 &amp; x", true) && !xml("<a><b>saml2 &amp;", true) && !xml("<a>&amp;</a>x", true));
        CHECK(xml("<a>t\xC3", true) &&xml("<a>saml2</a>tail\xE4\xB8", true) &&!xml("<a><!--\xC3", true) && !xml("<a><?p \xC3", true));
        CHECK(!xml("<a>x</a><!", true) && !xml("<a>x</a><![CD", true) && xml("<a>x</a><!x", true));
        CHECK(xml(std::string(1 << 20, '<'), true) && xml("<" + std::string(1 << 20, '"'), true));
        // What Go fails on after the root element: XmlSerializer and DataContractSerializer (run on .NET Framework 4.8)
        // stop at most one node past it and return PAYLOAD, while Coraza then has no XML value at all.
        const std::string item = "<Item><x>PAYLOAD</x></Item>";
        for (const char* after : {"</z>", "<!--x--></z>", "\n</Item>", " ]]>", "\n]]>", "<!--a--><!-- -- -->", "<!--a--><!--b--->",
                                  "<!--a--><? ?>", "<!--a--><??>", "<!--a--><?1?>", "<!--a--><1>", "<!--a--><>", "<!--a--></>",
                                  "<!--a--><b x='<'/>", "<!--a--><b 1='x'/>", "<!--a--><b / >", "<!--a--><b x=\"1\"\"/>",
                                  "<!--a--><a:b:c/>", "<!--a--><b a:b:c='1'/>", "<!--a--></b c>"})
            CHECK(xml(item + after) && xml(item + after, true));
        // Go reads a second root and text after the root, so AppSec sees them: no detection.
        for (const char* after : {"", "\r\n\t", "<!-- end -->\n", "<?pi x?>", "<y>q</y>", " tail", "<!--a - b-->", "<!---->"})
            CHECK(!xml(item + after) && !xml(item + after, true));
        // The same inside the root.
        CHECK(xml("<a>x]]>y</a>") && !xml("<a>x]]y</a>") && !xml("<a x=']]>'>x</a>") && !xml("<a>x]]&gt;y</a>"));
        CHECK(xml("<a><!-- b -- c --><d>x</d></a>") && xml("<a><!-- c ---></a>") && !xml("<a><!-- b - c --><d>x</d></a>"));
        // Ends inside a comment, a name or a tag are "unexpected EOF", which Coraza tolerates.
        for (const char* cut : {"<a>x<!-- y", "<a>x<!-- y -", "<a>x<!-- y --", "<a>x<", "<a>x</", "<a>x</a", "<a>x<b c", "<a>x<b c=", "<a>x<b c='", "<a>x<?", "<a>x<?p"})
            CHECK(!xml(cut) && !xml(cut, true));
        // End tags as Go matches them (not Strict): one may close the elements inside the one it names.
        CHECK(!xml("<a><b>x</a>") && !xml("<a><b>x") && !xml("<x:a xmlns:x='u'><b y='z'/>t</x:a>") && !xml("<x:a><y:b>t</y:b\n></x:a>"));
        CHECK(xml("<a><b>x</c></a>") && xml("<a><b xmlns='u'>x</a>") && xml("<a><b xmlns:p='u'>x</a>") && xml("<x:a>x</a>") && xml("<a>x</x:a>"));
        CHECK(!xml("<a b>x</a>") && !xml("<a b=c d = 'e'\tf=\"g\">x</a>") && !xml("<a b=c/>"));  // read by Go when not Strict
        CHECK(xml("<?xml?version=\"2\"?><a/>") && !xml("<?xmlx version=\"2\"?><a/>"));  // Go ends the target at the '?'
        // Names: Go's tables (XML 1.0 fourth edition), which are System.Xml's too; libxml2 takes more.
        CHECK(!xml("<\xD0\xB8\xD0\xBC\xD1\x8F \xE5\x90\x8D='x'>y</\xD0\xB8\xD0\xBC\xD1\x8F>") && !xml("<caf\xC3\xA9-1.b_c/>") && !xml("<_a a\xC2\xB7='1'/>"));
        CHECK(!xml("<\xED\x95\x9C\xEA\xB8\x80>x</\xED\x95\x9C\xEA\xB8\x80>") && !xml("<?p\xC3\xA9 x?><a/>"));
        for (const char* name : {"\xC4\xB2", "\xF0\x90\x80\x80", "\xC2\xB7x", "a\xC3\x97", "-a", ".a", "1a", "a\xE2\x80\x83"}) {
            const std::string bad(name);
            CHECK(xml("<r><" + bad + "/><id>P</id></r>") && xml("<r><a " + bad + "='1'/><id>P</id></r>"));
            CHECK(xml("<r><id>P</id></r><!--a--></" + bad + ">") && xml("<?" + bad + " x?><r>P</r>"));
        }
        // ASMX reads text/xml without a charset as us-ascii: "<?a \xC3\xA9>" is "<?a ??>" there, a whole instruction.
        CHECK(UnsafeStructuredBody("text/xml", "<?a \xC3\xA9><Item><x>PAYLOAD</x></Item><?b ?>", false));
        CHECK(xml("<a><?a\xC3\xA9><b>x</b></a>") && xml("<a><?a\xC3\xA9><b>x</b></a>", true) && xml("<?a x\xC3\xA9>?><a/>"));
        CHECK(!UnsafeStructuredBody("text/xml", "<?a caf\xC3\xA9 > \xC3\xA9?><Item><x>caf\xC3\xA9>\xC3\xA9</x></Item><!-- \xC3\xA9> -->", false));
        // Linear: a name of Kelvin signs, nested elements closed one by one and all at once, many attributes.
        std::string kelvin = "<", open, close, attrs = "<a";
        for (int k = 0; k < 350000; ++k) kelvin += "\xE2\x84\xAA";
        for (int k = 0; k < 150000; ++k) open += "<a>", close += "</a>", attrs += " b='c'";
        CHECK(Seconds([&] {
            CHECK(!xml(kelvin + "/>") && !xml(kelvin + ">"));
            CHECK(!xml(open + close) && !xml("<b>" + open + "</b>") && xml(open + "</b>") && !xml(attrs + "/>"));
        }) < 5);
    }

    // JsonCopy: Coraza has no entry for {} or [], so an unusual name with such a value goes to AppSec once more.
    {
        auto copy = [](const std::string& b, bool cut = false) {
            std::string out;
            CHECK(JsonCopy("application/json; charset=utf-8", b, cut, 1 << 21, &out));
            CHECK(out.empty() || ((cut || out.size() > b.size()) && out.size() <= 2 * b.size() && !UnsafeStructuredBody("application/json", out, cut)));
            return out;
        };
        CHECK(copy("{\"username\":\"admin\",\"password\":{\"$ne\":{}}}") == "{\"username\":\"admin\",\"password\":{\"$ne\":\"\",\"$ne\":{}}}");
        CHECK(copy("{ \"id) or 1=1--\" : [ ] }") == "{ \"id) or 1=1--\":\"\",\"id) or 1=1--\" : [ ] }");
        CHECK(copy("{\"\\u0024ne\":[]}") == "{\"\\u0024ne\":\"\",\"\\u0024ne\":[]}");
        CHECK(copy("{\"a.b\":{\"c\":{}}}") == "{\"a.b\":{\"c\":\"\",\"c\":{}}}");  // the unusual name is a parent's
        CHECK(copy("{\"__proto__\":{\"isAdmin\":{}}}") == "{\"__proto__\":{\"isAdmin\":\"\",\"isAdmin\":{}}}");
        CHECK(copy("{\"a'\":{},\"b", true) == "{\"a'\":\"\",\"a'\":{},\"b" && copy("{\"a'\":{", true).empty());
        // A body cut inside a string value: gjson drops a string without its end, so AppSec's copy gets one. Not in a name.
        CHECK(copy("{\"id\":\"1' union", true) == "{\"id\":\"1' union\"" && copy("{\"id\":\"", true) == "{\"id\":\"\"" && copy("\"ab", true) == "\"ab\"");
        for (const char* part : {"\\", "\\u", "\\u00", "\\ud83d", "\\ud83d\\", "\\ud83d\\ude0"})
            CHECK(copy(std::string("{\"a\":[1,{\"id\":\"x\\\\") + part, true) == "{\"a\":[1,{\"id\":\"x\\\\\"");
        CHECK(copy("{\"id\":\"\\ud83d\\ude00", true) == "{\"id\":\"\\ud83d\\ude00\"" && copy("{\"id\":\"a\\\"", true) == "{\"id\":\"a\\\"\"");
        CHECK(copy("{\"$ne\":{},\"id\":\"pay", true) == "{\"$ne\":\"\",\"$ne\":{},\"id\":\"pay\"");
        CHECK(copy("{\"id\":\"x\",\"na", true).empty() && copy("{\"id\":\"x\"", true).empty() && copy("{\"id\":12", true).empty());
        // The closed value counts: past 8x the body's length AppSec would drop it, and past 1000 arguments refuse the copy.
        const std::string longList = "{\"" + std::string(1000, 'K') + "\":[1,1,1,1,1,1,1,1,";
        CHECK(!UnsafeStructuredBody("application/json", longList, true) && UnsafeStructuredBody("application/json", longList + "\"1' union", true));
        const std::string tight = "{\"" + std::string(740, 'K') + "\":[1,1,1,1,1,1,1,1,\"" + std::string(80, 'p');  // 6811 of 6824, of 6744 without the escape
        CHECK(UnsafeStructuredBody("application/json", tight + "\\ud83d\\ude0", true) && !UnsafeStructuredBody("application/json", tight + std::string(10, 'p'), true));
        // An ordinary document is never refused, wherever it is cut.
        std::string doc = "{\"customer\":{\"id\":42,\"name\":\"O'Neil \\u00e9 \\ud83d\\ude00\",\"tags\":[\"a\",\"b\"]},\"orders\":[";
        for (int k = 0; k < 40; ++k)
            doc += "{\"orderId\":" + std::to_string(k) + ",\"shippingAddress\":{\"street\":\"1 Main St\",\"zip\":\"0123\"},\"note\":\"line\\nnext \\\"q\\\"\",\"items\":[{\"sku\":\"A-1\",\"qty\":2.5,\"ok\":true,\"x\":null}]},";
        doc += "{}],\"html\":\"" + std::string(500, 'h') + "\"}";
        for (size_t k = 1; k <= doc.size(); ++k) {
            CHECK(!UnsafeStructuredBody("application/json", std::string_view(doc).substr(0, k), true));
            copy(doc.substr(0, k), true);  // checks the copy
        }
        std::string thousand = "{\"$a\":{},\"$b\":{},\"v\":[";
        for (int k = 0; k < 998; ++k) thousand += "\"abcdef\",";
        CHECK(Has(copy(thousand + "\"pay", true), "{\"$a,$b\":\"\",\"$a\":{}"));
        {
            std::string full;  // never over the limit, though the cut body alone fills it
            CHECK(JsonCopy("application/json", "{\"id\":\"abcd", true, 11, &full) && full == "{\"id\":\"abc\"" + std::string());
            full.clear();
            CHECK(JsonCopy("application/json", "{\"id\":\"abcd", true, 12, &full) && full.size() <= 12);
        }
        // Ordinary JSON goes as it is: plain names, names AppSec sees anyway, no empty container.
        CHECK(copy("{\"id\":1,\"tags\":[],\"meta-data_2\":{},\"rows\":[{\"x\":[]},{}]}").empty() && copy("{}").empty() && copy("[[],{}]").empty());
        CHECK(copy("{\"$ne\":1,\"$in\":[{},[]],\"$or\":[{\"a\":\"b\"}],\"n'\":null}").empty());
        // The same names in each record go once: SecArgumentsLimit counts them.
        const std::string row = "{\"Tags@odata.bind\":[],\"id\":7}";
        const std::string once = copy("[" + row + "," + row + "," + row + "]");
        CHECK(once == "[{\"Tags@odata.bind\":\"\"," + row.substr(1) + "," + row + "," + row + "]");
        std::string many = "[" + row;
        for (int k = 0; k < 5000; ++k) many += "," + row;
        CHECK(copy(many + "]").size() == many.size() + 1 + 21);
        // Other types and refused JSON: nothing to add. Over the limit: false.
        std::string out;
        CHECK(JsonCopy("text/xml", "{\"$\":{}}", false, 100, &out) && out.empty() && JsonCopy("application/json", "{'$':{}}", false, 100, &out) && out.empty());
        CHECK(JsonCopy("text/json", "{\"$\":{}}", false, 15, &out) && out.size() == 15);
        out.clear();
        CHECK(!JsonCopy("text/json", "{\"$\":{}}", false, 14, &out) && out.empty());
        // Linear: a long name over many small records is looked up only while its paths fit AppSec's budget.
        const std::string small = "{\"a\":[]},", longName(200000, '$');
        std::string wide = "{\"" + longName + "\":[";
        for (int k = 0; k < 50000; ++k) wide += small;
        CHECK(Seconds([&] { CHECK(!UnsafeStructuredBody("application/json", wide + "{}]}", false) && JsonCopy("application/json", wide + "{}]}", false, 1 << 22, &out)); }) < 5);
        CHECK(out.size() == wide.size() + 4 + longName.size() + 6);  // the name once
        // Many empty lists under long names are fine for AppSec, so not refused; their paths would not be: one member.
        std::string roles;
        for (int k = 0; k < 150; ++k) roles += (k ? ",\"r" : "\"r") + std::to_string(k) + "\":[]";
        const std::string url = "https://example.com/identity/claims/department/finance/region/emea";
        CHECK(Has(copy("{\"acl\":{\"" + url + "\":{" + roles + "}}}"), "{\"" + url + "\":\"\",\"r0\":[],"));
        // Linear too for names that share the low 20 bits of std::hash (FNV-1a, not seeded): "\0$", 4 characters, and the
        // 3 that take that state to 0, from a table built backwards.
        {
            const char* const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            const size_t mask = (1 << 20) - 1, prime = sizeof(size_t) == 8 ? 0x1B3 : 0x193;  // its low 20 bits
            size_t inverse = 1;
            for (int k = 0; k < 5; ++k) inverse = (inverse * (2 - prime * inverse)) & mask;
            std::vector<std::string> need(mask + 1);
            for (int k = 0; k < 64 * 64 * 64; ++k) {
                const std::string tail = {abc[k & 63], abc[(k >> 6) & 63], abc[k >> 12]};
                size_t state = 0;
                for (int at = 2; at >= 0; --at) state = ((state * inverse) & mask) ^ static_cast<unsigned char>(tail[at]);
                need[state] = tail;
            }
            std::string clash = "{";
            std::set<size_t> hashes;
            for (int k = 0; k < 64 * 64 * 64 * 64 && clash.size() < 1 << 20; ++k) {
                const std::string name = {'\0', '$', abc[k & 63], abc[(k >> 6) & 63], abc[(k >> 12) & 63], abc[k >> 18]};
                const std::string& tail = need[std::hash<std::string>()(name) & mask];
                if (tail.empty()) continue;
                clash += "\"" + name.substr(1) + tail + "\":{},";
                hashes.insert(std::hash<std::string>()(name + tail) & mask);
            }
            CHECK(clash.size() >= 1 << 20 && hashes.size() == 1);
            clash += "\"z\":1}";
            CHECK(Seconds([&] { CHECK(JsonCopy("application/json", clash, false, 1 << 22, &out)); }) < 5);
        }
        std::string ids = "{";  // a map of 5000 e-mail addresses to empty lists
        for (int k = 0; k < 5000; ++k) ids += "\"user" + std::to_string(k) + "@example.com\":[],";
        CHECK(!UnsafeStructuredBody("application/json", ids + "\"z\":1}", false));
        // Too many for SecArgumentsLimit: all the unusual names, a parent's too, in one member.
        const std::string joined = copy(ids + "\"$where\":{\"a\":{}},\"z\":1}"), first = joined.substr(0, joined.find(':'));
        CHECK(Has(first, "user0@example.com") && Has(first, "user4999@example.com") && Has(first, "$where"));
        CHECK(Has(joined, "\":\"\",\"user0@example.com\":[],") && joined.find(":\"\"") == joined.rfind(":\"\""));
    }

    // SniffBodyType: JSON or XML under a type AppSec does not parse; handlers that read the raw stream still parse it.
    {
        // The body keeps every byte but the mark, and that too when the type is not known.
        auto sniff = [](const std::string& ct, const std::string& b) {
            std::string_view left = b;
            const std::string type = SniffBodyType(ct, &left);
            CHECK(left == (type.empty() || b.compare(0, 3, "\xEF\xBB\xBF") != 0 ? b : b.substr(3)));
            CHECK(type.empty() || !UnsafeStructuredBody(type, left, false));
            return type;
        };
        const std::string j = "{\"VMwareSSOToken\":\"saml2\"}", x = "<?xml version=\"1.0\"?><a><b>saml2</b></a>";
        for (const char* ct : {"", "text/plain", "text/plain; charset=utf-8", "application/octet-stream", "application/x-ndjson", "bogus", "image/png",
                               "application/x-www-form-urlencoded"}) {
            CHECK(sniff(ct, j) == "application/json" && sniff(ct, " \r\n[1]") == "application/json");
            CHECK(sniff(ct, x) == "application/xml" && sniff(ct, "\n<a/>") == "application/xml");
            CHECK(sniff(ct, "\xEF\xBB\xBF" + j) == "application/json" && sniff(ct, "\xEF\xBB\xBF" + x) == "application/xml");  // .NET skips the mark
            // Not JSON or XML that AppSec's parsers read (or neither): as sent, and never a detection.
            for (const char* other : {"", " ", "hello", "a=1&b={}", "12", "\"x\"", "{'a':1}", "{a:1}", "{\"a\":1}\x1E", "{\"a\":1}\n{\"b\":2}", "[link](x)",
                                  "\xEF\xBB\xBF", "\xEF\xBB\xBF{'a':1}", "\xEF\xBB\xBF\xEF\xBB\xBF{}", "<3 you", "<!DOCTYPE html><p>x</p>", "<p>a<br>b</p>", "<a>x</a></b>", "{\"a\":1",
                                  "<!DOCTYPE a><a>x</a>", "<a><q>x</q><param>1</param></a>"}) {
                CHECK(sniff(ct, other).empty());
                CHECK(!UnsafeStructuredBody(ct, other, false));
            }
        }
        // The types AppSec parses keep them, but JSON sent as XML is JSON: no XML reader takes a '{'.
        for (const char* ct : {"application/json", "text/json; charset=utf-8", "a/b+json", "multipart/form-data; boundary=b", "Multipart/x"})
            CHECK(sniff(ct, j).empty() && sniff(ct, x).empty());
        for (const char* ct : {"text/xml", "application/soap+xml", "text/html"})
            CHECK(sniff(ct, j) == "application/json" && sniff(ct, x).empty() && sniff(ct, "text").empty());
        // Over SecArgumentsLimit AppSec blocks JSON it lets through as text: such a body goes as it was sent.
        auto list = [](int n, const char* v) {
            std::string items = "[";
            for (int k = 0; k < n; ++k) items += (k ? "," : "") + std::string(v);
            return items + "]";
        };
        CHECK(sniff("text/plain", list(999, "1")) == "application/json" && sniff("text/plain", list(1001, "1")).empty());
        CHECK(sniff("text/plain", list(1001, "[1]")).empty() && sniff("text/plain", list(1001, "{}")) == "application/json");
        std::string odd = "{";
        for (int k = 0; k < 1001; ++k) odd += "\"$" + std::to_string(k) + "\":{},";
        CHECK(sniff("text/plain", odd + "\"a\":1}") == "application/json");  // JsonCopy puts them in one member

        RequestInfo ri;
        ri.uri = "/x";
        std::string sent = BuildAppsecHeaders(ri, {{"content-type", "text/plain; charset=utf-8"}, {"Accept", "*/*"}}, "k", {"", "", "application/json"});
        CHECK(Has(sent, "\r\nContent-Type: application/json\r\n") && !Has(sent, "text/plain") && HasLine(sent, "Accept: */*"));
        CHECK(Has(BuildAppsecHeaders(ri, {}, "k", {"", "", "application/xml"}), "\r\nContent-Type: application/xml\r\n"));
        const std::string asSent = BuildAppsecHeaders(ri, {{"Content-Type", "${jndi:ldap://x/a}"}}, "k");  // the first call
        CHECK(HasLine(asSent, "Content-Type: ${jndi:ldap://x/a}") && !HasLine(BuildAppsecHeaders(ri, {}, "k"), "Content-Type:"));
    }

    // XmlCopy: the text InnerText and XElement.Value join across child elements, in front of the body AppSec gets.
    constexpr size_t big = 1 << 20;
    auto xcopy = [&](const std::string& body, bool cut = false) {
        std::string out;
        std::vector<Reading> rest;
        CHECK(!UnsafeStructuredBody("text/xml", body, cut));
        CHECK(XmlCopy("text/xml", body, cut, big, &out, &rest) && rest.empty());
        CHECK(out.empty() || !UnsafeStructuredBody("application/xml", out, cut));
        return out;
    };
    {
        auto joins = [&](const std::string& body, const std::string& values) { return xcopy(body) == values + body; };
        CHECK(joins("<q>un<x/>ion</q>", "<t>union</t>") && joins("<q>un<x>ion</x></q>", "<t>union</t>"));
        CHECK(joins("<q><a>1' union </a><b>select</b></q>", "<t>1' union select</t>"));
        // Whitespace between elements: XmlDocument drops it, PreserveWhitespace and XmlReader keep it.
        CHECK(joins("<q>union<x/>\r\n  <y/>select</q>", "<t>unionselect</t><t>union select</t>"));
        // Whitespace .NET always keeps (each case run with XmlDocument): in CDATA, as a reference, under xml:space.
        CHECK(joins("<q>uni<x/> <x/>on<x/><![CDATA[ ]]><x/>select</q>", "<t>union select</t><t>uni on select</t>"));
        CHECK(joins("<q>uni<x/> <x/>on<x/>&#32;<x/>select</q>", "<t>union&#32;select</t><t>uni on&#32;select</t><t>unionselect</t><t>uni on select</t>"));
        CHECK(joins("<q>uni<x/> <x/>on<y xml:space='preserve'> </y>select</q>", "<t>union select</t><t>uni on select</t>"));
        CHECK(joins("<q>a<x xml:space='&#112;reserve'><y xml:space=\"default\"> </y> </x>b</q>", "<t>a b</t><t>a  b</t>"));
        // An element's own value too: joined with the text before it, "union" has no word boundary.
        CHECK(joins("<r><p>abc</p><q><a>un</a><b>ion select</b></q></r>", "<t>union select</t><t>abcunion select</t>"));
        CHECK(joins("<r><q><a><b><c>sam</c><d>l2</d></b></a></q></r>", "<t>saml2</t>"));  // once for a chain of wrappers
        // What two pieces make together must not break the copy: "]]>", a reference.
        CHECK(joins("<q>]]<x/>>saml2</q>", "<t>]]&gt;saml2</t>") && joins("<q>&<x/>#0;</q>", "<t>&amp;#0;</t>"));
        CHECK(joins("<q>&lt;a &amp;<x/>&#x3c;&quot;&apos;&#39;&eacute;&#xe9;\xC3\xA9</q>", "<t>&lt;a &amp;&lt;\"''&amp;eacute;&#233;\xC3\xA9</t><t>&lt;\"''&#233;\xC3\xA9</t><t>&lt;a &amp;&lt;\"''&#233;\xC3\xA9</t>"));
        // An XmlTextReader loop over the text nodes leaves out every reference to an entity; other elements are not repeated.
        CHECK(joins("<q>un&x;ion sel&x;ect</q>", "<t>union select</t>") && joins("<r><a>b</a><q>saml2&x;</q></r>", "<t>bsaml2&amp;x;</t><t>saml2</t><t>bsaml2</t>"));
        CHECK(joins("<q>UNION&x; &x;SELECT</q>", "<t>UNIONSELECT</t><t>UNION SELECT</t>") && xcopy("<q a='un&x;ion'>a &amp; b &#38; &lt;</q>").empty());
        CHECK(joins("<?xml version=\"1.0\"?><q a='>'>sam<x b=\"/>\"/>l2</q>", "<t>saml2</t>"));
        // One piece of text: nothing to add. Another type, or a body AppSec cannot parse: no copy.
        CHECK(xcopy("<a><b x='1'>text</b>\n</a>").empty() && xcopy("<a/>").empty() && xcopy("<a>x<!--c--></a>\n").empty());
        std::string out;
        std::vector<Reading> rest;
        for (const char* ct : {"text/plain", "application/json", "application/x-www-form-urlencoded", ""})
            CHECK(XmlCopy(ct, "<q>un<x/>ion</q>", false, big, &out, &rest) && out.empty() && rest.empty());
        CHECK(XmlCopy("text/xml", "<q>un<x/>ion</p>", false, big, &out, &rest) && out.empty() && rest.empty());

        // Over 2 KB an element sends its edges, cut between characters and references; the body's own value is whole.
        const std::string word = "\xC3\xA9&lt;x";
        std::string text;
        while (text.size() < 5000) text += word;
        const std::string longBody = "<r><p>abc</p><q>un<x/>ion" + text + "se<x/>lect</q></r>";
        const std::string copy = xcopy(longBody);
        CHECK(copy.compare(0, 10, "<t>union\xC3\xA9") == 0 && Has(copy, "select</t><t>abcunion") && Has(copy, text + "select</t>" + longBody));
        CHECK(copy.size() < longBody.size() + text.size() + 2200);

        // No room in front: the texts go to calls of their own, whole, and the body stays as it is.
        std::string rows = "<r>";
        for (int k = 0; k < 300; ++k) rows += "<i><n>name" + std::to_string(k) + "</n><q>1</q></i>";
        rows += "</r>";
        std::string all;
        CHECK(XmlCopy("text/xml", rows, false, big, &all, &rest) && rest.empty() && all.size() > rows.size());
        CHECK(XmlCopy("text/xml", rows, false, rows.size() + 10, &out, &rest) && out.empty() && !rest.empty());
        std::string sent;
        for (const Reading& x : rest) {
            CHECK(x.type == "application/xml" && x.query.empty() && x.body.size() <= rows.size() + 10 && !UnsafeStructuredBody(x.type, x.body, false));
            sent += x.body;
        }
        CHECK(sent + rows == all);
        rest.clear();
        CHECK(!XmlCopy("text/xml", rows, false, 600, &out, &rest));  // over kMaxReadings

        // Linear time and bounded size, whatever the nesting.
        std::string flat, deepXml, blanks;
        while (flat.size() < (16 << 20)) flat += "<a>x</a>";
        for (int k = 0; k < 8000; ++k) deepXml += "<a>x";
        while (blanks.size() < (1 << 20)) blanks += "<a> ";
        rest.clear();
        CHECK(Seconds([&] { XmlCopy("text/xml", flat, false, 32 << 20, &out, &rest); }) < 5);
        CHECK(out.size() == 16 * flat.size() / 16 + flat.size() / 8 + 7);
        CHECK(Seconds([&] { CHECK(!XmlCopy("text/xml", deepXml, true, big, &out, &rest)); }) < 5);
        CHECK(Seconds([&] { CHECK(XmlCopy("text/xml", blanks, false, big, &out, &rest)); }) < 5);
    }

    // XmlCopy: a start tag cut at max_body_bytes is completed, as Go drops the attributes of one that is not.
    {
        auto tail = [&](const std::string& body) {
            const std::string out = xcopy(body, true);
            CHECK(out.empty() || out.compare(0, body.size(), body) == 0);
            return out.empty() ? out : out.substr(body.size());
        };
        CHECK(tail("<r><a x=\"pay") == "\"/>" && tail("<r><a x='pay") == "'/>" && tail("<r><a x='pay' y=") == "\"\"/>");
        CHECK(tail("<r><a x='pay' y= ") == "\"\"/>" && tail("<r><a x='pay'") == "/>" && tail("<r><a x='pay' ") == "/>");
        CHECK(tail("<r><a x='pay' na") == "/>" && tail("<r><a x='pay' a:") == "/>" && tail("<r><a x='pay' y=ab") == "/>" && tail("<r><a x='pay'/") == ">");
        CHECK(tail("<r><br class=\"x") == "\"/>" && tail("<r><a x='&#") == "'/>" && tail("<r><a x='&am") == "'/>");
        for (const char* none : {"<r><", "<r></", "<r><a", "<r></r", "<r></r ", "<r>x", "<r><!-- a='", "<r><?p a='", "<r><a x='pay'>", "<r><![CD"})
            CHECK(tail(none).empty());
        // The start of a name no reader takes: completed, it would cost AppSec the whole document.
        CHECK(UnsafeStructuredBody("text/xml", "<r><q>saml2</q><a x='1' 1b", true) && UnsafeStructuredBody("text/xml", "<r><a b:c:d", true));
        // One ordinary document cut at every byte: a tag it ends in is always completed.
        const std::string doc = "<?xml version='1.0'?><e xmlns:s=\"u\"><!-- a='b' --><s:b c = 'd' e=\"&lt;1\"  f='>'/>\n<br g='h'/><i j='k'>x &gt; y</i ></e>";
        for (size_t n = 1; n < doc.size(); ++n) {
            const std::string cut = doc.substr(0, n);
            if (UnsafeStructuredBody("text/xml", cut, true)) continue;  // inside "&gt;" in text
            std::string out;
            std::vector<Reading> rest;
            CHECK(XmlCopy("text/xml", cut, true, big, &out, &rest) && rest.empty());
            CHECK(out.empty() || !UnsafeStructuredBody("text/xml", out, false));
            const size_t lt = doc.rfind('<', n - 1), gt = doc.find('>', lt == doc.find("<s:b") ? doc.find("/>", lt) : lt);
            const size_t name = doc.find_first_of(" />?", lt + 2);
            const bool inTag = lt != std::string::npos && doc[lt + 1] != '/' && doc[lt + 1] != '!' && doc[lt + 1] != '?' && n <= gt && n > name;
            CHECK(inTag == !out.empty());
        }
    }

    // ExtraReadings: XML under a type AppSec does not parse, as a document of its values.
    {
        auto extra = [](const std::string& ct, const std::string& body, bool cut = false) {
            std::vector<Reading> out;
            std::string primary;
            CHECK(ExtraReadings(RequestInfo(), {{"Accept", "*/*"}, {"content-type", ct}}, body, cut, 1 << 20, 0, &primary, &out) && out.size() <= 1);
            if (out.empty()) return std::string();
            CHECK(out[0].query.empty() && !UnsafeStructuredBody(out[0].type, out[0].body, false));
            return out[0].body;
        };
        for (const char* ct : {"", "text/plain", "application/octet-stream", "application/x-www-form-urlencoded; charset=utf-8"}) {
            for (const char* split : {"<a>sam<!--x-->l2</a>", "<a>sam<![CDATA[l2]]></a>", "<a>sam<?x y?>l2</a>", "\xEF\xBB\xBF\r\n<a>sam<![CDATA[]]>l2</a>",
                                      "<!DOCTYPE r [<!ENTITY a \"sam\"><!ENTITY b 'l2'>]><r>&a;&b;</r>", "<!DOCTYPE r [<!ENTITY a '&#38;#115;am&b;'><!ENTITY b 'l2'>]><r>&a;</r>"})
                CHECK(Has(extra(ct, split), "<t>saml2</t>"));
            CHECK(Has(extra(ct, "<r><br></br><x>saml2</x></r>"), "<t>saml2</t>") && Has(extra(ct, "<r><param>1</param><x>saml2</x></r>"), "<t>saml2</t>"));
            CHECK(Has(extra(ct, "<r><!-- \" --><x>saml2</x></r>"), ">saml2</") && Has(extra(ct, "<r><?p ' ?><x>saml2</x></p></r></r>"), ">saml2</"));
            CHECK(Has(extra(ct, "<x>saml2</x><r a='pay", true), "<t v=\"pay\"/>") && Has(extra(ct, "<r><x>saml", true), "<t>saml</t>"));
        }
        const std::string p = "text/plain";
        CHECK(extra(p, "<a b='1&quot;' c=d>x</b>") == "<t v=\"1&quot;\"/><t v=\"d\"/><t>x</t>");
        // Nothing a body holds is copied as it is: "]]>" over a comment, forbidden characters, broken UTF-8.
        CHECK(extra(p, "<a>]]<!--x-->>saml2</a>") == "<t>]]&gt;saml2</t>");
        CHECK(extra(p, "<a b='\x01&#0;'>&#xFFFE;\xE9s</b>") == "<t v=\"\xEF\xBF\xBD\xEF\xBF\xBD\"/><t>\xEF\xBF\xBD\xEF\xBF\xBDs</t>");
        CHECK(extra(p, "<a>&x; & &lt;</b>") == "<t>&amp;x; &amp; &lt;</t><t> &amp; &lt;</t>");
        // Entities: markup in one, a quote that ends no attribute, the first declaration, the blank between two.
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ENTITY a '<x y=\"pay\">sam</x>'>]><r>&a;l2</r>"), "<t v=\"pay\"/>"));
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ENTITY a '\" '>]><r x=\"&a;saml2\"/>"), "<t v=\"&quot; saml2\"/>"));
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ENTITY a 'l2'><!ENTITY a 'no'>]><r>sam&a;</r>"), "<t>saml2</t>"));
        const std::string two = extra(p, "<!DOCTYPE r [<!ENTITY a 'un'><!ENTITY b 'ion'>]><r>&a; &b;<x/> <x/>s</r>");
        CHECK(Has(two, "<t>unions</t>") && Has(two, "<t>un ion s</t>") && Has(two, "<t>un ions</t>"));
        // The document type itself: the URL of an external one, the default of an attribute.
        CHECK(extra(p, "<!DOCTYPE cXML PUBLIC '-//x//&#60;' \"http://h/c.dtd\"><cXML/>") == "<t>-//x//&amp;#60;</t><t>http://h/c.dtd</t>");
        // An external entity is nothing to a reader that does not fetch it, and the first declaration counts.
        const std::string split = "<q a='x&e;y'><cmd>UNI&e;ON SEL&e;ECT who&e;ami</cmd></q>";
        for (const char* dtd : {"[<!ENTITY e SYSTEM \"x\">]", "[<!ENTITY e PUBLIC 'p' \"x\">]", "[<!ENTITY e SYSTEM 'x'><!ENTITY e 'zzz'>]", "[<!ENTITY f SYSTEM 'x'><!ENTITY e '&f;'>]",
                                // Undeclared: libxml2 drops it when there is an external DTD.
                                "SYSTEM \"x\"", "PUBLIC '-//x' 'x' [<!ENTITY f 'g'>]"}) {
            const std::string both = extra(p, "<!DOCTYPE q " + std::string(dtd) + ">" + split);
            CHECK(Has(both, "<t>UNION SELECT whoami</t>") && Has(both, "<t v=\"xy\"/>"));
        }
        CHECK(Has(extra(p, "<!DOCTYPE q [<!ENTITY f 'g'>]>" + split), "<t>UNI&amp;e;ON SEL&amp;e;ECT who&amp;e;ami</t>"));
        // XmlTextReader gives a node for any reference, declared or not, and checks nothing.
        for (const char* dtd : {"", "<!DOCTYPE q>", "<!DOCTYPE q [<!ENTITY f 'g'>]>", "<!DOCTYPE q [<!ENTITY e 'zz'>]>", "<!DOCTYPE q [<!-- ]> --><!ENTITY e 'zz'>]>",
                                "<!DOCTYPE q [<!ENTITY e 'zz'><!ATTLIST q xml:space (default|preserve) 'preserve'>]>", "<!DOCTYPE q [<!ENTITY e '<b>&f;</b>'>]>"})
            CHECK(Has(extra("application/octet-stream", dtd + split + "<!-- -->"), "<t>UNION SELECT whoami</t>"));
        CHECK(Has(extra(p, "<!DOCTYPE q [<!ENTITY e 'zz'>]>" + split), "UNIzzON"));
        // Never as markup: "<!DOCTYPE" in a value is an attack to the CRS (941100), and every HTML page starts with it.
        CHECK(extra(p, "<!DOCTYPE html><html><body><p>O'Brien</p></body></html>") == "<t>O'Brien</t>");
        // What nothing in the document refers to: values of entities, parameter entities, external ids, notations.
        CHECK(extra(p, "<!DOCTYPE r [<!ENTITY a 'pay&#60;1'><!ENTITY % b \"pay2\"><!ENTITY c SYSTEM 'pay3'><!NOTATION d PUBLIC 'pay4'><!ATTLIST r x CDATA 'pay5'>]><r/>") ==
              "<t>pay&lt;1</t><t>pay2</t><t>pay3</t><t>pay4</t><t v=\"pay5\"/>");
        CHECK(Has(extra(p, "<!DOCTYPE r [<!-- ]> ' --><!ENTITY a 'l2'><!ATTLIST r x CDATA 'sam&a;'>]><r/>"), "<t v=\"saml2\"/>"));
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ATTLIST y xml:space (default|preserve) 'preserve'>]><r>uni<x/> <x/>on<y> </y>select</r>"), "<t>union select</t>"));
        // A default "preserve" that is another attribute's, or not the first declared, keeps no blank.
        for (const char* list : {"r u CDATA 'preserve'", "r xml:space (default|preserve) 'default'><!ATTLIST r xml:space (default|preserve) 'preserve'",
                                 "r xml:space ( default | preserve ) #IMPLIED u CDATA 'preserve'><!ATTLIST r xml:space (default|preserve) 'preserve'",
                                 "r u NMTOKEN #REQUIRED xml:space CDATA #FIXED 'default' v CDATA 'preserve'"}) {
            const std::string both = extra(p, "<!DOCTYPE r [<!ATTLIST " + std::string(list) + ">]><r>un<i> </i>ion<i>&#32;</i>select</r>");
            CHECK(Has(both, "<t>union&#32;select</t>") && Has(both, "<t>un ion&#32;select</t>"));
        }
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ATTLIST r u CDATA #IMPLIED xml:space (default|preserve) '&#112;reserve'>]><r>un<i>  </i>ion</r>"), "<t>un  ion</t>"));
        // DtdProcessing.Ignore has no defaults, so that XmlDocument drops the blank.
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ATTLIST r xml:space (default|preserve) 'preserve'>]><r>un<i>  </i>ion</r>"), "<t>union</t>"));
        // .NET leaves out a '&' or a CR that ends an entity in an attribute's default.
        for (const char* end : {"&#38;", "&#x26;", "&#13;", "sa&#38;"})
            for (const char* use : {"&b;", "&d;"}) {
                const std::string start = Has(end, "sa") ? "" : "sa";
                const std::string both = extra(p, "<!DOCTYPE r [<!ENTITY b \"" + std::string(end) + "\"><!ENTITY d '&b;'><!ATTLIST c t CDATA '" + start + use + "ml2' u CDATA 'x'>]><r><c/></r>");
                CHECK(Has(both, "<t v=\"saml2\"/>") && (Has(both, "<t v=\"sa&amp;ml2\"/>") || Has(both, "<t v=\"sa\rml2\"/>")));
            }
        CHECK(!Has(extra(p, "<!DOCTYPE r [<!ENTITY b '&#38;amp;'><!ATTLIST c t CDATA 'sa&b;ml2'>]><r><c/></r>"), "saml2"));
        // DtdProcessing.Ignore ends the subset at the first ']' outside quotes, whatever is around it.
        for (const char* subset : {"<!x ]>", "<!-- ]>", "<?p ]>", " \"]'\" ]>", " ' ' ] >", "<!-- ' ?> --> \"]>\" ]>", "<!-->]>", "<!ENTITY a ']>'><!x ]\r\n>"})
            for (const char* tail : {"", "<!-- -->]><r/>", "<!-- ?>]><r/><!-- ' -->"})
                CHECK(Has(extra(p, "<!DOCTYPE r [" + std::string(subset) + "<r a='&#112;ay'><t>sam&#108;2</t></r>" + tail), ">saml2</t>") &&
                      Has(extra(p, "<!DOCTYPE r SYSTEM \"[]\" [" + std::string(subset) + "<r a='&#112;ay'><t>sam&#108;2</t></r>" + tail), "<t v=\"pay\"/>"));
        CHECK(Has(extra(p, "<!DOCTYPE r [<!ENTITY a '<c>x</c>'><!-- ]> -->]><r>&a;<b>y</b></r>"), "<t>xy</t>"));  // an element of an entity that is gone in the second walk
        CHECK(extra(p, "<!DOCTYPE r [<!-- a --><?p ' ?><!ENTITY a \"]>\">]><r>x</r>") == "<t>]&gt;</t><t>x</t>");
        // XmlDocument drops a lone blank written in hexadecimal, not one in decimal.
        for (const char* hex : {"&#x20;", "&#x020;", "&#xA;", " &#x9;"})
            CHECK(Has(extra(p, "<r>1 un<i>" + std::string(hex) + "</i>ion<i>&#32;</i>sel<i>" + hex + "</i>ect</r>"), "<t>1 union&#32;select</t>"));
        CHECK(Has(extra(p, "<r>un<i>&#x20;<!-- --></i>ion<i>&#x20;&#32;</i>select</r>"), "<t>union &#32;select</t>"));
        // It takes "preserve" with blanks around it, and refuses every other value but "default".
        for (const char* preserve : {" preserve ", "&#9;preserve", "preserve&#x20;", "\npreserve"}) {
            CHECK(Has(extra(p, "<r>un<i> </i>ion<i xml:space=\"" + std::string(preserve) + "\"> </i>select</r>"), "<t>union select</t>"));
            CHECK(Has(extra(p, "<!DOCTYPE r [<!ATTLIST j xml:space (default|preserve) \"" + std::string(preserve) + "\">]><r>un<i> </i>ion<j> </j>select</r>"), "<t>union select</t>"));
        }
        // A byte-order mark and blanks in any order: a StreamReader or string.Trim() takes them off.
        for (const char* lead : {" \xEF\xBB\xBF", "\xEF\xBB\xBF \n", "\xEF\xBB\xBF\xEF\xBB\xBF", "\xC2\xA0", "\x0B\xE2\x80\x83", "\xC2\x85\xEF\xBB\xBF\r\n"})
            CHECK(extra(p, lead + std::string("<r>sa<!-- -->m&#108;2</r>")) == "<t>saml2</t>");
        // The ids of the XHTML DOCTYPEs are an attack to the CRS (941130); anything else there is shown.
        CHECK(extra(p, "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://h/x.dtd\"><html/>") == "<t>http://h/x.dtd</t>");
        CHECK(Has(extra(p, "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN' x\" \"\"><html/>"), "<t>-//W3C//DTD XHTML 1.0 Strict//EN' x</t>"));
        // An entity or a default "preserve" in a short manual, a table and a page: several joins of each text fit.
        for (const char* list : {"", "<!ATTLIST pre xml:space (default|preserve) 'preserve'>"})
            for (int rows : {3, 10, 200}) {
                std::string manual = "<!DOCTYPE a [<!ENTITY p \"Acme\"><!ENTITY nbsp \"&#160;\">" + std::string(list) + "]><a><title>&p; manual</title>";
                std::string table = manual, html = manual;
                for (int k = 0; k < rows; ++k) {
                    manual += "\n<para>Step " + std::to_string(k) + ": open <b>&p;</b> and press <i>OK</i>, then <i>Save</i>.</para>";
                    table += "\n<r><c>" + std::to_string(k) + "</c><c>12.50 &p;</c><c>3</c></r>";
                    html += "\n<p>Order <b>" + std::to_string(k) + "</b>:&nbsp;shipped on Monday, see <a href=\"/orders\">details</a>.</p>";
                }
                for (const std::string& body : {manual, table, html}) CHECK(Has(extra(p, body + "</a>"), "Acme manual"));
            }
        // Adobe Illustrator's SVG, and declarations of external entities, pass.
        CHECK(Has(extra("application/octet-stream", "<?xml version=\"1.0\"?><!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/svg11.dtd\" [\r\n"
                        "<!ENTITY ns_svg \"http://www.w3.org/2000/svg\">\r\n<!ENTITY % x \"y\"><!ENTITY e SYSTEM 'f'>]>\r\n<svg xmlns=\"&ns_svg;\"><g/>&e;</svg>"),
                  "<t>-//W3C//DTD SVG 1.1//EN</t><t>http://www.w3.org/svg11.dtd</t><t>http://www.w3.org/2000/svg</t><t>y</t><t>f</t><t v=\"http://www.w3.org/2000/svg\"/>"));
        // Not XML, or a type whose bodies AppSec parses or UnsafeStructuredBody judges: no call.
        for (const char* other : {"", " ", "hello <b>x</b>", "a=1&b=<x>", "<3 you", "< a", "12"}) CHECK(extra(p, other).empty());
        for (const char* ct : {"text/xml", "text/html", "application/json", "multipart/form-data; boundary=b"}) CHECK(extra(ct, "<a>x<!--c-->y</a>").empty());
        CHECK(extra("application/json", "{'a':'x'}").empty() && extra("multipart/form-data; boundary=b", "{'a':'x'}").empty());
        // What SniffBodyType recognises goes as it is, with its copy's additions.
        CHECK(extra(p, "{\"a\":1}") == "{\"a\":1}" && extra(p, "{\"p\":{\"$ne\":{}}}") == "{\"p\":{\"$ne\":\"\",\"$ne\":{}}}" && extra("text/xml", "[1]") == "[1]");
        CHECK(extra(p, "<a>x</a>") == "<a>x</a>" && extra(p, "<a>x<b/>y</a>") == "<t>xy</t><a>x<b/>y</a>");

        // HTML as browsers write it: unclosed elements are not nested ever deeper, which would pass the size limit.
        std::string page = "<!DOCTYPE html><html><body>";
        for (int k = 0; k < 500; ++k) page += "<p class='c'>Line <b>" + std::to_string(k) + "</b><br>with <a href=\"/x?a=1&b=2\">a link</a>&nbsp;<li>x</p>\n";
        CHECK(Has(extra(p, page + "</body></html>"), "<t>Line 7with a link&amp;nbsp;x</t>") && !extra(p, page, true).empty());
        page.replace(0, 15, "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">");
        CHECK(Has(extra(p, page + "</body></html>"), "<t>Line 7with a linkx</t>"));

        // Entities that cannot be followed or grow without end: a detection, in bounded time.
        auto refused = [](const std::string& body) {
            std::vector<Reading> out;
            std::string primary;
            return !ExtraReadings(RequestInfo(), {}, body, false, 1 << 20, 0, &primary, &out) && out.empty() && primary.empty();
        };
        CHECK(refused("<!DOCTYPE r [<!ENTITY % p \"<!ENTITY a 'saml2'>\">%p;]><r>&a;</r>") && refused("<!DOCTYPE r [<!ENTITY a 'x&a;'>]><r>&a;</r>"));
        // DtdProcessing.Ignore takes several DOCTYPEs, each of which can hide the rest from the usual reading.
        CHECK(refused("<!DOCTYPE r [<!ENTITY a \"x\">]><!DOCTYPE r [<!x ]><r><t>sam&#108;2</t></r>") && refused("<!DOCTYPE r [<!x ]><!DOCTYPE r [<!y ]><r><t>sam&#108;2</t></r>"));
        CHECK(Has(extra(p, "<!DOCTYPE r><!DOCTYPE r [<!x ]><r><t>sam&#108;2</t></r>"), ">saml2</t>") && Has(extra(p, "<!DOCTYPE html><p>a</p><!DOCTYPE html><p>b</p>"), "<t>b</t>"));
        for (const char* use : {"<r>&e9;</r>", "<r a='&e9;'/>"})
            for (const char* seed : {"lol", ""}) {
                std::string bomb = "<!DOCTYPE r [<!ENTITY e0 '" + std::string(seed) + "'>";
                for (int k = 1; k < 10; ++k) {
                    bomb += "<!ENTITY e" + std::to_string(k) + " '";
                    for (int m = 0; m < 10; ++m) bomb += "&e" + std::to_string(k - 1) + ";";
                    bomb += "'>";
                }
                CHECK(Seconds([&] { CHECK(refused(bomb + "]>" + use)); }) < 5);
            }
        // Text, tags and an attribute that entities make long: refused while they grow, not after.
        const size_t kBody = 1 << 18;
        auto uses = [](int n) { std::string s; for (int k = 0; k < n; ++k) s += "&x;"; return s; };
        std::string tags;
        while (tags.size() < kBody / 2) tags += "<b>";
        for (const std::string& body : {"<!DOCTYPE a [<!ENTITY x '" + std::string(kBody * 2 / 3, '&') + "'>]><a>" + uses(45) + "</a>",
                                        "<!DOCTYPE a [<!ENTITY x '" + tags + "'>]><a>" + uses(84) + "</a>",
                                        "<!DOCTYPE a [<!ENTITY x '" + std::string(kBody / 2, '&') + "'><!ATTLIST a b CDATA '" + uses(84) + "'>]><a/>"}) {
            g_largest = 0;
            CHECK(refused(body));
            CHECK(g_largest < 40 * body.size());
        }
        std::string nested = "<!DOCTYPE r [<!ENTITY e \"Example\"><!ENTITY f \"a b\">]>";
        for (int k = 0; k < 5; ++k) {
            nested += "<ul><li>";
            for (int m = 0; m < 13; ++m) nested += "&f; &e;";
        }
        CHECK(!refused(nested + "\n</li>x</ul></li>x</ul></li></ul></li></ul></li></ul>\n "));
        std::vector<Reading> out;
        std::string primary;
        // One value over the limit when escaped goes whole, unescaped, whatever pads it: "]]>" as "]] >".
        for (const char* form : {"<r><q>%</q></b>", "<r q=\"%\"></b>"})
            for (const std::pair<std::string, std::string>& one : {std::make_pair("&  ", "&  "), {"\xE9", "?"}, {"&lt;", "<"}, {"\xC3\xA9&#xe9;", "\xC3\xA9\xC3\xA9"}, {"]]&gt;", "]] >"}}) {
                const std::string &pad = one.first, &shown = one.second;
                std::string text = "x' ", body = form;
                while (text.size() < 300 * pad.size() + 400) text += pad;
                text += "MARK";
                while (text.size() < 300 * pad.size() + 900) text += pad;
                body.replace(body.find('%'), 1, text + "&quot;END");
                CHECK(ExtraReadings(RequestInfo(), {}, body, false, 2048, 0, &primary, &out) && out.size() <= 2);
                std::string all;
                for (const Reading& x : out) {
                    CHECK(x.body.size() <= 2048 && !UnsafeStructuredBody(x.type, x.body, false));
                    all += x.body;
                }
                CHECK(Has(all, "<t><![CDATA[x' " + shown) && Has(all, shown + "MARK" + shown) && Has(all, shown + "\"END]]></t>"));
            }
        // Only entities can make a value longer than that.
        CHECK(!ExtraReadings(RequestInfo(), {}, "<!DOCTYPE r [<!ENTITY a '" + std::string(500, 'a') + "'>]><r>&a;&a;&a;&a;&a;</r>", false, 2048, 0, &primary, &out) && out.empty());
        // An ordinary SOAP call with JSON, or with markup, in a CDATA section, up to 64 KB: never refused for its joined text.
        for (const char* row : {"{\"id\":\"17\",\"sku\":\"AB-1\",\"qty\":\"3\"},", "<b/><i/>", "a && b\n"}) {
            std::string soap = "<s:Envelope xmlns:s=\"u\"><s:Body><user>bob</user><xml><![CDATA[";
            while (soap.size() < 65000) soap += row;
            soap += "MARK]]></xml></s:Body></s:Envelope>";
            CHECK(!UnsafeStructuredBody("text/xml", soap, false));
            CHECK(ExtraReadings(RequestInfo(), {{"Content-Type", "text/xml; charset=utf-8"}}, soap, false, 131072, 0, &primary, &out) && out.size() <= 3);
            std::string all = primary;
            for (const Reading& x : out) all += x.body;
            CHECK((Has(all, "<t>bob") && Has(all, "MARK</t>")) || (Has(all, "<t><![CDATA[bob") && Has(all, "MARK]]></t>")));
        }
        // Linear time on what a scan could read again and again.
        for (const char* unit : {"<", "<a>", "<a b=", "<!--", "<![CDATA[", "<!DOCTYPE [", "<!DOCTYPE r [<!ENTITY a '", "&", "<a>&a", "<a>&a;", "x&a;", "&#1", "</a>", "<a>x"}) {
            std::string many = "<a>";
            while (many.size() < (1 << 20)) many += unit;
            CHECK(Seconds([&] { ExtraReadings(RequestInfo(), {}, many, false, 2 << 20, 0, &primary, &out); }) < 5);
        }
    }

    // ExtraReadings: JSON AppSec's strict parser fails on, or with too many values, as flat documents.
    {
        const std::string p = "text/plain";
        bool ok = true;
        auto flat = [&ok](const std::string& ct, const std::string& body, bool cut = false, size_t limit = 1 << 20) {
            std::vector<Reading> out;
            std::string primary;
            ok = ExtraReadings(RequestInfo(), {{"Content-Type", ct}}, body, cut, limit, 0, &primary, &out);
            std::string all;
            for (const Reading& r : out) {
                CHECK(r.type == "application/json" && r.query.empty() && r.body.size() <= limit && !UnsafeStructuredBody(r.type, r.body, false));
                all += r.body;
            }
            return all;
        };
        const std::string want = "{\"t\":\"saml2\"}";
        for (const char* ct : {"", "text/plain", "application/octet-stream", "application/x-www-form-urlencoded", "text/xml"})
            for (const char* body : {"{'t':'saml2'}", "{t:'saml2'}", "{\"t\":\"saml2\",}", "{,,\"t\" : \"saml2\"}", "/* { */ {//x\n't':/**/'saml2'}", "{\"t\":\"saml2\"}\x1E",
                                     "\xC2\xA0{'t':'saml2'}", "\xA0{'t':'saml2'}", "\xE2\x80\x83{'t'\x0B:'saml2'}", "\xEF\xBB\xBF\xEF\xBB\xBF{'t':'saml2'}", "{'t':'saml2'",
                                     "{'t':'sam\\\nl\\\r\n2'}", "{'t':'\\saml2'} trailing", "{\"t\":\"saml2\"}{", "{\"t\":\"saml2\" \"u\":\"x\"}"})
                CHECK(flat(ct, body) == want);
        CHECK(flat(p, std::string("\0{'t':'saml2'}", 14)) == want);
        // "\u" and four characters, blanks around the digits or NULs behind them, as int.Parse(HexNumber) takes them.
        for (const char* t : {"\\u  74", "\\u74  ", "\\u 074", "\\u 74 ", "\\u\t\n74", "\\u\x0B" "74\x0C", "\\u\r74\r"}) {
            CHECK(flat(p, "{\"" + std::string(t) + "\":\"saml2\"}") == "{\"\\u0074\":\"saml2\"}");
            CHECK(flat(p, "{'x':['a" + std::string(t) + "b']}") == "{\"x.0\":\"a\\u0074b\"}");
        }
        for (const std::string& nuls : {std::string("\\u74\0\0", 6), std::string("\\u74 \0", 6), std::string("\\u074\0", 6)})
            CHECK(flat(p, "{\"x\":\"" + nuls + "\"}") == "{\"x\":\"\\u0074\"}");
        CHECK(flat(p, "{\"x\":\"\\u  9\t \\uD83D\\uDE00\\uD83D\\uDE0 \"}") == "{\"x\":\"\\u0009 \\uD83D\\uDE00\\ufffd\\u0DE0\"}");
        CHECK(flat(p, "{'x':'\\u +74\\u-074\\u0x74\\u7 4x\\u    '}") == "{\"x\":\"u +74u-074u0x74u7 4xu    \"}");
        CHECK(flat(p, "{'x':'\\u" + std::string("7\0" "4 ", 4) + "'}") == "{\"x\":\"u7\\u00004 \"}" && flat(p, "{'x':'\\u 74'}") == "{\"x\":\"u 74\"}");
        // DataContractJsonSerializer reads on after a value (each run with .NET Framework 4.8 and .NET 10).
        const std::string rest = ",\"cmd\":\"\\u0077hoami\"}", seen = "\"cmd\":\"\\u0077hoami\"";
        for (const char* x : {"1 2", "\"a\" 1", "1'", "I!", "1/*", "1//", "true false", "[1]2", "[] \"a\" 2", "1\"y\"", "1'\"", "-", "NaN/**/", "1\x0B\"y\"", "1\xC2\xA0/*", "1/*\n",
                              "1 {\"y\":2}", "[1]{\"y\":2}", "[1]\"y\":2", "\"a\"{\"y\":\"b\"}", "1\\", "null }{\"y\":1"})
            CHECK(Has(flat(p, "{\"x\":" + std::string(x) + rest), seen) && ok);
        for (const char* x : {"{\"x\":1}\"cmd\":\"\\u0077hoami\"", "{\"x\":{}}\"cmd\":\"\\u0077hoami\"}", "[1]\"cmd\":\"\\u0077hoami\"", "{\"x\":1 , {\"cmd\":\"\\u0077hoami\"}",
                              "{\"__type\":\"M:#\"\"cmd\":\"\\u0077hoami\"}", "{ \"__type\" : \"\" \"a\":1,\"cmd\":\"\\u0077hoami\"}"})
            CHECK(Has(flat(p, x), seen) && ok);
        for (const char* x : {"[[] \"\\u0077hoami\"]", "[{} \"\\u0077hoami\" 1]", "[1/* ' */,\"\\u0077hoami\"]"}) CHECK(Has(flat(p, x), ":\"\\u0077hoami\"") && ok);
        CHECK(Has(flat(p, "[1 {\"cmd\":\"\\u0077hoami\"}]"), "\"0.cmd\":\"\\u0077hoami\"") && Has(flat(p, "[2,1 {\"a\":[1 2,\"\\u0077hoami\"]}]"), "\"1.a.1\":\"\\u0077hoami\""));
        // The values without a comma between them are one to it, and a number is all up to the next blank, ',', ']' or '}'.
        CHECK(flat(p, "{\"a\":\"un\" Nion,\"b\":\"\" 1 2}") == "{\"a\":\"un\",\"a\":\"unNion\",\"b\":\"\",\"b\":\"12\",\"a\":\"Nion\",\"b\":\"1,2\"}");
        CHECK(Has(flat(p, "{\"a\":1'or'1'='1}"), "\"a\":\"1'or'1'='1\"") && Has(flat(p, "[1\"\\u0077\"]"), "\"0\":\"1\\\"\\\\u0077\\\"\""));
        CHECK(Has(flat(p, "[]\"un\" 1ion"), ":\"un1ion\"") && Has(flat(p, "[1}\"\\u0077hoami\"]"), ":\"\\u0077hoami\"") && Has(flat(p, "{\"x\":{1\"\"},\"y\":\"\\u0077\"}"), "\"y\":\"\\u0077\"")
               && Has(flat(p, "[-}]\"cmd\":\"\\u0077hoami\""), "\"cmd\":\"\\u0077hoami\"") && ok);
        // Such a number in place of a name, and a "New" that is not "new": Walk would take the rest for a comment.
        for (const char* x : {"{1/*}", "{1//}", "{1:/*}", "{N:/*}", "{1:[/*}", "[New/*]"}) CHECK(Has(flat(p, "{\"x\":" + std::string(x) + rest), seen) && ok);
        for (const char* x : {"[1}1'or'1'='1]", "[1}2,1'or'1'='1]"}) CHECK(Has(flat(p, x), "1'or'1'='1") && ok);
        CHECK(flat(p, "{\"\\u0024ne\":N") == "{\"\\u0024ne\":\"N\"}");  // cut, but whole to that reader
        // A comment of one word behind a number is no value of its own (CRS 942100 takes it for SQL), anything more in it is.
        CHECK(flat(p, "{\"t\":30/*seconds*/,\"n\":\"x\"}") == "{\"n\":\"x\",\"t\":\"30,30\"}" && flat(p, "{\"t\": 30/* seconds */,\"n\":\"x\"}") == "{\"n\":\"x\",\"t\":\"30,30\"}");
        CHECK(flat(p, "[1/*a*/,2/*b*/]").empty() && Has(flat(p, "[1/*'or'1'*/]"), "1/*'or'1'*/") && Has(flat(p, "[1/**/union/**/select/**/1]"), "1/**/union/**/select/**/1"));
        // Matrices with ';' are no JSON; a statement behind one is a value.
        CHECK(flat(p, "[12 345;67 -8.5e-3;NaN Inf]").empty() && Has(flat(p, "[1;SHUTDOWN]"), "1;SHUTDOWN"));
        // Members without commas (Hjson): their paths do not grow. The same value behind one comment goes once.
        std::string hjson = "{", noted = "{\"t\":5/*ms*/";
        for (int k = 0; k < 400; ++k) hjson += "\n\"section" + std::to_string(k) + "\": " + (k % 2 ? "[\"a\"]" : "{\"title\": \"Item " + std::to_string(k) + "\"}");
        for (int k = 0; k < 4200; ++k) noted += ",\"k" + std::to_string(k) + "\":\"v" + std::to_string(k) + "\"";
        CHECK(Has(flat(p, hjson + "\n}", false, 131072), "\"section398.title\":\"Item 398\"") && ok);
        CHECK(Has(flat(p, noted + "}", false, 131072), "\"k4199\":\"v4199\"") && ok);
        for (const char* made : {"new (1)", "new D ('x')"}) CHECK(Has(flat(p, "{\"a\":" + std::string(made) + rest), seen) && ok);  // a constructor, to Newtonsoft without a name too
        // Newtonsoft with SupportMultipleContent: a comma between documents.
        CHECK(flat(p, "{\"a\":1},{\"cmd\":\"\\u0077hoami\"}") == "{\"cmd\":\"\\u0077hoami\",\"a\":\"1\"}" && Has(flat(p, "[1],,['x']"), ":\"x\""));
        // A document that is one string (JSON.parse, DeserializeObject<string>), and values in front of the first object.
        for (const char* x : {"\"\\u0077hoami\"", " '\\u0077hoami'", "\xEF\xBB\xBF\"\\u0077hoami\" x", "/**/\"\\u0077hoami", "1 \"\\u0077hoami\"", ",'\\u0077hoami','x'"})
            CHECK(flat(p, x) == "{\"0\":\"\\u0077hoami\"}" && ok);
        CHECK(flat(p, "\"1' or '1'='1\"") == "{\"0\":\"1' or '1'='1\"}" && Has(flat(p, "'x','\\u0077hoami'"), "\"\\u0077hoami\""));
        CHECK(flat(p, "\"id\",\"name\"\r\n\"1\",\"x\"") == "{\"0\":\"id\"}");  // CSV
        for (const char* x : {",", "1 ", "null", "-1.5e3 true,", "\"x\"", "'a' \"b\"\n", "NaN,,undefined ", "new Date(1)", "'' new D('x'),"}) CHECK(Has(flat(p, x + std::string("{\"a\":1") + rest), seen) && ok);
        for (const char* x : {"1", "null", "12 items {'a':'b'}", "2026-12-22 10:00 {\"a\":\"b\"}", "127.0.0.1 - - [22/Dec/2026:10:00:00 +0000] \"GET /\" 200",
                              "nullable {'a':'b'}", "new items {'a':'b'}", "- [ ] 'todo'", "1. [see 'x'](y)"})
            CHECK(flat(p, x).empty() && ok);
        {
            std::string csv;
            while (csv.size() < (1 << 20)) csv += "\"1\",\"a, b\",\"c\"\r\n";
            CHECK(Seconds([&] { CHECK(flat(p, csv, false, 2 << 20) == "{\"0\":\"1\"}" && ok); }) < 5);
            std::string paths;
            for (int k = 0; k < 9000; ++k) paths += "\"\\\\" + std::to_string(k) + "\"\n";
            CHECK(Has(flat(p, paths, false, 131072), "\\\\8999\"") && ok);
        }
        // The names Coraza gives the original; one that only has {} or [] too, and empty names.
        CHECK(flat(p, "{'a':{'b':['x',{'c':'y'}]},'':{'':'z'}}") == "{\"a.b.0\":\"x\",\"a.b.1.c\":\"y\",\".\":\"z\"}");
        CHECK(flat(p, "[['x'],,'y']") == "{\"0.0\":\"x\",\"2\":\"y\"}" && flat(p, "{'p':{'$ne':{}}}") == "{\"p.$ne\":\"\"}");
        CHECK(flat(p, "{\"a\":\"1\"}\n{\"a\":\"2\"}\n\"x\"") == "{\"a\":\"1\",\"a\":\"2\",\"0\":\"x\"}");
        // Strings are written again: quotes, control bytes, surrogates.
        CHECK(flat(p, "{'a':'\"\\'\\\"\\\\\\/\t\x01\\v\\0\\u0041\\uD83D\\uDE00\\uD83Dx\\uDE00\\q\\u12\\x41'}") ==
              "{\"a\":\"\\\"'\\\"\\\\/\\t\\u0001\\u000B\\u0000\\u0041\\uD83D\\uDE00\\ufffdx\\ufffdqu12\\u0041\"}");
        // Numbers and literals of one path share a member.
        CHECK(flat(p, "{a:[1,-2.5e3,true,null],b:new Date(5),c:undefined,d:+Infinity,'e':}") ==
              "{\"a.0\":\"1,-2.5e3,true,null\",\"b.0\":\"5\",\"c\":\"undefined\",\"d\":\"+Infinity\",\"e\":\"\"}");
        CHECK(flat(p, "[{'x':1,'n':'a'},{'x':2,'n':'b'},{'x':[]}]") == "{\"0.n\":\"a\",\"1.n\":\"b\",\"0.x\":\"1,2,\"}");
        // No JSON to any parser: no call. "[0].Name=x" is a form.
        for (const char* text : {"[INFO] SELECT a FROM b", "[link](http://x)", "[2026-12-22 10:00:01] GET /", "{foo bar} 'x'", "{\\rtf1\\ansi 'x'}", "{", "[", "[[[", "[1,",
                                 "[0].Name=x&[0].Qty='1'", "{0} items", "(new Date('x'))", "{{user.name}}", "[ ] todo"})
            CHECK(flat(p, text).empty());
        CHECK(flat("application/x-www-form-urlencoded", "[0].Name=x&[0].Qty=1").empty() && flat("application/x-www-form-urlencoded", "a={'b':1}").empty());
        for (const char* text : {"[INFO] user 'x' logged in", "[NOTICE] \"GET /\" 200", "[Note: \"x\" is 'y']", "[1] see \"x\"", "[1](http://x/'y')", "{1} of \"n\"", "[I'm here] 'x'", "[Net]\nkey=\"v\"", "[Net]\nNAT=1\nI=\"v\"",
                                 "[12:30:45.123] \"x\"", "[10/Dec/2026:10:00:00 +0000] \"GET /\"", "{ color: red; }", "[-] x 'y'"})
            CHECK(flat(p, text).empty() && ok);
        // Long text that starts as JSON to that reader too: a printed matrix, an INI file.
        for (const char* unit : {"[1.2345678 2.3456789]\n", "[[1 2 3]\n [4 5 6]]\n", "-1 12345678 I/O,", "[Net]\nNAT=1\nI=\"v\"\n", "[-1e5]\tNaN\n", "12 345;67 NaN;"}) {
            std::string body = "[";
            while (body.size() < (1 << 20)) body += unit;
            flat(p, body, false, 2 << 20);
            CHECK(ok);
        }
        // Strict JSON goes whole, as a form too (curl -d); cut or over 1000 values it is flat.
        CHECK(flat("application/x-www-form-urlencoded", "{\"a\":[\"x\"]}") == "{\"a\":[\"x\"]}" && flat(p, "{\"a\":[\"x\"", true) == "{\"a.0\":\"x\"}");
        std::string many = "{\"VMwareSSOToken\":\"saml2\"", nested, beacon = "[";
        for (int k = 0; k < 1500; ++k) many += ",\"k" + std::to_string(k) + "\":\"v\"";
        CHECK(flat(p, many + "}").find("{\"VMwareSSOToken\":\"saml2\",\"k0\":\"v\"") == 0 && ok);
        CHECK(Has(flat(p, many + "}"), "}{\"k999\":\"v\"") && Has(flat(p, many + "}"), "\"k1499\":\"v\"}"));
        for (int k = 0; k < 100; ++k) nested += "[";
        CHECK(Has(flat(p, "{\"n\":" + nested + "1" + std::string(100, ']') + ",'t':'saml2'}"), "\"t\":\"saml2\""));
        // An ordinary beacon near max_body_bytes: 2.3x as flat members, but its numbers share theirs.
        for (int k = 0; beacon.size() < 60000; ++k) {
            beacon += k ? ",{" : "{";
            for (const char* f : {"ts", "x", "y", "dx", "dy", "w", "h", "sx", "sy"}) beacon += "\"" + std::string(f) + "\":" + std::to_string(1000 + k) + (f == std::string("sy") ? "}" : ",");
        }
        CHECK(flat(p, beacon + "]", false, 131072).size() < 60000 && ok);
        // 64 KB of any one thing a page sends with fetch() or sendBeacon(): every value is there, under its name.
        auto fill = [](const std::string& head, size_t n, const std::string& tail, auto item) {
            std::string b = head;
            for (int k = 0; b.size() < n; ++k) b += (k ? "," : "") + item(k);
            return b + tail;
        };
        for (size_t n : {1000u, 2000u, 8000u, 16000u, 49000u, 65000u}) {
            const std::string beaconType = "text/plain;charset=UTF-8";
            const std::string longPath = "{\"applicationState\":{\"dashboardConfiguration\":{\"measurementCollections\":{\"availableRegionIdentifiers\":[";
            CHECK(Has(flat(beaconType, fill("{\"series\":[", n, "]}", [](int) { return std::string("3"); }), false, 131072), "3,3,3,3") && ok);
            CHECK(!flat(beaconType, fill("{\"heatmap\":{\"rows\":[", n, "]}}", [](int) { return std::string("[0,1,0]"); }), false, 131072).empty() && ok);
            const std::string table = flat(beaconType, fill("{\"rows\":[", n, ",[\"last\"]]}", [](int k) { return "[\"1\",\"A\",\"n" + std::to_string(k) + "\",\"\"]"; }), false, 131072);
            CHECK(ok && Has(table, "last") && Has(table, "n7"));
            for (const char* cell : {"(5)", "1 kg", "10%", "$1", "\xE6\x98\xAF", "N/A", "a@b"})
                CHECK(Has(flat(beaconType, fill("{\"rows\":[", n, "]}", [cell](int) { return "\"" + std::string(cell) + "\""; }), false, 131072), cell) && ok);
            for (int kind = 0; kind < 5; ++kind) {  // all different
                auto value = [kind](int k) {
                    const std::string d = std::to_string(k);
                    return kind == 0 ? d : kind == 1 ? "1," + d : kind == 2 ? "us-east-" + d : kind == 3 ? d + " kg" : "Main St. " + d;
                };
                for (const std::string& head : {std::string("{\"rows\":["), longPath}) {
                    const std::string all = flat(beaconType, fill(head, n, head == longPath ? "]}}}}" : "]}", [&](int k) { return "\"" + value(k) + "\""; }), false, 131072);
                    CHECK(ok && Has(all, value(7)) && Has(all, value(40)) && Has(all, value(static_cast<int>(n / 20))));
                }
            }
            const std::string map = flat(beaconType, fill("{", n, "}", [](int k) { return "\"" + std::to_string(k) + "\":\"v" + std::to_string(k) + "\""; }), false, 131072);
            CHECK(ok && Has(map, "\"" + std::to_string(n / 30) + "\":\"v" + std::to_string(n / 30) + "\""));
            CHECK(!flat(beaconType, fill("{", n, "}", [](int k) { return "\"" + std::to_string(k) + "\":0"; }), false, 131072).empty() && ok);
        }
        // Over 4000 values, only plain words and numbers share a member: the rest stays a value of its own, a field too.
        std::string strings = "{\"r\":[";
        for (int k = 0; k < 5000; ++k) strings += "\"a\",\"b c\",";
        std::string words = flat(p, strings + "\"1 or 1\",\"x--\",\"admin\"],\"role\":\"admin\"}", false, 131072);
        CHECK(ok && Has(words, ":\"1 or 1\"") && Has(words, ":\"x--\"") && Has(words, ".10002\":\"admin\"") && Has(words, "\"role\":\"admin\""));
        for (int k = 0; k < 4000; ++k) strings += "\"" + std::to_string(k) + "\",";
        words = flat(p, strings + "\"1 or 1\",\"x--\",\"admin\",\"1 2\",\"3,4\"],\"role\":\"admin\"}", false, 131072);
        CHECK(ok && Has(words, ":\"1 or 1\"") && Has(words, ":\"x--\"") && Has(words, ",admin,1 2,3,4\"") && Has(words, "\"role\":\"admin\""));
        // A list of nothing but short different strings: coordinates, single characters.
        for (int kind = 0; kind < 3; ++kind) {
            const std::string list = flat(p, fill("{\"w\":[", 65000, "]}", [kind](int k) {
                const std::string a = std::to_string(k % 100), b = std::to_string(k / 100);
                return "\"" + (kind == 0 ? a + "," + b : kind == 1 ? a + " " + b : std::string(1, char(0xE4 + k / 4096)) + char(0x80 + k / 64 % 64) + char(0x80 + k % 64)) + "\"";
            }), false, 131072);
            CHECK(ok && Has(list, kind == 0 ? "7,60" : kind == 1 ? "7 60" : "\xE5\x80\x80"));
        }
        // Too many of those, too long paths or too deep: refused, in bounded time.
        std::string deepNames, brackets(1 << 20, '['), quotes = "[";
        for (int k = 0; k < 9000; ++k) quotes += "\"'" + std::to_string(k) + "\",";
        CHECK(flat(p, quotes + "1]").empty() && !ok);
        for (int k = 0; k < 900; ++k) deepNames += "{'aaaaaaaaaa':{},'b':";
        CHECK(flat(p, deepNames, false, 131072).empty() && !ok);
        CHECK(flat(p, "{\"" + std::string(30000, 'n') + "\":" + quotes + "1]}", false, 131072).empty() && !ok);
        CHECK(Seconds([&] { flat(p, brackets); CHECK(!ok); }) < 5);
        for (const char* unit : {"/*", "//\n", "{a:", "[1,", "'a',", "1,", "{},", "{'a':1},", "\\", "\xC2\xA0", "new a(", "{\"a\":'"}) {
            std::string body = "[";
            while (body.size() < (1 << 20)) body += unit;
            CHECK(Seconds([&] { flat(p, body, false, 2 << 20); }) < 5);
        }
        // DataContractJsonSerializer takes UTF-16 without a mark: one of the first two bytes is NUL.
        for (bool be : {false, true}) {
            auto wide = [be](const std::string& ascii) {
                std::string out;
                for (char c : ascii) out += be ? std::string(1, '\0') + c : std::string(1, c) + '\0';
                return out;
            };
            for (const char* ct : {"", "text/plain", "application/octet-stream", "application/x-www-form-urlencoded", "text/xml"}) {
                CHECK(Has(flat(ct, wide("{\"t\":\"saml2\"}")), "{\"t\":\"saml2\"}") && Has(flat(ct, wide(" {'t':'saml2',}")), want));
                CHECK(Has(flat(ct, wide("{\"t\":\"saml2\",\"u"), true), want));
            }
            CHECK(flat(p, wide("hello") + "{").empty() && flat(p, wide("a=1&b=2")).empty());
            // allow=form_copy: recognised in that encoding too.
            std::vector<Reading> out;
            std::string primary;
            CHECK(!ExtraReadings(RequestInfo(), {{"Content-Type", "application/x-www-form-urlencoded"}}, wide("{\"t\":\"" + std::string(100, '%') + "\"}"), false, 300, 0, &primary, &out) &&
                  out.size() == 1 && out[0].type == "application/json" && out[0].body.find("{\"t\":\"%") == 0);
            // A recognised body over the limit once it is UTF-8 (3 bytes for 2) is refused and never sent.
            const std::string cjk = wide("{\"t\":\"") + [be] {
                std::string s;
                for (int k = 0; k < 300; ++k) s += be ? "\x4E\x2D" : "\x2D\x4E";
                return s;
            }() + wide("\"}");
            CHECK(!ExtraReadings(RequestInfo(), {{"Content-Type", p}}, cjk, false, 800, 0, &primary, &out) && out.empty() && primary.empty());
            CHECK(ExtraReadings(RequestInfo(), {{"Content-Type", p}}, cjk, false, 1000, 0, &primary, &out) &&
                  std::any_of(out.begin(), out.end(), [](const Reading& r) { return r.body.size() == 908 && r.body.find("{\"t\":\"\xE4\xB8\xAD") == 0; }));
            // Python's json.loads takes UTF-32 without a mark: only one byte of the first four is not NUL.
            auto wider = [be](const std::string& ascii) {
                std::string s;
                for (char c : ascii) s += be ? std::string(3, '\0') + c : std::string(1, c) + std::string(3, '\0');
                return s;
            };
            for (const char* ct : {"", "text/plain", "application/x-www-form-urlencoded"}) {
                CHECK(Has(flat(ct, wider("{\"t\":\"saml2\"}")), want) && Has(flat(ct, wider(" {\"t\":\"saml2\"}")), " " + want));
                CHECK(Has(flat(ct, wider("{\"t\":\"saml2\",\"u") + '\0', true), want));
            }
            const std::string astral = be ? std::string("\0\1\xF6\0\0\0\xD8\0\0\x11\0\0", 12) : std::string("\0\xF6\1\0\0\xD8\0\0\0\0\x11\0", 12);
            CHECK(Has(flat(p, wider("{\"t\":\"") + astral + wider("\"}")), "{\"t\":\"\xF0\x9F\x98\x80\xEF\xBF\xBD\xEF\xBF\xBD\"}"));
        }
        // Binary data with such a start is not JSON: an MP4, a list of numbers.
        CHECK(flat("video/mp4", std::string("\0\0\0\x20" "ftypisom\0\0\2\0isomiso2", 24)).empty() && flat(p, std::string("\x20\0\0\0\1\0\0\0\2\0\0\0", 12)).empty());
    }

    // ExtraReadings: the query's lists stay when the body is refused, and all of them share one limit.
    {
        std::string query = "a[0][b]=1", form = "x[0][y]=1&", copy;
        for (int k = 0; k < 999; ++k) query += "&q=1", form += "z=&";
        RequestInfo ri;
        ri.uri = "/a?" + query;
        const Headers hd = {{"Content-Type", "application/x-www-form-urlencoded"}};
        std::vector<Reading> out;
        CHECK(ExtraReadings(ri, hd, form, false, 1 << 20, 0, &copy, &out) && out.size() == 6 && copy == form);
        for (size_t k = 0; k < out.size(); ++k) CHECK(out[k].type.empty() == (k < 3) && out[k].query.empty() == (k >= 3));
        CHECK(!ExtraReadings(ri, hd, form, false, 100, 0, &copy, &out) && out.size() == 3 && copy.empty());
        ri.script = kScriptPhp | kScriptAsp;
        ri.uri += "&+%=1", form += "+%=1";
        CHECK(!ExtraReadings(ri, hd, form, false, 1 << 20, 0, &copy, &out) && copy.empty() && out.size() <= kMaxReadings);
        // An ordinary form, or nothing at all, takes no other call.
        ri = RequestInfo();
        CHECK(ExtraReadings(ri, hd, "a=1&b=2&b=3&c[]=4", false, 1 << 20, 0, &copy, &out) && out.empty() && copy == "a=1&b=2&b=3&c[]=4&b=2,3&c=4");
        CHECK(ExtraReadings(ri, hd, "", false, 1 << 20, 0, &copy, &out) && out.empty() && copy.empty());
        // The pair "x.index" can be in the body and what it names in the query, or the other way around.
        ri.uri = "/a?lists[k][0]=whoami&x=1";
        CHECK(ExtraReadings(ri, hd, "lists.index=k", false, 1 << 20, 0, &copy, &out) && out.size() == 1 && out[0].query == "lists=whoami&x=1");
        CHECK(ExtraReadings(ri, {{"Content-Type", "multipart/form-data; boundary=b"}}, "--b\r\nContent-Disposition: form-data; name=\"lists.index\"\r\n\r\nk\r\n--b--", false,
                            1 << 20, 0, &copy, &out) && out.size() == 1 && out[0].query == "lists=whoami&x=1");
        CHECK(ExtraReadings(ri, hd, "x=1", false, 1 << 20, 0, &copy, &out) && out.empty());
        // System.Web decodes %uXXXX in both.
        CHECK(ExtraReadings(ri, hd, "lists%u002eindex=k", false, 1 << 20, 0, &copy, &out) && out.size() == 1 && out[0].query == "lists=whoami&x=1");
        ri.uri = "/a?lists[k%u005d[0]=whoami&x=1";
        CHECK(ExtraReadings(ri, hd, "lists.index=k", false, 1 << 20, 0, &copy, &out) && out.size() == 1 && out[0].query == "lists=whoami&x=1");
        ri.uri = "/a?lists.index=k";
        CHECK(ExtraReadings(ri, hd, "lists[k][0]=whoami", false, 1 << 20, 0, &copy, &out) && out.empty() && Has(copy, "&lists=whoami"));
        // allow=structured: no joins for a body declared as XML.
        const Headers xml = {{"Content-Type", "text/xml"}};
        CHECK(ExtraReadings(ri, xml, "<a>x<b/>y</a>", false, 1 << 20, 0, &copy, &out) && Has(copy, "<t>xy</t>"));
        CHECK(ExtraReadings(ri, xml, "<a>x<b/>y</a>", false, 1 << 20, kCheckStructured, &copy, &out) && copy.empty());
    }

    // A value only one cookie has is an argument to Request.Params, Request("x") and $_REQUEST: where one of them runs.
    {
        RequestInfo ri;
        ri.uri = "/p.ashx?id=1";
        size_t n = 0;
        auto uri = [&](const std::string& cookie) {
            const std::string b = BuildAppsecHeaders(ri, {{"Cookie", cookie}}, "KEY", {}, &n);
            const size_t at = b.find("Uri: ") + 5;
            return b.substr(at, b.find("\r\n", at) - at);
        };
        CHECK(uri("cmd=whoami") == "/p.ashx?id=1" && n == 0);  // ASP.NET Core
        ri.script = kScriptNet;
        CHECK(uri("cmd=whoami") == "/p.ashx?id=1&cmd=whoami" && n == 11);
        CHECK(uri("a=1&b=%41 +; c") == "/p.ashx?id=1&a=1%26b%3D%2541%20%2B&a=1&a=%2541%20%2B");  // decodes to the bytes System.Web returns
        // Cookies["x"].Value, and Request["x"] when only cookies have it: the first of them, never the join.
        CHECK(uri("ID=2; x=3") == "/p.ashx?id=1&id=1,2&ID=2&x=3" && n == 9 && uri("x=1; x=2") == "/p.ashx?id=1&x=1,2&x=1&x=2");
        CHECK(uri("id=1") == "/p.ashx?id=1&id=1,1" && uri("x=1; x=1") == "/p.ashx?id=1&x=1,1&x=1");
        // Cookies["p"]["b"]: undecoded, repeated keys joined (each run with System.Web 4.8).
        CHECK(uri("p=a=x&b=pay%27&c") == "/p.ashx?id=1&p=a%3Dx%26b%3Dpay%2527%26c&p=x&p=pay%2527&p=c");
        CHECK(uri("p=a=un&A=ion") == "/p.ashx?id=1&p=a%3Dun%26A%3Dion&p=un&p=ion&p=un,ion" && uri("p=YWJj&d") == "/p.ashx?id=1&p=YWJj%26d");
        // One '&' at the end of a value is dropped, one in front only with keys behind it.
        CHECK(uri("p=pay&") == "/p.ashx?id=1&p=pay%26&p=pay" && uri("p=pay&&") == "/p.ashx?id=1&p=pay%26%26&p=pay%26" && uri("p=&") == "/p.ashx?id=1&p=%26");
        CHECK(uri("p=&pay") == "/p.ashx?id=1&p=%26pay" && Has(uri("p=&a=1&"), "&p=%26a%3D1%26&p=a%3D1&p=1"));
        // OWIN (Katana) splits a query at ';' too, and joins the values of a name.
        ri.uri = "/p.ashx?x=1;cmd=pay";
        CHECK(uri("") == "/p.ashx?x=1;cmd=pay&x=1&cmd=pay");
        ri.uri = "/p.ashx?x=1;id=a/*;id=*/b";
        CHECK(Has(uri(""), "&id=a/*,*/b"));
        // Only what is a parameter to it: no piece without '=', and no session id of a URL in a value (CRS 943120).
        ri.uri = "/p.ashx?ids=1;2;3&u=/c.do;jsessionid=1A&amp;SessionID=5&b=2";
        CHECK(uri("") == "/p.ashx?ids=1;2;3&u=/c.do;jsessionid=1A&amp;SessionID=5&b=2&ids=1&u=/c.do");
        ri.uri = "/p.ashx?x=1%3Bcmd=pay";
        CHECK(uri("") == "/p.ashx?x=1%3Bcmd=pay");
        ri.script = 0, ri.uri = "/p.ashx?x=1;cmd=pay";
        CHECK(uri("") == "/p.ashx?x=1;cmd=pay");
        ri.uri = "/p.ashx?id=1";
        // PHP: values %XX-decoded ('+' kept), names not since 7.4.11, "." and " " and an open "[" as "_".
        ri.script = kScriptPhp;
        CHECK(uri("my.param=pay%27+1%zz") == "/p.ashx?id=1&my.param=pay%2527%2B1%25zz&my_param=pay%27%2B1%25zz" && n == 52);
        CHECK(uri("my[param=1; a b=2; c[d.e]=3") == "/p.ashx?id=1&my%5Bparam=1&my_param=1&a%20b=2&a_b=2&c%5Bd.e%5D=3");
        CHECK(uri("m%79+x=%41") == "/p.ashx?id=1&m%2579%2Bx=%2541&m%2579%2Bx=%41&my_x=%41");  // before that
        CHECK(uri("p=a=x&b=y") == "/p.ashx?id=1&p=a%3Dx%26b%3Dy" && uri("theme=dark; lang=en-US") == "/p.ashx?id=1&theme=dark&lang=en-US");
        // The value a rule sees alone, though the query has that name too ($_REQUEST with request_order GPC).
        ri.uri = "/p.php?q=1,1,(";
        CHECK(uri("q=1 union select 1") == "/p.php?q=1,1,(&q=1,1,(,1%20union%20select%201&q=1%20union%20select%201");
        ri.uri = "/p.ashx?id=1";
        // Classic ASP: both decoded as in a query, '+' too (KB Q234016), each key of a dictionary after the split.
        ri.script = kScriptAsp;
        CHECK(uri("c%6Dd=un%69on+s%elect%u0041") == "/p.ashx?id=1&c%256Dd=un%2569on%2Bs%25elect%25u0041&c%6Dd=un%69on%20select%41");
        CHECK(uri("c=1 UN ION+x%2By") == "/p.ashx?id=1&c=1%20UN%20ION%2Bx%252By&c=1UNION%20x%2By");
        if (GetACP() == 1252 || GetACP() == 65001) CHECK(uri("c=1%u02BCor") == "/p.ashx?id=1&c=1%25u02BCor&c=1%27or");
        CHECK(uri("cmd%00x=pay%00z") == "/p.ashx?id=1&cmd%2500x=pay%2500z&cmd=pay" && uri("c%u0000d=1") == "/p.ashx?id=1&c%25u0000d=1&c=1");
        CHECK(Has(uri("p%00q=a%00x=un&a%00y=ion"), "&p=un&p=ion&p=un,ion"));
        CHECK(Has(uri("p=a=1%00=z&b=pay%00z"), "&p=a%3D1%26b%3Dpay&p=1&p=pay") && Has(uri("c=saml2%00&z"), "&c=saml2"));
        ri.uri = "/p.asp?id%00x=pay";
        CHECK(uri("") == "/p.asp?id%00x=pay&id=pay");
        ri.uri = "/p.asp?id%00&y=pay&t=saml2%00z";
        CHECK(uri("") == "/p.asp?id%00&y=pay&t=saml2%00z&id=pay&t=saml2");
        ri.uri = "/p.ashx?id=1";
        CHECK(uri("p=a=x%26y&b=1+2") == "/p.ashx?id=1&p=a%3Dx%2526y%26b%3D1%2B2&p=a%3Dx%26y%26b%3D1%202&p=x%26y&p=1%202");
        ri.script = kScriptNet;
        // Session and tracking cookies stay cookies (CRS 943120 blocks an argument named JSESSIONID); joined ones as before.
        for (const char* known : {"ASP.NET_SessionId", ".ASPXAUTH", ".AspNet.Cookies", "ASPSESSIONIDAB", "FedAuth1", "__RequestVerificationToken", "JSESSIONID", "phpsessid", "CFID",
                                  "_ga", "_ga_X1", "_gid", "__utma", "_pk_ref.1", "pbjs-x", "connect.sid", "sessionid"})
            CHECK(uri(std::string(known) + "=x") == "/p.ashx?id=1" && n == 0);
        CHECK(uri("_gallery=x; token=y") == "/p.ashx?id=1&_gallery=x&token=y" && uri("cfid=1; cfid=2") == "/p.ashx?id=1&cfid=1,2");
        ri.uri = "/p.ashx";
        CHECK(uri("cmd=1; b=2") == "/p.ashx?cmd=1&b=2" && uri("_ga=1") == "/p.ashx");
        ri.uri = "/p.ashx?";
        CHECK(uri("cmd=1") == "/p.ashx?cmd=1" && uri("") == "/p.ashx?");
        // Over 1000 with the query: complete lists again, each cookie once.
        std::string jar, query = "mode=run";
        for (int k = 0; k < 1500; ++k) jar += "c" + std::to_string(k) + "=1;";
        for (int k = 0; k < 995; ++k) query += "&q" + std::to_string(k) + "=1";
        ri.uri = "/p.ashx?" + query;
        CHECK(uri("a=1; cmd=x; b=1; c=1; d=1") == ri.uri && n == 0 && uri("a=1; cmd=x") == ri.uri + "&a=1&cmd=x");
        std::vector<Reading> out;
        std::string copy;
        CHECK(ExtraReadings(ri, {{"Cookie", "a=1; cmd=x; b=1; c=1; d=1"}}, "", false, 1, 0, &copy, &out) && out.size() == 2);
        CHECK(out[0].query.find("mode=run&q0=1&") == 0 && Has(out[0].query, "&a=1&cmd=x&b=1&c=1") && out[1].query == "d=1");
        ri.uri = "/p.ashx";
        CHECK(ExtraReadings(ri, {{"Cookie", jar}}, "", false, 1, 0, &copy, &out) && out.size() == 2 && uri(jar) == "/p.ashx");
        CHECK(out[0].query.find("c0=1&") == 0 && out[1].query.find("c1000=1&") == 0 && Has(out[1].query, "&c1499=1"));
        // A line of over 64 KB is a request WinHTTP refuses: long cookies, or a long value under names read in many ways, take more calls.
        auto lines = [&](const Headers& h) {
            CHECK(ExtraReadings(ri, h, "", false, 131072, 0, &copy, &out));
            std::string all;
            std::vector<Reading> each = out;
            each.push_back(Reading());
            for (const Reading& r : each) {
                const std::string b = BuildAppsecHeaders(ri, h, "KEY", r);
                for (size_t at = 0, end; at < b.size(); at = end + 2) CHECK((end = b.find("\r\n", at)) - at < 65000);
                all += b;
            }
            return all;
        };
        ri.script = kScriptPhp | kScriptAsp | kScriptNet;
        const std::string wide = lines({{"Cookie", "a=" + std::string(4000, '"') + "; b=" + std::string(4000, '<') + "; my.c=" + std::string(4000, '\'') + "END"}});
        CHECK(out.size() == 2 && Has(wide, "%27END") && Has(wide, "my_c=%27"));
        ri.uri = "/x.php?f.b[0][c]=" + std::string(12000, 'v');
        ri.script = kScriptPhp;
        const std::string names = lines({});
        for (const char* name : {"f.b[0][c]", "f.b%5B0%5D.c", "f.b.c", "f_b%5B0%5D%5Bc%5D", "f_b%5B0%5D.c", "f_b.c"}) CHECK(Has(names, std::string(name) + "=vvv"));
        // Raw bytes over 0x7F are sent as %XX, so they count three times.
        ri.uri = "/x.php?f.b[0][c]=" + std::string(5600, '\xE9');
        CHECK(Has(lines({{"Cookie", "a=" + std::string(4000, '"')}}), "f_b.c=%E9%E9"));
        ri.script = 0;
        ri.uri = "/x?a[0].b=" + std::string(11000, '\xE9');
        CHECK(Has(lines({}), "a.b=%E9%E9"));
        // A small request's cookies do not count for kFailClosedBytes in the calls that take over from the primary one either.
        ri.uri = "/p.ashx?id=1";
        ri.script = kScriptPhp | kScriptAsp | kScriptNet;
        std::string prefs;
        for (int k = 0; prefs.size() < 8000; ++k) prefs += "pref" + std::to_string(k) + "=a=1&b=" + std::to_string(k) + "&groups=C0001%3A1%2CC0002%3A0; ";
        CHECK(ExtraReadings(ri, {{"Cookie", prefs}}, "", false, 1, 0, &copy, &out) && !out.empty());
        for (const Reading& call : out) {
            const size_t all = BuildAppsecHeaders(ri, {{"Cookie", prefs}}, "KEY", call, &n).size();
            CHECK(n > 0 && all - n > prefs.size() && all - n < kFailClosedBytes);
        }
        // What the client put in the query does.
        ri.uri = "/p.ashx?" + query + "&z=" + std::string(3000, 'z');
        CHECK(ExtraReadings(ri, {{"Cookie", "a=1; cmd=x; b=1; c=1; d=1"}}, "", false, 1, 0, &copy, &out) && out.size() == 2);
        CHECK(BuildAppsecHeaders(ri, {}, "KEY", out[0], &n).size() - n > 3000 + query.size());
        // One long name times thousands of subkeys: a detection, in bounded time and size.
        ri.uri = "/x.aspx";
        for (const char* item : {"=a&", "=%&"}) {
            std::string many = std::string(8000, '"') + "=";
            for (int k = 0; many.size() < 64000; ++k) many += item[1] == '%' ? "=" + std::to_string(k) + "&" : item;
            CHECK(Seconds([&] {
                CHECK(!ExtraReadings(ri, {{"Cookie", many}}, "", false, 1, 0, &copy, &out) && out.size() <= kMaxReadings);
                BuildAppsecHeaders(ri, {{"Cookie", many}}, "KEY");
            }) < 1);
        }
        ri.uri = "/p.ashx";
        ri.script = kScriptNet;
        // A form keeps them out of its copy, so an ordinary one with many cookies stays within the limit.
        CHECK(ExtraReadings(ri, {{"Cookie", "jar=" + std::string(2000, '%')}, {"Content-Type", "application/x-www-form-urlencoded"}}, "a=1", false, 100, 0, &copy, &out) &&
              out.empty() && copy == "a=1");
    }

    // The second look: field by field, and the script IIS chose.
    {
        Look first;
        first.paths = {"/a?id=1", "/a"};
        first.raw_path = "/a";
        first.script = kScriptNet;
        first.headers = {{"Accept", "x"}, {"X-Foo", "1"}};
        Look now = first;
        now.paths = {"/a"};
        CHECK(!NeedsSecondLook(first, now, true));
        now.query = "id=1";  // "/a?id=1" was a path
        CHECK(NeedsSecondLook(first, now, true));
        now = first;
        now.paths = {"/A"};
        CHECK(NeedsSecondLook(first, now, false));
        now = first;
        now.raw_path = "/b";
        CHECK(NeedsSecondLook(first, now, false));
        now = first;
        now.script = 0;
        CHECK(!NeedsSecondLook(first, now, false));
        now.script = kScriptNet | kScriptPhp;
        CHECK(NeedsSecondLook(first, now, false));
        now = first;
        now.headers.insert(now.headers.begin() + 1, {"X-Original-URL", "/old"});
        CHECK(!NeedsSecondLook(first, now, true) && !NeedsSecondLook(now, first, true));
        now.headers.back().second = "2";
        CHECK(NeedsSecondLook(first, now, true) && !NeedsSecondLook(first, now, false));
        now.headers.pop_back();
        CHECK(NeedsSecondLook(first, now, true) && NeedsSecondLook(now, first, true));

        CHECK(ScriptOf("/", "C:\\Program Files\\PHP\\php-cgi.exe") == kScriptPhp && ScriptOf("/x", "\"C:\\p\\PHP.EXE\"|-c \"C:\\x\\asp.dll\"") == kScriptPhp);
        CHECK(ScriptOf("/x.phtml", "%windir%\\system32\\inetsrv\\asp.dll") == kScriptAsp && ScriptOf("/x", "C:\\F\\v4.0\\aspnet_isapi.dll") == kScriptNet);
        CHECK(ScriptOf("/x", "C:\\php\\other.exe") == 0 && ScriptOf("/x", "x|php") == 0 && ScriptOf("/x.asp", "C:\\php\\php-cgi.exe") == (kScriptAsp | kScriptPhp));
    }

    // Utf8CutLength: only a trailing incomplete character is dropped.
    CHECK(Utf8CutLength("") == 0 && Utf8CutLength("abc") == 3 && Utf8CutLength("a\xC3") == 1);
    CHECK(Utf8CutLength("a\xE4\xB8") == 1 && Utf8CutLength("a\xF0\x9F\x98") == 1 && Utf8CutLength("a\xF0\x9F\x98\x80") == 5);
    CHECK(Utf8CutLength("\xE4\xB8\xAD") == 3 && Utf8CutLength("a\xC3\xA9") == 3 && Utf8CutLength("\xC3") == 0);
    CHECK(Utf8CutLength("a\x80") == 2 && Utf8CutLength("a\xFF") == 2 && Utf8CutLength("a\xC0") == 2);
    CHECK(Utf8CutLength("a\xC3\xA9\x80") == 4 && Utf8CutLength("\x80\x80\x80\x80") == 4 && Utf8CutLength("a\xF5\x80") == 3);
    CHECK(!UnsafeStructuredBody("application/xml", std::string_view("<a>t\xE4\xB8", Utf8CutLength("<a>t\xE4\xB8")), true));

    // Config: the newer keys, and what each refuses.
    auto parse = [](const std::string& text, size_t errors) {
        std::vector<std::string> e;
        Config out = ParseConfig(text, &e);
        CHECK(e.size() == errors);
        return out;
    };
    {
        Config d = parse("", 0);
        CHECK(d.log_query == LogQuery::Names && d.trusted_proxies.empty() && d.client_ip_header == "X-Forwarded-For");
        CHECK(d.max_concurrent_bodies == 32 && d.max_concurrent_bodies_per_client == 8 && d.overrides.empty());
        CHECK(d.appsec_routines == 0 && parse("appsec_routines: 0", 0).appsec_routines == 0 && parse("appsec_routines: 1024", 0).appsec_routines == 1024);
        for (const char* bad : {"1025", "-1", "two", ""}) CHECK(parse("appsec_routines: " + std::string(bad), 1).appsec_routines == 0);
        Config n = parse("body_limit_action: Block\nlog_query: NONE\ntrusted_proxies: 10.0.0.0/8, 192.0.2.10 ,2001:db8::/32\n"
                         "client_ip_header: X-Real-IP\nmax_concurrent_bodies: 64\nmax_concurrent_bodies_per_client: 1000\n", 0);
        CHECK(n.body_limit == BodyLimit::Block && n.log_query == LogQuery::None && n.trusted_proxies.size() == 3);
        CHECK(n.client_ip_header == "X-Real-IP" && n.max_concurrent_bodies == 64 && n.max_concurrent_bodies_per_client == 1000);
        n = parse("body_limit_action: drop\nlog_query: some\nclient_ip_header: a b\nmax_concurrent_bodies: 0\n"
                  "max_concurrent_bodies_per_client: 1001\n", 5);
        CHECK(n.body_limit == BodyLimit::Log && n.client_ip_header == "X-Forwarded-For" && n.max_concurrent_bodies == 32);
        // All or nothing, and no ports, brackets, short forms or out-of-range prefixes.
        for (const char* bad : {"10.0.0.0/33", "10.0.0.0/", "10.0.0.1:80", "[::1]", "10.0.0", "proxy.example", "::1/129", "10.0.0.1/-1", "/8"})
            CHECK(parse(std::string("trusted_proxies: 192.0.2.1, ") + bad + "\n", 1).trusted_proxies.empty());
        for (const char* bad : {"log_only=true", "site=A", "path=/a", "path=a; off=true", "site=A; off=maybe", "site=; off=true",
                                "site=A; allow=", "site=A; allow=charset,nope", "site=A; color=red", "site=A; off", "site=A; max_body_bytes=16777217"})
            CHECK(parse(std::string("override: ") + bad + "\n", 1).overrides.empty());
    }

    // Overrides: site and path scope, order, and a path that does not decode to the cooked one.
    {
        Config o = ParseConfig("log_only: false\noverride: site=Default Web Site; path=/API/; log_only=true; allow=multipart, encoding\n"
                               "override: path=/health; off=true\n"
                               "override: site=Shop; max_body_bytes=1000; body_limit_action=block; appsec_failure_action=passthrough\n"
                               "override: site=shop; path=/feed; max_body_bytes=0; body_limit_action=pass\n", nullptr);
        CHECK(o.overrides.size() == 4);
        Policy p = PolicyFor(o, "default web SITE", "/api/x", false);
        CHECK(p.log_only && !p.off && p.allow == (kCheckMultipart | kCheckEncoding) && p.failure_blocks);
        CHECK(PolicyFor(o, "Default Web Site", "/Api", false).log_only);
        CHECK(!PolicyFor(o, "Default Web Site", "/apix", false).log_only);
        CHECK(!PolicyFor(o, "Default Web Site", "/x/api/", false).log_only);
        CHECK(!PolicyFor(o, "Other", "/api/x", false).log_only);
        CHECK(PolicyFor(o, "Other", "/health", false).off && !PolicyFor(o, "Other", "/healthz", false).off);
        p = PolicyFor(o, "Shop", "/", false);
        CHECK(p.max_body_bytes == 1000 && p.body_limit == BodyLimit::Block && !p.failure_blocks);
        p = PolicyFor(o, "Shop", "/feed/1", false);
        CHECK(p.max_body_bytes == 0 && p.body_limit == BodyLimit::Pass);
        // Ambiguous path: a path override never loosens, a site override still holds.
        CHECK(!PolicyFor(o, "Other", "/health/x", true).off);
        // System.Web serves these as /admin/x and /health/x: a stricter path override applies, a weaker one does not.
        Config t = parse("override: path=/admin; log_only=false\noverride: path=/health; off=true\n", 0);
        for (const char* u : {"/admin/x", "//admin/x", "///Admin//x", "/(S(abc))/admin/x"}) CHECK(!PolicyFor(t, "s", u, false).log_only);
        CHECK(PolicyFor(t, "s", "/x//admin", false).log_only && PolicyFor(t, "s", "/", false).log_only);
        // ASP.NET Core routes "/admin/x\\..\\..\\public" under /admin although its cooked path is /public.
        CHECK(PolicyFor(t, "s", "/public", false).log_only && !PolicyFor(t, "s", "/public", true).log_only);
        CHECK(!PolicyFor(t, "s", "/health", true).off);
        Config w = parse("override: site=a; path=/admin; log_only=false; max_body_bytes=9999999\n", 0);
        CHECK(PolicyFor(w, "b", "/public", true).log_only && PolicyFor(w, "a", "/public", true).max_body_bytes == 9999999);
        Config u = parse("override: path=/\xD0\xB0\xD0\xB4; log_only=false\n", 0);  // Cyrillic, small letters
        CHECK(!PolicyFor(u, "s", "/\xD0\x90\xD0\x94/x", false).log_only);              // capitals
        CHECK(PolicyFor(t, "s", "/health//x", false).off && !PolicyFor(t, "s", "//health/x", false).off);
        // Paths another server may route elsewhere: path parameters (Tomcat drops ";..." first), an encoded slash (ASP.NET
        // Core keeps it) and letters Go's table folds but Windows does not (U+0130, the Kelvin sign).
        auto off = [&t](const std::string& raw, const std::string& cooked) {
            std::vector<std::string> readings;
            const bool elsewhere = AmbiguousPath(raw, cooked, &readings);
            return PolicyFor(t, "s", cooked, elsewhere, readings).off;
        };
        CHECK(off("/health/x", "/health/x") && off("/Health/%61%20b", "/Health/a b") && off("/health/\xC3\x89", "/health/\xC3\x89"));
        CHECK(!off("/health/..;/admin", "/health/..;/admin") && !off("/health%3B/x", "/health;/x"));
        // Below the override's folder every reading of these stays in it: jsessionid URLs and encoded ids keep it.
        for (const char* same : {"/health/page;jsessionid=1", "/health/a;b=1;c/d;e", "/health/;/x", "/health/(S(x))/a;b"}) CHECK(off(same, same));
        CHECK(off("/health/items/a%2Fb", "/health/items/a/b") && off("/Health/a%2fb;p=%2F/c%20d", "/Health/a/b;p=//c d"));
        CHECK(off("/health/x%3By/z", "/health/x;y/z") && off("/health/a..;b/..c%2F...d", "/health/a..;b/..c/...d"));
        // A dot segment with either, or a reading outside the folder or in a stricter one, does not.
        CHECK(!off("/health/a%2F..%2Fadmin", "/health/a/../admin") && !off("/health/..%3Bx/admin", "/health/..;x/admin"));
        CHECK(!off("/health/.;/x", "/health/.;/x") && !off("/health/a;b%2F..%2Fc", "/health/a;b/../c"));
        CHECK(!off("/;/health;x/a", "/;/health;x/a"));  // cooked: not in /health
        Config in = parse("override: path=/app; off=true\noverride: path=/app/admin; off=false\noverride: path=/upload; body_limit_action=block\n", 0);
        auto app = [&in](const std::string& raw, const std::string& cooked) {
            std::vector<std::string> readings;
            const bool elsewhere = AmbiguousPath(raw, cooked, &readings);
            return PolicyFor(in, "s", cooked, elsewhere, readings);
        };
        CHECK(app("/app/x;y", "/app/x;y").off && app("/app/a%2Fb", "/app/a/b").off && app("/app/a%2Fb", "/app/a/b").body_limit == BodyLimit::Log);
        CHECK(!app("/app/admin;x/y", "/app/admin;x/y").off && !app("/app/;x/admin/y", "/app/;x/admin/y").off);
        CHECK(!app("/app;a%2Fb/admin", "/app;a/b/admin").off && !app("/app/x%3B/../admin", "/app/x;/../admin").off);
        CHECK(!off("/health%2Fx/login", "/health/x/login") && !off("/health%2fx", "/health/x") && !off("/health\\x", "/health/x"));
        CHECK(off("/health/%252F", "/health/%2F"));  // an escaped '%', no slash
        std::vector<std::string> none;
        CHECK(AmbiguousPath("/ap%C4%B0/x", "/ap\xC4\xB0/x", &none) && AmbiguousPath("/hoo%E2%84%AA", "/hoo\xE2\x84\xAA", &none));
        CHECK(!AmbiguousPath("/%D0%90", "/\xD0\x90", &none) && !AmbiguousPath("/%C3%89%CF%82", "/\xC3\x89\xCF\x82", &none));  // ordinary letters
        CHECK(none.empty());
        Config k = parse("override: path=/webhook; off=true\n", 0);
        CHECK(PolicyFor(k, "s", "/WebHook/1", false).off && !PolicyFor(k, "s", "/webhoo\xE2\x84\xAA/1", false).off);
        // A cookieless group inside a name, which older System.Web takes out: "/adm/(S(x))in" is served as "/admin".
        CHECK(!PolicyFor(t, "s", "/adm/(S(x))in/x", false).log_only && PolicyFor(t, "s", "/adm/(x)in/x", false).log_only);
        CHECK(parse("override: site=A; site=B; off=true\n", 1).overrides.empty());  // would cover only B
        CHECK(parse("max_body_bytes: 1\nmax_body_bytes: 2\n", 1).max_body_bytes == 2);
        CHECK(parse("max_body_bytes: 1\nmax_body_bytes: x\n", 1).max_body_bytes == 1);
        p = PolicyFor(o, "Default Web Site", "/api/x", true);
        CHECK(!p.log_only && p.allow == 0);
        p = PolicyFor(o, "Shop", "/feed/1", true);
        CHECK(p.max_body_bytes == 1000 && p.body_limit == BodyLimit::Block && !p.failure_blocks);
        Config strict = ParseConfig("log_only: true\noverride: path=/pay; log_only=false\noverride: path=/; allow=header\n", nullptr);
        CHECK(!PolicyFor(strict, "s", "/pay/1", true).log_only);  // a stricter path override still applies
        CHECK(PolicyFor(strict, "s", "/any", false).allow == kCheckHeader && PolicyFor(strict, "s", "/", false).allow == kCheckHeader);
    }

    // Client address behind trusted proxies: never from an untrusted peer, never past the first untrusted hop.
    {
        Config px = ParseConfig("trusted_proxies: 10.0.0.0/8, 192.0.2.10, 2001:db8:1::/47, 172.16.0.0/12\n", nullptr);
        auto ip = [&](const std::string& peer, const std::vector<std::string>& xff) {
            Headers h;
            for (const auto& v : xff) h.emplace_back("x-forwarded-FOR", v);
            return ClientIp(peer, px, h);
        };
        CHECK(ip("203.0.113.9", {"1.2.3.4"}) == "203.0.113.9");  // spoofed by a direct client
        CHECK(ip("10.1.2.3", {"1.2.3.4"}) == "1.2.3.4");
        CHECK(ip("10.1.2.3", {}) == "10.1.2.3" && ip("10.1.2.3", {""}) == "10.1.2.3" && ip("10.1.2.3", {"1.2.3.4,"}) == "10.1.2.3");
        CHECK(ip("10.1.2.3", {"6.6.6.6, 1.2.3.4"}) == "1.2.3.4");  // the left entry came from the client
        CHECK(ip("10.1.2.3", {"6.6.6.6, 1.2.3.4, 192.0.2.10"}) == "1.2.3.4");
        CHECK(ip("10.1.2.3", {"6.6.6.6", "1.2.3.4"}) == "1.2.3.4");  // two header lines are one list
        CHECK(ip("10.1.2.3", {"1.2.3.4, unknown, 10.9.9.9"}) == "10.9.9.9");
        CHECK(ip("10.1.2.3", {"10.0.0.1, 10.0.0.2"}) == "10.0.0.1");  // every hop trusted
        CHECK(ip("10.1.2.3", {"1.2.3.4:5123"}) == "1.2.3.4" && ip("10.1.2.3", {"[2001:DB8:9::1]:443"}) == "2001:db8:9::1");
        // /47 of 2001:db8:1:: is 2001:db8:0:: to 2001:db8:1:ffff...
        CHECK(ip("2001:db8:1::5", {"1.2.3.4"}) == "1.2.3.4" && ip("2001:db8:0:ffff::", {"1.2.3.4"}) == "1.2.3.4");
        CHECK(ip("2001:db8:2::", {"1.2.3.4"}) == "2001:db8:2::");
        CHECK(ip("172.31.255.255", {"1.2.3.4"}) == "1.2.3.4" && ip("172.32.0.0", {"1.2.3.4"}) == "172.32.0.0");
        CHECK(ip("192.0.2.11", {"1.2.3.4"}) == "192.0.2.11" && ip("", {"1.2.3.4"}).empty());
        CHECK(ip("10.1.2.3", {"1.2.3.4\" ip=5.5.5.5"}) == "10.1.2.3");
        unsigned char a[16];
        for (const char* bad : {"", "1.2.3", "1.2.3.4:", "1.2.3.4:x", "[::1", "[1.2.3.4]", "[::1]x", "::1%4", "1.2.3.4567"}) CHECK(!ParseIp(bad, a));
        CHECK(IsLoopbackHost("LocalHost") && IsLoopbackHost("127.9.9.9") && IsLoopbackHost("::1") && IsLoopbackHost("[::1]"));
        CHECK(!IsLoopbackHost("128.0.0.1") && !IsLoopbackHost("::2") && !IsLoopbackHost("127.0.0.1.example") && !IsLoopbackHost(""));
    }

    // Event text: a client value cannot end its quotes or add a line, and query values are masked.
    CHECK(LogValue("a\" ip=1.2.3.4\\\r\n") == "\"a\\\" ip=1.2.3.4\\\\\\x0D\\x0A\"");
    CHECK(LogValue(std::string(512, 'a')) == "\"" + std::string(512, 'a') + "\"" && LogValue(std::string(513, 'a')).size() == 517);
    CHECK(LogValue("x\x85y\xC3") == "\"x\\x85y\\xC3\"");  // no C1 control character (U+0085 ends a line)
    CHECK(LogValue(std::string(512, '\t')).size() < 525);              // the escaped length is what is capped
    CHECK(LogUri("/a?token=s3cret&b&c=&d=1=2", LogQuery::Names) == "/a?token=...&...&...&d=...");
    CHECK(LogUri("/r?QWxhZGRpbg==&x=1&&", LogQuery::Names) == "/r?...&x=...&&");  // base64 padding is not a name
    CHECK(LogUri("/a?x=1", LogQuery::Full) == "/a?x=1" && LogUri("/a?x=1", LogQuery::None) == "/a?..." && LogUri("/a", LogQuery::Names) == "/a");
    CHECK(LogUri("/a?", LogQuery::Names) == "/a?" && LogUri("/a?s3cret", LogQuery::Names) == "/a?...");

    // Multipart: AppSec sees repeated fields joined as ASP.NET joins them (it keeps each part's value apart).
    {
        const std::string ct = "multipart/form-data; boundary=b1";
        auto fld = [](const std::string& name, const std::string& v) {
            return "--b1\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + v + "\r\n";
        };
        const std::string end = "--b1--\r\n";
        auto copy = [&](const std::string& body, const std::string& query = "", const Headers& h = {}, bool cut = false) {
            std::string out;
            CHECK(MultipartCopy(ct, body, cut, query, h, 1 << 20, &out));
            CHECK(out.empty() || (out.size() > body.size() && out.substr(out.size() - body.size()) == body));
            CHECK(out.empty() || !UnsafeMultipart(ct, out, cut));  // still one canonical form
            return out;
        };
        const std::string hpp = fld("id", "1/*") + fld("id", "*/union/*") + fld("ID", "*/select 1");
        CHECK(copy(hpp + end) == fld("id", "1/*,*/union/*,*/select 1") + hpp + end);
        CHECK(copy(fld("a", "1") + fld("b", "2") + end).empty());  // nothing repeated: the body as sent
        CHECK(copy(end).empty());
        CHECK(copy(fld("x[cmd]", "who&=%41+\r\nami") + end).find(fld("x.cmd", "who&=%41+\r\nami")) == 0);  // bytes kept
        CHECK(copy(fld("id", "*/b") + end, "id=1%2F*").find(fld("id", "1/*,*/b")) == 0);  // Request.Params
        CHECK(copy(fld("id", "1/*") + end, "", {{"Cookie", "id=*/b"}}).find(fld("id", "1/*,*/b")) == 0);
        CHECK(copy(fld("i[0].c", "x") + fld("i[1].c", "y") + end).find(fld("i.c", "x") + fld("i.c", "y") + fld("i[0].c", "x")) == 0);
        {
            std::string php;
            const std::string dotted = fld("my.x", "1") + fld("a[b", "2") + end;
            CHECK(MultipartCopy(ct, dotted, false, "", {}, 1 << 20, &php, kScriptPhp) && php == fld("my_x", "1") + fld("a_b", "2") + dotted);
            CHECK(copy(dotted).empty());
            const std::string one = fld("ids[0]", std::string(1000, 'x')) + end;  // the alias does not fit: one more call
            php.clear();
            std::vector<Reading> rest;
            CHECK(MultipartCopy(ct, one, false, "", {}, one.size() + 500, &php, 0, &rest) && php.empty() && rest.size() == 1);
            CHECK(rest[0].body == "ids=" + std::string(1000, 'x'));
            CHECK(!MultipartCopy(ct, one, false, "", {}, one.size() + 500, &php) && php.empty());
        }
        {  // the limit of 1000 arguments, the Params join of Id included
            std::string grid = fld("Id", "5"), dotted, out;
            for (int i = 0; i < 499; ++i) grid += fld("L[" + std::to_string(i) + "].Q", "1");
            for (int i = 0; i < 600; ++i) dotted += fld("a.b" + std::to_string(i), "1");
            auto count = [](const std::string& b) {
                size_t n = 0;
                for (size_t at = b.find("form-data"); at != std::string::npos; at = b.find("form-data", at + 1)) ++n;
                return n;
            };
            CHECK(count(copy(grid + end)) == 999 && copy(dotted + end).empty());
            std::vector<Reading> rest;
            CHECK(MultipartCopy(ct, grid + fld("x", "1") + end, false, "Id=5", {}, 1 << 20, &out, 0, &rest) && count(out) == 502);
            CHECK(rest.size() == 1 && rest[0].body.find("Id=5&L.Q=1&L.Q=1&") == 0 && std::count(rest[0].body.begin(), rest[0].body.end(), '&') == 500);
            rest.clear();
            out.clear();
            CHECK(MultipartCopy(ct, dotted + end, false, "", {}, 1 << 20, &out, kScriptPhp, &rest) && out.empty() && rest.size() == 1);
            CHECK(rest[0].body.find("a_b0=1&") == 0);
            // A rule on two fields sees both, with the values as they are.
            std::string padded = fld("mode", "run") + fld("cmd[0]", "a=1&b+%41\r\n\xE4\xB8\xAD");
            for (int i = 0; i < 998; ++i) padded += fld("p" + std::to_string(i), "1");
            rest.clear();
            CHECK(MultipartCopy(ct, padded + end, false, "", {}, 1 << 20, &out, 0, &rest) && out.empty() && rest.size() == 1);
            CHECK(rest[0].body.find("mode=run&cmd=a=1%26b%2B%2541\r\n\xE4\xB8\xAD&p0=1") == 0);
        }
        CHECK(copy(fld("a", "1") + end, "", {{"Cookie", "s=1; s=2"}}).empty());  // that join is in the URI
        CHECK(copy(hpp + "--b1\r\nContent-Dispo", "", {}, true).find(fld("id", "1/*,*/union/*,*/select 1")) == 0);
        const std::string file = "--b1\r\nContent-Disposition: form-data; name=\"id\"; filename=\"f\"\r\n\r\nzz\r\n";
        // filename="": a field to ASP.NET Core, a file to System.Web. AppSec gets both joins.
        const std::string empty = "--b1\r\nContent-Disposition: form-data; name=\"id\"; filename=\"\"\r\n\r\n*/x/*\r\n";
        CHECK(copy(fld("id", "1/*") + empty + fld("id", "*/2") + end).find(fld("id", "1/*,*/x/*,*/2") + fld("id", "1/*,*/2")) == 0);
        CHECK(copy(empty + fld("id", "*/2") + end, "id=1%2F*").find(fld("id", "1/*,*/2")) != std::string::npos);
        CHECK(copy(fld("a", "1") + empty + end).empty());
        // Two empty file inputs with one name change only their own join: the others are not sent twice.
        const std::string noFile = "--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n\r\n";
        const std::string both = fld("n", "1") + fld("n", "2") + noFile + noFile + end;
        CHECK(copy(both) == fld("n", "1,2") + fld("f", ",") + both);
        CHECK(copy(fld("id", "1") + file + end).empty());  // a file is not a form field
        CHECK(copy(fld("a", "1") + end, "%22%0D%0A=1", {{"Cookie", "\"%0D=2"}}).empty());
        std::string out;
        std::vector<Reading> rest;
        CHECK(MultipartCopy(ct, hpp + end, false, "", {}, hpp.size() + end.size() + 10, &out, 0, &rest) && out.empty());  // over the limit
        CHECK(rest.size() == 1 && rest[0].body == "id=1/*,*/union/*,*/select 1");
        rest.clear();  // a part with this value would split the copy
        CHECK(MultipartCopy(ct, fld("id", "1") + end, false, "id=%0D%0A--b1--", {}, 1 << 20, &out, 0, &rest) && out.empty());
        CHECK(rest.size() == 1 && rest[0].body == "id=%0D%0A--b1--,1");
        CHECK(MultipartCopy("application/json", "{}", false, "", {}, 100, &out) && out.empty());
        CHECK(MultipartCopy("multipart/mixed", hpp, false, "", {}, 1 << 20, &out) && out.empty());  // refused by UnsafeMultipart
    }

    // Limits a one-character edit would move: JSON depth 1000, boundary length 70.
    auto deep = [](size_t n) {
        std::string s;
        for (size_t i = 0; i < n; ++i) s += "{\"\":";
        return s + "1" + std::string(n, '}');
    };
    CHECK(!UnsafeStructuredBody("application/json", deep(1000), false) && UnsafeStructuredBody("application/json", deep(1001), false));
    for (size_t n : {size_t{70}, size_t{71}}) {
        const std::string bnd(n, 'b');
        CHECK(UnsafeMultipart("multipart/form-data; boundary=" + bnd, "--" + bnd + "--\r\n", false) == (n > 70));
    }

    std::printf(g_fails ? "%d test(s) FAILED\n" : "all tests passed\n", g_fails);
    return g_fails ? 1 : 0;
}
