// Pure logic of the bouncer, kept free of IIS and WinHTTP so it can be unit tested.
#pragma once
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace csb {

struct Config {
    std::string appsec_url = "http://127.0.0.1:7422/";
    std::string api_key;
    unsigned appsec_timeout_ms = 200;
    bool failure_blocks = false;          // appsec_failure_action: passthrough (false) | ban (true)
    bool log_only = true;                 // true: log verdicts, never block
    unsigned max_body_bytes = 64 * 1024;  // bodies larger than this are not sent to AppSec
};

// Parses the "key: value" config file. Bad lines are appended to errors and the default is kept.
Config ParseConfig(const std::string& text, std::vector<std::string>* errors);

// Turns an absolute-form request target (http://host/path?q) into origin-form (/path?q).
std::string ToOriginForm(const std::string& rawUrl);

struct RequestInfo {
    std::string ip, uri, host, verb, user_agent;
    int http_version = 11;  // major*10 + minor, as the AppSec protocol wants
};
using Headers = std::vector<std::pair<std::string, std::string>>;

// Builds the CRLF-terminated header block sent to AppSec: the X-Crowdsec-Appsec-* headers,
// then the client's own headers minus hop-by-hop ones and any spoofed X-Crowdsec-Appsec-*.
// The block is 7-bit ASCII: control bytes are dropped and bytes >= 0x80 sent as %XX. A Content-Type that
// ASP.NET reads as JSON or XML is sent as application/json or application/xml, the types AppSec parses.
// formCopy: the body goes to AppSec as a form copy that carries the Request.Params pairs (see ParamsArgs).
std::string BuildAppsecHeaders(const RequestInfo& r, const Headers& original, const std::string& apiKey,
                               bool formCopy = false);

// Makes a URI safe for AppSec's Go URL parser, which rejects a '%' not followed by two hex digits
// (that failure would let the request through uninspected) and hides anything after '#':
// "%uXXXX" (a UTF-16 unit or surrogate pair, as ASP.NET decodes it) becomes the %XX-encoded UTF-8
// bytes, any other stray '%' becomes "%25", and '#' becomes "%23" (unless escapeHash is false, as for
// a form body, which ASP.NET's Request.Form decodes the same way, %uXXXX included).
std::string EscapeStrayPercent(std::string_view uri, bool escapeHash = true);

// True when Content-Type makes ASP.NET parse the body as a form (Request.Form).
bool IsFormUrlencoded(const std::string& contentType);

// For a query string or form body: "&name=v1,v2" for each name given more than once (names compared
// decoded, ignoring ASCII case; pairs without '=' skipped), else "". ASP.NET's Request.Form["name"] and
// Request.QueryString["name"] (ASP.NET Core's too) join repeated values with ',', so "id=1/*&id=*/union"
// is "1/*,*/union" to the application while AppSec sees each value alone.
std::string RepeatedArgs(std::string_view args);

// "&name=v1,v2,v3" for each name given in more than one of query, form and the Cookie headers, the
// values in that order, else "". System.Web's Request.Params["name"] joins them so: "?id=1/*", a form
// "id=*/union/*" and a cookie "id=*/select/*" read "1/*,*/union/*,*/select/*". Cookies go out %XX-encoded.
// shortcut: multipart form fields and server variables (also in Request.Params) are not joined.
std::string ParamsArgs(std::string_view query, std::string_view form, const Headers& headers);

// The copy of a form body AppSec inspects: the body through EscapeStrayPercent (no '#' escape), then its
// RepeatedArgs and the ParamsArgs of query (the raw query string), that copy and the Cookie headers. It
// can be about 9x the body, more than AppSec's body limit lets through whole: returns false, out
// untouched, when the copy would be longer than limit.
bool FormCopy(std::string_view body, std::string_view query, const Headers& headers, size_t limit, std::string* out);

// The FormCopy limit: 2x max_body_bytes, so the joins of an ordinary form fit while a crafted body cannot
// make AppSec work much more than for a max_body_bytes body (its time grows with the bytes, ~1-5 ms per KB
// with CRS), and at most AppSec's default 10 MiB body limit unless max_body_bytes is above that.
size_t FormCopyLimit(unsigned maxBodyBytes);

// AppSec failures (error status, unreachable, skipped by the circuit breaker, body read error) on a request
// that sends AppSec more than this (header block plus body or form copy) block even under passthrough.
constexpr size_t kFailClosedBytes = 16 * 1024;

// True when an AppSec failure blocks the request: ban; a timeout (a large body makes AppSec slow, and so
// do other clients' large bodies queued ahead of a small one: passing it would be a bypass any client can
// trigger); or more than kFailClosedBytes sent. Never in log_only. A stopped engine (connect refused) is
// not a timeout, so small requests still pass while it is down.
bool FailureBlocks(const Config& c, size_t appsecBytes, bool timedOut = false);

// True when classic ASP.NET and ASP.NET Core read the body as different types: a form to System.Web
// (prefix match) and JSON or XML to ASP.NET Core (application/x-www-form-urlencoded+json), or JSON to
// classic MVC (prefix "application/json") and XML to ASP.NET Core (application/json+xml). AppSec can parse
// the body only one way.
bool AmbiguousBodyType(const std::string& contentType);

// True when Content-Type names a charset other than utf-8, us-ascii, iso-8859-1 or windows-1252, or
// names one more than once: ASP.NET decodes the body with it (ibm037, utf-16, utf-7...), AppSec does not.
// A byte outside printable ASCII (tab allowed) in Content-Type is unsafe too.
bool UnsafeBodyCharset(const std::string& contentType);

// True when x-up-devcap-post-charset is sent more than once or names a charset outside that list:
// ASP.NET prefers it to the Content-Type charset, for the body and the query string, body or not.
bool UnsafeDevcapCharset(const Headers& headers);

// True when the inspected body starts with a UTF-16/UTF-32 byte-order mark or XML's UTF-16/UTF-32
// auto-detect pattern ("<\0?\0"...), or with an XML declaration whose encoding= is outside the
// UnsafeBodyCharset list (or unreadable): .NET's StreamReader and XmlReader decode such a body with no
// charset in Content-Type, AppSec reads raw bytes. A UTF-8 byte-order mark is fine.
bool UnsafeBodyEncoding(std::string_view body);

// True when a Content-Encoding header names anything but identity (gzip, br, deflate...): AppSec reads
// the compressed bytes, while ASP.NET Core's request decompression hands the app the inflated body.
bool UnsafeContentEncoding(const Headers& headers);

// True when the client sent any X-Crowdsec-Appsec-* header: BuildAppsecHeaders drops them (they would
// spoof the verdict inputs), so AppSec never sees them while the application still does.
bool SpoofedAppsecHeader(const Headers& headers);

// True when contentType starts with "multipart" and the request is not in the canonical form browsers,
// curl and common HTTP client libraries send (anything else AppSec's Go parser and ASP.NET could read
// differently): Content-Type exactly "multipart/form-data;boundary=B" (optional space after ';'; B: 1-70
// RFC 2046 characters, quoted or a token; an unquoted one last), plus at most ";charset=utf-8"; the body
// starts with "--B" CRLF; "--B" occurs only right after CRLF and is followed by CRLF or "--"; part headers
// are CRLF lines (at most 8 KB) with exactly one Content-Disposition "form-data; name=N" (optionally
// "; filename=F", then "; filename*=utf-8''F"; N and F quoted or tokens, no backslash or control byte, no
// quoted value ending in a byte >= 0x80, N not empty, without '=' and nothing ASP.NET trims, F without
// "=?"), at most one Content-Type with no parameter but charset utf-8, us-ascii or iso-8859-1, at most one
// Content-Length (digits) and one Content-Transfer-Encoding (8bit or binary); no form field starts with a
// byte-order mark or, under us-ascii/iso-8859-1, has a non-ASCII byte; nothing but one CRLF follows the
// close. body is the inspected part of the body; truncated means it is only a prefix (no close needed).
bool UnsafeMultipart(const std::string& contentType, std::string_view body, bool truncated);

// True when AppSec parses the body as JSON or XML (the Content-Type it gets, see BuildAppsecHeaders, starts with
// application/json, application/xml or text/xml) and its parser would fail, stop early or split a value ASP.NET
// reads whole, so no JSON or XML rule sees what the application reads.
// JSON: anything but strict RFC 8259 (Newtonsoft and JavaScriptSerializer also read single quotes, bare names,
// comments, trailing commas; .NET skips a byte-order mark), nesting over 1000, or a flattened form (Coraza's
// json.a.b=v entries) over 8x the body, where Coraza stops reading.
// XML: not UTF-8, or a character XML 1.0 forbids (also as &#N;); a <!DOCTYPE or other <! declaration; an <?xml?>
// whose version is not 1.0 or encoding not utf-8; more than one text piece (text or CDATA, split by a comment,
// processing instruction or CDATA) between two tags; an element Go's HTML mode auto-closes (param, input, link,
// base...) that is not self-closed. body is the inspected part; truncated means it is only a prefix.
bool UnsafeStructuredBody(const std::string& contentType, std::string_view body, bool truncated);

// The length of a cut body without a trailing incomplete UTF-8 character (a lead byte C2-F4 followed by fewer
// continuation bytes than it needs); any other ending is kept whole. Go's XML reader fails a document that ends
// inside a character but tolerates one that ends cleanly, so a cut body is inspected and sent this long.
size_t Utf8CutLength(std::string_view body);

// Percent-encodes every byte of a UTF-8 path except unreserved characters and '/'.
std::string PercentEncodePath(const std::string& utf8);

// IIS routes on http.sys's cooked path (%XX and %uXXXX decoded, '\' -> '/', dot segments removed),
// while AppSec gets the raw one. True when the raw path (before '?'), %XX-decoded only, differs
// from the cooked path: then path-anchored rules must also see the cooked form.
bool NeedsCookedCheck(const std::string& rawPath, const std::string& cookedUtf8);

// The cooked path cut right after its first segment ending (ASCII case-insensitive) in an ASP.NET handler
// extension (.aspx .asmx .ashx .axd .svc .cshtml .vbhtml .rem .soap) when more follows it: ASP.NET runs that
// handler and reads the rest as PATH_INFO ("/upload.aspx/a" runs /upload.aspx), so rules anchored on the
// handler's path must see it. Otherwise cookedUtf8 unchanged.
std::string HandlerPath(const std::string& cookedUtf8);

enum class Verdict { Allow, Block, Failure };
// Maps the AppSec HTTP status (0 = transport error or timeout) to a verdict. 431 (headers too large
// for AppSec) blocks: it would otherwise be a failure any client can force by sending large headers.
Verdict MapStatus(unsigned status);

// True when the request body ended (EOF) after bodyLen bytes while a Content-Length (not chunked)
// promised more: the part read must not be inspected as if it were the whole body.
bool PrematureEof(unsigned long contentLength, bool chunked, unsigned long bodyLen);

}  // namespace csb
