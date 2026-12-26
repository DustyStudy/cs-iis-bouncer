// Pure logic of the bouncer, kept free of IIS and WinHTTP so it can be unit tested.
#pragma once
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace csb {

using Headers = std::vector<std::pair<std::string, std::string>>;

// The local checks an override can allow (allow=...), as bits of Policy::allow.
enum Check : unsigned {
    kCheckCharset = 1, kCheckMultipart = 2, kCheckEncoding = 4, kCheckBodyType = 8, kCheckStructured = 16,
    kCheckFormCopy = 32, kCheckHeader = 64
};
// What happens to a request whose body is longer than max_body_bytes when the inspected part is clean.
enum class BodyLimit { Pass, Log, Block };  // from lenient to strict (PolicyFor takes the max)
enum class LogQuery { Full, Names, None };

// The settings an override can change for a site or path.
struct Policy {
    bool off = false;                     // override only: not inspected at all
    bool failure_blocks = true;           // appsec_failure_action: passthrough (false) | ban (true)
    bool log_only = true;                 // true: log verdicts, never block
    unsigned max_body_bytes = 64 * 1024;  // only this much of a body is sent to AppSec
    BodyLimit body_limit = BodyLimit::Log;
    unsigned allow = 0;                   // Check bits that are not detections here
};

struct Override {
    std::string site, path;  // empty: any
    bool has_off = false, has_failure = false, has_log_only = false, has_max_body = false, has_body_limit = false;
    Policy set;
};

struct Cidr {
    unsigned char addr[16];  // an IPv4 address as ::ffff:a.b.c.d
    unsigned bits;           // of the 128
};

struct Config : Policy {
    std::string appsec_url = "http://127.0.0.1:7422/";
    std::string api_key;
    unsigned appsec_timeout_ms = 200;
    unsigned appsec_routines = 0;  // the "routines" of the AppSec listener, 0: not given
    LogQuery log_query = LogQuery::Names;
    std::vector<Cidr> trusted_proxies;
    std::string client_ip_header = "X-Forwarded-For";
    unsigned max_concurrent_bodies = 32;
    unsigned max_concurrent_bodies_per_client = 8;
    std::vector<Override> overrides;
};

// Parses the "key: value" config file. Bad lines are appended to errors and the default is kept.
Config ParseConfig(const std::string& text, std::vector<std::string>* errors);

// The policy for a request: the global one with every matching override applied in file order. site and path are
// compared ignoring case, as Windows does; path matches the cooked path or a folder above it ("/api" matches "/api/x", not "/apix").
// pathAmbiguous, readings (see AmbiguousPath): the application may route on another path than the one matched. Each
// setting is then the strictest that the site's settings or any one path override gives (pathAmbiguous), or that
// the overrides for each of the readings give.
Policy PolicyFor(const Config& c, const std::string& site, const std::string& cookedPath, bool pathAmbiguous,
                 const std::vector<std::string>& readings = {});

// An IPv4 or IPv6 address, optionally "a.b.c.d:port" or "[v6]:port" (ARR adds the port), as 16 bytes.
bool ParseIp(std::string_view text, unsigned char addr[16]);

// True for localhost, 127.0.0.0/8 and ::1 (with or without brackets).
bool IsLoopbackHost(const std::string& host);

// The client's address: the TCP peer, or, when the peer is a trusted proxy, the last address in the header
// (X-Forwarded-For) that is not one. A client can only add entries on the left of those, so they are never read
// past the first untrusted one; an entry that is not an address ends the walk at the hop before it.
std::string ClientIp(const std::string& peer, const Config& c, const Headers& headers);

// A client-controlled value for the event text: cut at 512 bytes, in double quotes, with '"', '\\' and control
// bytes escaped, so it cannot forge another field ("... ip=1.2.3.4").
std::string LogValue(const std::string& s);

// The URI for the event text: whole, with "..." for each query value (and each pair without '='), or without its
// query. Query strings hold reset links, tokens and personal data, and events get forwarded.
std::string LogUri(const std::string& uri, LogQuery mode);

// Turns an absolute-form request target (http://host/path?q) into origin-form (/path?q).
std::string ToOriginForm(const std::string& rawUrl);

// The scripts whose way of reading arguments AppSec is shown besides ASP.NET Core's. Any of them also reads a cookie as
// a parameter (Request.Params["x"], Request("x"), $_REQUEST). Net: System.Web.
enum Script : unsigned { kScriptAsp = 1, kScriptPhp = 2, kScriptNet = 4 };

// The Script bits of a cooked path: a segment ends in .asp, .php or an ASP.NET handler's extension (any case). processor:
// IScriptMapInfo::GetScriptProcessor of the handler IIS chose, when known ("C:\\PHP\\php-cgi.exe|args", "...\\asp.dll").
// shortcut: a renamed PHP or a proxy to one has no bit, no name says what it is.
unsigned ScriptOf(const std::string& cookedPath, const std::string& processor = std::string());

struct RequestInfo {
    std::string ip, uri, host, verb, user_agent;
    int http_version = 11;  // major*10 + minor, as the AppSec protocol wants
    unsigned script = 0;    // ScriptOf the cooked path, and kScriptNet when System.Web is loaded in the worker
};

// One more AppSec call for a request, besides the primary one.
struct Reading {
    std::string query;       // replaces the request's query, without '?'; empty: the original
    std::string body, type;  // replace the body and its Content-Type; type empty: the primary call's
    size_t cookies = 0;      // how many bytes of query are cookies, see BuildAppsecHeaders
};
constexpr size_t kMaxReadings = 8;  // per request

// Builds the CRLF-terminated header block sent to AppSec: the X-Crowdsec-Appsec-* headers,
// then the client's own headers minus hop-by-hop ones (one with an unusual value goes as X-Client-<name>) and any
// spoofed X-Crowdsec-Appsec-*.
// The block is 7-bit ASCII: control bytes are sent as a space and bytes >= 0x80 as %XX. A Content-Type that
// ASP.NET reads as JSON or XML is sent as application/json or application/xml, the types AppSec parses.
// The query gets what applications read in it besides its pairs: joined values (see RepeatedArgs, ParamsArgs), other names
// and, with any bit in r.script, the cookies as arguments, each as System.Web and those scripts read it (but known session
// and tracking ones); when that takes it over AppSec's limit of 1000 arguments, or over what fits in WinHTTP's 64 KB header
// line, ExtraReadings has the rest.
// reading: one of ExtraReadings; its query goes as it is, its type instead of the client's Content-Type.
// cookieBytes: how much of the block are cookies repeated in the query, which do not count for kFailClosedBytes: a small
// request must not fail closed for the module's own copy of its Cookie header.
std::string BuildAppsecHeaders(const RequestInfo& r, const Headers& original, const std::string& apiKey,
                               const Reading& reading = Reading(), size_t* cookieBytes = nullptr);

// Makes a URI safe for AppSec's Go URL parser, which rejects a '%' not followed by two hex digits
// (that failure would let the request through uninspected) and hides anything after '#':
// "%uXXXX" (a UTF-16 unit or surrogate pair, as ASP.NET decodes it) becomes the %XX-encoded UTF-8
// bytes, any other stray '%' becomes "%25", and '#' becomes "%23" (unless escapeHash is false, as for
// a form body, which ASP.NET's Request.Form decodes the same way, %uXXXX included).
// aspCodePage: not 0 for classic ASP's reading. asp.dll drops a stray '%' and raw whitespace (not '+' or %20), and converts
// a %uXXXX to that code page with Windows' best fit: one that gives an ASCII character (U+FF07 a quote) goes as that,
// and each surrogate, lone or in a pair, as '?'.
std::string EscapeStrayPercent(std::string_view uri, bool escapeHash = true, unsigned aspCodePage = 0);

// True when Content-Type makes ASP.NET parse the body as a form (Request.Form).
bool IsFormUrlencoded(const std::string& contentType);

// For a query string or form body: "&name=v1,v2" for each name given more than once (names compared
// decoded, ignoring case as Go and as .NET do: when those differ, both joins), else "". Pairs without '=' are one name,
// null, to System.Web: "&=v1,v2". ASP.NET's Request.Form["name"] and
// Request.QueryString["name"] (ASP.NET Core's too) join repeated values with ',', so "id=1/*&id=*/union"
// is "1/*,*/union" to the application while AppSec sees each value alone.
std::string RepeatedArgs(std::string_view args);

// "&name=v1,v2,v3" for each name given in more than one of query, form and the Cookie headers, or in more than one
// cookie, the values in that order, else "". System.Web's Request.Params["name"] joins them so: "?id=1/*", a form
// "id=*/union/*" and a cookie "id=*/select/*" read "1/*,*/union/*,*/select/*". Cookies go out %XX-encoded.
// Multipart fields: see MultipartCopy. shortcut: server variables (also in Request.Params) are not joined, their names are fixed.
std::string ParamsArgs(std::string_view query, std::string_view form, const Headers& headers);

// The copy of a form body AppSec inspects: the body through EscapeStrayPercent (no '#' escape), its RepeatedArgs, the
// ParamsArgs of its names (query: the raw query string), and the other names ASP.NET Core and MVC bind and, for script
// (ScriptOf the cooked path), PHP's names and classic ASP's decoding. When all that takes it over AppSec's limit of
// 1000 arguments or over limit, rest gets the form once more for each reading that did not fit, every name replaced by the
// one read so. False, out untouched, when the body alone or one of those is over limit, or there are too many (or no rest).
bool FormCopy(std::string_view body, std::string_view query, const Headers& headers, size_t limit, std::string* out,
              unsigned script = 0, std::vector<Reading>* rest = nullptr);

// The copy of a canonical multipart body (UnsafeMultipart false) AppSec inspects: ASP.NET joins repeated form
// fields with ',' whatever the encoding, and AppSec keeps each multipart value apart, so what FormCopy adds to a form goes
// in front of the body as extra parts (in front, so a body cut short keeps them). *out stays empty when there is nothing to
// add. What does not fit, or would split the copy (a query or cookie value with the boundary), goes to rest as forms of
// all the fields. False when one of those is over limit or there are too many (or no rest).
bool MultipartCopy(const std::string& contentType, std::string_view body, bool truncated, std::string_view query,
                   const Headers& headers, size_t limit, std::string* out, unsigned script = 0,
                   std::vector<Reading>* rest = nullptr);

// The copy of a strict JSON body AppSec inspects. Coraza makes no argument of a member whose value is {} or [], so
// for {"password":{"$ne":{}}} no rule sees "$ne": such a member gets "name":"", in front of it (last wins in .NET's
// parsers and schema checks), once per path (array indexes aside), when its path has a name that is not plain: letters,
// digits, '-' and single '_'. When those members would take the body over AppSec's limit of 1000 arguments or 8x its size
// flattened, one member carries all the unusual names, joined with ','. A string value a cut body ends in is closed, else
// AppSec drops it. *out stays empty when there is nothing to add.
// False when the copy would be over limit.
bool JsonCopy(const std::string& contentType, std::string_view body, bool truncated, size_t limit, std::string* out);

// The copy of an XML body AppSec inspects, when UnsafeStructuredBody is false for it. InnerText and XElement.Value join an
// element's text across its child elements ("<q>un<x/>ion</q>" is "union"), and a loop over XmlTextReader's text nodes across
// an entity reference ("un&x;ion"), while AppSec keeps each piece apart: the joined
// texts go in front of the body, as "<t>...</t>" (in front, as a cut body can end inside a comment), or into rest when the
// copy would be longer than limit. A start tag at the end of a cut body is completed, else AppSec drops its attributes.
// *out stays empty when there is nothing to change. False when the texts pass 8x the body or kMaxReadings.
bool XmlCopy(const std::string& contentType, std::string_view body, bool truncated, size_t limit, std::string* out,
             std::vector<Reading>* rest);

// All that AppSec is shown of the body, and of the query beyond BuildAppsecHeaders. body: the inspected part, bodyCut: it is
// only a prefix; empty (also when compressed): the query's readings only. allow: the policy's Check bits.
// copy: the body for the primary call, by its FormCopy, MultipartCopy, JsonCopy or XmlCopy; empty: as the client sent it.
// out: one more call each, at most kMaxReadings:
// - what did not fit into the primary call's query and copy;
// - a body SniffBodyType recognises, as that type, with its JsonCopy or XmlCopy;
// - any other body that starts as JSON under a type AppSec does not parse, a cut one and a form too: its values, as flat
//   JSON documents of at most 1000 (lenient JSON, or over 1000 values), read as UTF-16 and UTF-32 too when it starts as that;
// - one that starts as XML: a document of all its values, with internal entities expanded, others left out, and text joined as .NET's readers do
//   (once more without any reference to an entity, as an XmlTextReader loop over the text nodes reads it),
//   and of its DOCTYPE the quoted values.
// False is a detection (form_copy): the copy or the readings pass their limits (the values 8x the body, 16x for JSON; the
// cookies' arguments what kMaxReadings calls hold), or a DOCTYPE uses a parameter entity. Then copy is empty and out has the
// query's readings and the recognised body, to send when the detection is allowed.
bool ExtraReadings(const RequestInfo& ri, const Headers& headers, std::string_view body, bool bodyCut, size_t limit,
                   unsigned allow, std::string* copy, std::vector<Reading>* out);

// What the first look at a request showed AppSec, and what the application will get now (URL Rewrite, RewritePath).
struct Look {
    std::vector<std::string> paths;  // PathSpellings of the cooked path; now: the cooked path alone will do
    std::string raw_path, query;     // as in the request line, the query without '?'
    unsigned script = 0;             // the Script bits
    Headers headers;
};

// True when AppSec must be asked again: a path, the raw path or the query it was not asked about, a script bit it was not
// shown, or (compareHeaders) other headers, X-Original-URL aside.
bool NeedsSecondLook(const Look& first, const Look& now, bool compareHeaders);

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
bool FailureBlocks(const Policy& p, size_t appsecBytes, bool timedOut = false);

// True when classic ASP.NET and ASP.NET Core read the body as different types: a form to System.Web
// (prefix match) and JSON or XML to ASP.NET Core (application/x-www-form-urlencoded+json), or JSON to
// classic MVC (prefix "application/json") and XML to ASP.NET Core (application/json+xml). AppSec can parse
// the body only one way.
// With kScriptAsp in script also any other type that names application/x-www-form-urlencoded anywhere, a parameter or a
// multipart boundary too: asp.dll looks for that text in the whole lower-cased header and then fills Request.Form.
bool AmbiguousBodyType(const std::string& contentType, unsigned script = 0);

// True when Content-Type names a charset other than utf-8, us-ascii, iso-8859-1 or windows-1252, or
// names one more than once: ASP.NET decodes the body with it (ibm037, utf-16, utf-7...), AppSec does not.
// A byte outside printable ASCII (tab allowed) in Content-Type is unsafe too.
bool UnsafeBodyCharset(const std::string& contentType);

// True when x-up-devcap-post-charset is sent more than once or names a charset outside that list:
// ASP.NET prefers it to the Content-Type charset, for the body and the query string, body or not.
bool UnsafeDevcapCharset(const Headers& headers);

// True when Content-Type or x-up-devcap-post-charset names us-ascii and a byte >= 0x80 is in the body (raw, or as %XX
// in a form) or the query string, decoded, is not UTF-8: .NET reads each such byte as '?', so "<%FFphp" is "<?php" and
// "<?a \xC3\xA9>" a whole processing instruction to the application alone. UTF-8 in the query passes ('?' twice or
// more there): URL libraries send it whatever the body's charset. Pass contentType only for a request with a body.
bool UnsafeAscii(const std::string& contentType, const Headers& headers, std::string_view body, std::string_view query);

// True when the inspected body starts with a UTF-16/UTF-32 byte-order mark or XML's UTF-16/UTF-32/EBCDIC
// auto-detect pattern ("<\0?\0"...), or with an XML declaration whose encoding= is outside the
// UnsafeBodyCharset list (or unreadable): .NET's StreamReader and XmlReader decode such a body with no
// charset in Content-Type, AppSec reads raw bytes. A UTF-8 byte-order mark is fine; us-ascii with a byte >= 0x80 is not.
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
// quoted value ending in a byte >= 0x80, N not empty, without '=' and nothing ASP.NET trims, and if a token
// without a single quote, F without "=?"), at most one Content-Type with no parameter but charset utf-8, us-ascii or iso-8859-1, at most one
// Content-Length (digits) and one Content-Transfer-Encoding (8bit or binary); no form field starts with a
// byte-order mark or, under us-ascii/iso-8859-1, has a non-ASCII byte; nothing but one CRLF follows the
// close. body is the inspected part of the body; truncated means it is only a prefix (no close needed).
// fields: gets each form field (not file) read before the return. A part with filename="" is a field to ASP.NET
// Core and Coraza, but a file to System.Web: empty_file.
struct Field {
    std::string name;
    std::string_view value;
    bool empty_file;
};
using Fields = std::vector<Field>;
bool UnsafeMultipart(const std::string& contentType, std::string_view body, bool truncated, Fields* fields = nullptr);

// True when AppSec parses the body as JSON or XML (the Content-Type it gets, see BuildAppsecHeaders, starts with
// application/json, application/xml or text/xml) and its parser would fail, stop early or split a value ASP.NET
// reads whole, so no JSON or XML rule sees what the application reads.
// JSON: anything but strict RFC 8259 (Newtonsoft and JavaScriptSerializer also read single quotes, bare names,
// comments, trailing commas; .NET skips a byte-order mark), nesting over 1000, or a flattened form (Coraza's
// json.a.b=v entries) over 8x the body, where Coraza stops reading.
// XML: not UTF-8, or a character XML 1.0 forbids (also as &#N;); a <!DOCTYPE or other <! declaration; an <?xml?>
// whose version is not 1.0 or encoding not utf-8; more than one text piece (text or CDATA, split by a comment,
// processing instruction or CDATA) between two tags; an element Go's HTML mode auto-closes (param, input, link,
// base...) that is not self-closed; and what Go fails on, also after the root element, where XmlSerializer and
// DataContractSerializer no longer read: an end tag that closes nothing, "]]>" in text, "--" in a comment, '<' in an
// attribute value, a malformed tag, or a name (element, attribute, processing instruction) outside XML 1.0 fourth
// edition's, which are the names .NET reads. A second root or text after the root is fine: AppSec sees it. body is the inspected part; truncated means it is only a prefix.
bool UnsafeStructuredBody(const std::string& contentType, std::string_view body, bool truncated);

// "application/json" or "application/xml" when the body is strict JSON (an object or array) or XML AppSec's parser reads
// (UnsafeStructuredBody false) but its Content-Type is missing or one AppSec does not parse that way: a handler that reads
// the raw stream parses it anyway, and AppSec should too. Also JSON under an XML type, which no XML reader takes, and JSON
// or XML declared as a form ("curl -d"): browsers start none with '{', '[' or '<'. Else "", also over 1000 values. Never a
// detection. body: the whole body (one cut short is not complete JSON); loses its UTF-8 byte-order mark when recognised.
std::string SniffBodyType(const std::string& contentType, std::string_view* body);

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

// For PolicyFor: true when the application may route on any other path than the cooked one: NeedsCookedCheck, a letter
// some case tables fold and Windows does not (U+0130, the Kelvin sign), or a dot segment with a ';' or %2F (Tomcat drops
// path parameters before dot segments: "/health/..;/admin" is /admin). Another path with a ';' or %2F gives readings, the
// paths it can be: with and without its parameters, each %2F a '/' or kept (ASP.NET Core: "/health%2Fx" is one segment).
bool AmbiguousPath(const std::string& rawPath, const std::string& cookedUtf8, std::vector<std::string>* readings);

// The paths the application may run for a cooked path, so that rules anchored on a path see it: the cooked path; that
// without its cookieless groups ("/upl/(S(x))oad.aspx" is /upload.aspx to System.Web, see WithoutCookieless); and
// either one cut right after each segment ending (ASCII case-insensitive) in a handler extension (.aspx, .axd, .php,
// .dll...) when more follows it: IIS runs that handler and reads the rest as PATH_INFO ("/upload.aspx/a" runs
// /upload.aspx). False when there are more than 5 (out holds those): no ordinary path has, so a detection.
bool PathSpellings(const std::string& cookedUtf8, std::vector<std::string>* out);

enum class Verdict { Allow, Block, Failure };
// Maps the AppSec HTTP status (0 = transport error or timeout) to a verdict. 431 (headers too large
// for AppSec) blocks: it would otherwise be a failure any client can force by sending large headers.
Verdict MapStatus(unsigned status);

// True when the request body ended (EOF) after bodyLen bytes while a Content-Length (not chunked)
// promised more: the part read must not be inspected as if it were the whole body.
bool PrematureEof(unsigned long contentLength, bool chunked, unsigned long bodyLen);

}  // namespace csb
