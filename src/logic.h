// Pure logic of the bouncer, kept free of IIS and WinHTTP so it can be unit tested.
#pragma once
#include <string>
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
// The block is 7-bit ASCII: control bytes are dropped and bytes >= 0x80 sent as %XX.
std::string BuildAppsecHeaders(const RequestInfo& r, const Headers& original, const std::string& apiKey);

// Makes a URI safe for AppSec's Go URL parser, which rejects a '%' not followed by two hex digits
// (that failure would let the request through uninspected) and hides anything after '#':
// "%uXXXX" (a UTF-16 unit or surrogate pair, as ASP.NET decodes it) becomes the %XX-encoded UTF-8
// bytes, any other stray '%' becomes "%25", and '#' becomes "%23".
std::string EscapeStrayPercent(const std::string& uri);

// Percent-encodes every byte of a UTF-8 path except unreserved characters and '/'.
std::string PercentEncodePath(const std::string& utf8);

// IIS routes on http.sys's cooked path (%XX and %uXXXX decoded, '\' -> '/', dot segments removed),
// while AppSec gets the raw one. True when the raw path (before '?'), %XX-decoded only, differs
// from the cooked path: then path-anchored rules must also see the cooked form.
bool NeedsCookedCheck(const std::string& rawPath, const std::string& cookedUtf8);

enum class Verdict { Allow, Block, Failure };
// Maps the AppSec HTTP status (0 = transport error or timeout) to a verdict.
Verdict MapStatus(unsigned status);

// True when the request body ended (EOF) after bodyLen bytes while a Content-Length (not chunked)
// promised more: the part read must not be inspected as if it were the whole body.
bool PrematureEof(unsigned long contentLength, bool chunked, unsigned long bodyLen);

}  // namespace csb
