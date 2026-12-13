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
std::string BuildAppsecHeaders(const RequestInfo& r, const Headers& original, const std::string& apiKey);

enum class Verdict { Allow, Block, Failure };
// Maps the AppSec HTTP status (0 = transport error or timeout) to a verdict.
Verdict MapStatus(unsigned status);

}  // namespace csb
