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

}  // namespace csb
