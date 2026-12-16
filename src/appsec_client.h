// One AppSec request over WinHTTP, bounded by a single deadline.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>

#include <string>

namespace csb {

// Sends one request to AppSec on `connect`, a connection handle from a session opened with
// WINHTTP_FLAG_ASYNC, and returns its HTTP status, or 0 with the WinHTTP error in *err.
// The whole call (connect, send, receive) ends by `deadline` (a GetTickCount64 value) plus the
// time to cancel: a deadline passed while connecting is ERROR_WINHTTP_CANNOT_CONNECT (the engine is
// not there), any other is ERROR_WINHTTP_TIMEOUT. A header block WinHTTP refuses (a char it cannot
// narrow, a line over 64 KB, a repeated single-value header) is ERROR_INVALID_PARAMETER.
unsigned CallAppsec(HINTERNET connect, const std::wstring& path, bool secure, const std::wstring& headers,
                    const void* body, DWORD bodyLen, ULONGLONG deadline, DWORD* err);

// True when the open file `f` (opened with READ_CONTROL) is owned by BUILTIN\Administrators, SYSTEM or
// TrustedInstaller: the only owners the module trusts its config from (install.ps1 Assert-TrustedOwner).
bool TrustedOwner(HANDLE f);

}  // namespace csb
