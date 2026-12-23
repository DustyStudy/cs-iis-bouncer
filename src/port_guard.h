#pragma once
#include <winsock2.h>
#include <windows.h>

// Exported for scripts\install.ps1; the module itself never calls them. All need administrator rights and return 0 or a
// Win32/FWP_E_* code; on an error nothing has changed.
// Add: only `program` running as SYSTEM may bind TCP `port` and take connections on it, IPv4 and IPv6; every other process is
// refused with WSAEACCES. The Windows Filtering Platform filters persist over reboots, and a second call replaces the first.
extern "C" DWORD WINAPI AddPortGuard(USHORT port, const wchar_t* program);
// What Add was last given, for a rollback; *port is 0 when there is no guard. `size` is the room in `program`, in characters.
extern "C" DWORD WINAPI GetPortGuard(USHORT* port, wchar_t* program, DWORD size);
extern "C" DWORD WINAPI RemovePortGuard();  // 0 too when there is no guard
