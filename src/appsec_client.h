// One AppSec request over WinHTTP, bounded by a single deadline.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>

#include <memory>
#include <string>

namespace csb {

// One of the calls AppSec may have at a time (csb::AppsecGate), given back by its destructor.
struct AppsecPlace {
    volatile LONG reached = 0;  // the call got a connection
    bool unseen = false;        // no other call did while this one waited for its place: AppSec may be stopped
    virtual ~AppsecPlace() {}
};

// Sends one request to AppSec on `connect`, a connection handle from a session opened with
// WINHTTP_FLAG_ASYNC, and returns its HTTP status, or 0 with the WinHTTP error in *err.
// The whole call (connect, send, receive) ends by `deadline` (a GetTickCount64 value) plus the
// time to cancel: a deadline passed while connecting is ERROR_WINHTTP_CANNOT_CONNECT (the engine is
// not there), any other is ERROR_WINHTTP_TIMEOUT. A header block WinHTTP refuses (a char it cannot
// narrow, a line over 64 KB, a repeated single-value header) is ERROR_INVALID_PARAMETER.
// `place` is kept until AppSec is done with the request: AppSec evaluates one it has read whole even when nobody waits
// for the answer any more, so past the deadline such a call goes on in the background, for about 30 s at most.
unsigned CallAppsec(HINTERNET connect, const std::wstring& path, bool secure, const std::wstring& headers,
                    const void* body, DWORD bodyLen, ULONGLONG deadline, DWORD* err,
                    std::unique_ptr<AppsecPlace> place = nullptr);

// True for a call that got no connection: nothing listens, or not by the deadline. AppSec saw nothing of the request.
inline bool NeverConnected(DWORD err) {
    return err == ERROR_WINHTTP_CANNOT_CONNECT || err == ERROR_WINHTTP_NAME_NOT_RESOLVED;
}

// True when the open file `f` (opened with READ_CONTROL and FILE_FLAG_OPEN_REPARSE_POINT) is not a link, is
// owned by BUILTIN\Administrators, SYSTEM or TrustedInstaller, and lets no one else write it: the only config
// the module trusts (install.ps1 Assert-TrustedOwner and its protected ACL).
bool TrustedConfigFile(HANDLE f);

// While it exists, the calling thread's blocking file calls fail with ERROR_OPERATION_ABORTED once `ms` have passed. Opening
// a file on which another process holds an oplock (read access is enough) otherwise waits for that process, without a limit.
class IoLimit {
public:
    explicit IoLimit(DWORD ms);
    ~IoLimit();
    IoLimit(const IoLimit&) = delete;
    IoLimit& operator=(const IoLimit&) = delete;

private:
    static DWORD WINAPI Watch(void* self);
    const DWORD ms_;
    HANDLE caller_ = nullptr, done_ = nullptr, watcher_ = nullptr;
};

// The copy of the config file install.ps1 keeps in the registry, where nobody can lock it and only administrators can
// write: `root`\SOFTWARE\CrowdSec IIS Bouncer, 64-bit view, REG_BINARY value Config. False when it is absent, empty, of
// another type or 1 MiB or more (what the module refuses of the file too). root: HKEY_LOCAL_MACHINE outside the tests.
bool ReadConfigCopy(HKEY root, std::string* out);

}  // namespace csb
