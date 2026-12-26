// WinHTTP's own timeouts cannot bound an AppSec call: they are per phase, reset by every byte that
// arrives, and fire on a coarse timer (measured: 200 ms and 1000 ms both end after about 4 s, 5000 ms
// after 8 s, a refused loopback connect after 2 s). So the request runs asynchronously and this thread
// waits for each step only until the one deadline, then cancels by closing the handle (or leaves
// that to the callback of a call that holds a place) and returns at once: every buffer WinHTTP may still
// touch belongs to the Call, which the last callback frees.
#include "appsec_client.h"

#include <aclapi.h>
#include <sddl.h>
#pragma comment(lib, "advapi32.lib")

#include <algorithm>
#include <cstring>
#include <new>

namespace csb {
namespace {

const DWORD kChunk = 64 * 1024;

enum : LONG { kNotAsked, kWaiting, kAnswered, kAbandoned };  // Call::answer

// Shared by the calling thread and WinHTTP's callbacks. Two references: the caller's, and WinHTTP's,
// dropped at HANDLE_CLOSING (the last notification for the handle).
struct Call {
    volatile LONG refs = 1;
    HANDLE step = nullptr;  // auto-reset: the pending operation finished (or failed)
    volatile LONG connecting = 0, connected = 0;
    DWORD bytesRead = 0;  // READ_COMPLETE
    DWORD error = 0;      // REQUEST_ERROR
    volatile LONG answer = kNotAsked;  // who closes the handle: the caller, or the callback of an abandoned call
    std::unique_ptr<AppsecPlace> place;
    std::wstring headers;
    char buf[kChunk];  // the body is sent from here, chunk by chunk, and the answer drained into it
};

void Release(Call* c) {
    if (InterlockedDecrement(&c->refs) == 0) {
        if (c->step) CloseHandle(c->step);
        delete c;
    }
}

void Reached(Call* c) {
    if (c->place) InterlockedExchange(&c->place->reached, 1);
}

// AppSec answered or the call failed. Closing the handle may free c.
void Answered(HINTERNET h, Call* c) {
    if (InterlockedExchange(&c->answer, kAnswered) == kAbandoned) WinHttpCloseHandle(h);
    else SetEvent(c->step);
}

void CALLBACK OnStatus(HINTERNET h, DWORD_PTR context, DWORD status, LPVOID info, DWORD infoLen) {
    Call* c = reinterpret_cast<Call*>(context);
    if (!c) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER:
        InterlockedExchange(&c->connecting, 1);
        break;
    case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER:
        InterlockedExchange(&c->connected, 1);
        Reached(c);
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        c->bytesRead = infoLen;
        SetEvent(c->step);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: {
        DWORD e = static_cast<WINHTTP_ASYNC_RESULT*>(info)->dwError;
        c->error = e ? e : ERROR_WINHTTP_INTERNAL_ERROR;
        Answered(h, c);
        break;
    }
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        Answered(h, c);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_SENT:
        Reached(c);  // a pooled connection has no CONNECTED_TO_SERVER
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (InterlockedCompareExchange(&c->answer, kNotAsked, kWaiting) != kAbandoned) SetEvent(c->step);
        else if (!WinHttpReceiveResponse(h, nullptr)) WinHttpCloseHandle(h);
        break;
    case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
        SetEvent(c->step);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        Release(c);
        break;
    }
}

// Errors before WinHttpSendRequest come from our own config, never the client's bytes, so
// ERROR_INVALID_PARAMETER there is remapped to keep the caller from treating it as a local reject.
DWORD SetupError() {
    DWORD e = GetLastError();
    return e == ERROR_INVALID_PARAMETER ? ERROR_WINHTTP_INTERNAL_ERROR : e;
}

}  // namespace

unsigned CallAppsec(HINTERNET connect, const std::wstring& path, bool secure, const std::wstring& headers,
                    const void* body, DWORD bodyLen, ULONGLONG deadline, DWORD* err,
                    std::unique_ptr<AppsecPlace> place) {
    *err = 0;
    if (GetTickCount64() >= deadline) {  // e.g. the second (cooked-path) call after a slow first one
        *err = place && place->unseen ? ERROR_WINHTTP_CANNOT_CONNECT : ERROR_WINHTTP_TIMEOUT;
        return 0;
    }
    Call* c = new (std::nothrow) Call;
    if (!c) {
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    c->place = std::move(place);
    try {
        c->headers = headers;
    } catch (const std::bad_alloc&) {
        Release(c);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    c->step = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    HINTERNET h = nullptr;
    if (c->step)
        h = WinHttpOpenRequest(connect, bodyLen ? L"POST" : L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
                               WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h) {
        *err = SetupError();
        Release(c);
        return 0;
    }
    // Never follow a redirect (the API key would go with it); no automatic cookie handling (the client's
    // own Cookie header is still forwarded for inspection); a 3xx is a failure. No automatic logon: whoever answers on
    // AppSec's port could ask for one with a 401 and get the app pool's Windows identity.
    DWORD features = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    DWORD answerMs = 30000;  // how long an abandoned call may wait for AppSec (measured: it ends after 33 s)
    DWORD_PTR context = reinterpret_cast<DWORD_PTR>(c);
    bool armed = false;
    if (WinHttpSetOption(h, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features)) &&
        WinHttpSetOption(h, WINHTTP_OPTION_RECEIVE_TIMEOUT, &answerMs, sizeof(answerMs)) &&
        WinHttpSetOption(h, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &answerMs, sizeof(answerMs)) &&
        WinHttpSetOption(h, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context))) {
        InterlockedIncrement(&c->refs);  // WinHTTP's, released at HANDLE_CLOSING
        armed = WinHttpSetStatusCallback(h, OnStatus,
                                         WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES |
                                             WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER | WINHTTP_CALLBACK_FLAG_SEND_REQUEST,
                                         0) != WINHTTP_INVALID_STATUS_CALLBACK;
        if (!armed) InterlockedDecrement(&c->refs);  // never zero here: the caller's reference remains
    }
    if (!armed) {
        *err = SetupError();
        WinHttpCloseHandle(h);
        Release(c);
        return 0;
    }

    // Starts one asynchronous operation and waits for it until the deadline.
    bool late = false;
    auto step = [&](BOOL started) -> bool {
        if (!started) {
            *err = GetLastError();
            return false;
        }
        ULONGLONG now = GetTickCount64();
        DWORD left = now >= deadline ? 0 : static_cast<DWORD>((std::min)(deadline - now, ULONGLONG{INFINITE - 1}));
        if (WaitForSingleObject(c->step, left) != WAIT_OBJECT_0) {
            late = true;
            *err = ERROR_WINHTTP_TIMEOUT;
            return false;
        }
        if (c->error) *err = c->error;
        return c->error == 0;
    };
    // Without a body the request is whole now, and WinHTTP reports it sent only with the answer (measured).
    if (!bodyLen) InterlockedExchange(&c->answer, kWaiting);
    bool ok = step(WinHttpSendRequest(h, c->headers.c_str(), static_cast<DWORD>(c->headers.size()),
                                      WINHTTP_NO_REQUEST_DATA, 0, bodyLen, context));
    // WinHTTP refuses a second copy of a single-value header (Referer, Range, Content-Type...) with
    // ERROR_ALREADY_EXISTS: like ERROR_INVALID_PARAMETER, only the client's headers can cause that.
    if (!ok && *err == ERROR_ALREADY_EXISTS) *err = ERROR_INVALID_PARAMETER;
    for (DWORD sent = 0, n = 0; ok && sent < bodyLen; sent += n) {
        n = (std::min)(kChunk, bodyLen - sent);
        memcpy(c->buf, static_cast<const char*>(body) + sent, n);
        ok = step(WinHttpWriteData(h, c->buf, n, nullptr));
    }
    DWORD status = 0, size = sizeof(status);
    if (ok) InterlockedExchange(&c->answer, kWaiting);
    ok = ok && step(WinHttpReceiveResponse(h, nullptr));
    if (ok && !WinHttpQueryHeaders(h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                   WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
        *err = GetLastError();
        ok = false;
    }
    // Read the small JSON verdict to its end (which also returns the keep-alive connection to the pool):
    // an allow counts only if the whole answer came by the deadline; a 403 blocks whatever follows it.
    bool gotStatus = ok;
    while (ok && (ok = step(WinHttpReadData(h, c->buf, sizeof(c->buf), nullptr))) && c->bytesRead) {}
    if (gotStatus && status == 403) ok = true;
    // A refused loopback connect takes about 2 s on Windows (SYN retries): a deadline passed while still
    // connecting (no pooled connection) is a stopped engine, not a slow answer.
    // So is one that had too little time left after its wait to even start connecting.
    if (late && !c->connected && (c->connecting || (c->place && c->place->unseen && !c->place->reached)))
        *err = ERROR_WINHTTP_CANNOT_CONNECT;
    // Without a place nothing limits how many calls go on in the background: then cancel.
    if (!late || !c->place || !c->place->reached ||
        InterlockedCompareExchange(&c->answer, kAbandoned, kWaiting) != kWaiting)
        WinHttpCloseHandle(h);  // cancels a pending operation
    Release(c);
    return ok ? status : 0;
}

namespace {
bool TrustedSid(PSID sid, PSID ti) {
    return sid && IsValidSid(sid) &&
           (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || IsWellKnownSid(sid, WinLocalSystemSid) ||
            (ti && EqualSid(sid, ti)));
}
}  // namespace

bool TrustedConfigFile(HANDLE f) {
    // A link (opened with FILE_FLAG_OPEN_REPARSE_POINT) would make the checks below describe another file.
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(f, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(f, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr,
                        &dacl, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    PSID ti = nullptr;  // NT SERVICE\TrustedInstaller
    ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &ti);
    // The owner alone is not enough: a hard link to an admin-owned file anyone can write passes it. So no
    // allow entry may give anyone else write, ACL or delete rights (a null DACL allows everything).
    const DWORD kWrite = FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE |
                         GENERIC_ALL;
    bool trusted = TrustedSid(owner, ti) && dacl;
    for (DWORD i = 0; trusted && i < dacl->AceCount; ++i) {
        ACE_HEADER* ace = nullptr;
        if (!GetAce(dacl, i, reinterpret_cast<void**>(&ace))) {
            trusted = false;
        } else if (ace->AceFlags & INHERIT_ONLY_ACE) {
            continue;  // applies to children only
        } else if (ace->AceType == ACCESS_ALLOWED_ACE_TYPE || ace->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE) {
            auto* a = reinterpret_cast<ACCESS_ALLOWED_ACE*>(ace);  // same layout for the callback type
            if ((a->Mask & kWrite) && !TrustedSid(&a->SidStart, ti)) trusted = false;
        } else if (ace->AceType != ACCESS_DENIED_ACE_TYPE && ace->AceType != ACCESS_DENIED_CALLBACK_ACE_TYPE &&
                   ace->AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
            trusted = false;  // an allow type we do not parse (object ACEs do not belong on a file)
        }
    }
    if (ti) LocalFree(ti);
    LocalFree(sd);
    return trusted;
}

IoLimit::IoLimit(DWORD ms) : ms_(ms) {
    // Without one of these there is no limit, as for any other program that opens the file.
    if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &caller_, THREAD_TERMINATE, FALSE, 0) &&
        (done_ = CreateEventW(nullptr, TRUE, FALSE, nullptr)) != nullptr)
        watcher_ = CreateThread(nullptr, 0, Watch, this, 0, nullptr);
}

IoLimit::~IoLimit() {
    if (watcher_) {  // joined, so it cancels nothing the thread does later
        SetEvent(done_);
        WaitForSingleObject(watcher_, INFINITE);
        CloseHandle(watcher_);
    }
    if (done_) CloseHandle(done_);
    if (caller_) CloseHandle(caller_);
}

DWORD WINAPI IoLimit::Watch(void* self) {
    const IoLimit& l = *static_cast<IoLimit*>(self);
    // Again and again: a cancel between two calls hits nothing.
    for (DWORD wait = l.ms_; WaitForSingleObject(l.done_, wait) == WAIT_TIMEOUT; wait = 50) CancelSynchronousIo(l.caller_);
    return 0;
}

bool ReadConfigCopy(HKEY root, std::string* out) {
    std::string copy(1024 * 1024 - 1, '\0');  // read in one call, so install.ps1 cannot change the size in between
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, L"SOFTWARE\\CrowdSec IIS Bouncer", 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return false;
    DWORD size = static_cast<DWORD>(copy.size());
    const LSTATUS e = RegGetValueW(key, nullptr, L"Config", RRF_RT_REG_BINARY, nullptr, &copy[0], &size);
    RegCloseKey(key);
    if (e != ERROR_SUCCESS || !size) return false;
    out->assign(copy, 0, size);
    return true;
}

}  // namespace csb
