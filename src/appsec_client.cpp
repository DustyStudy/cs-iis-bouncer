// WinHTTP's own timeouts cannot bound an AppSec call: they are per phase, reset by every byte that
// arrives, and fire on a coarse timer (measured: 200 ms and 1000 ms both end after about 4 s, 5000 ms
// after 8 s, a refused loopback connect after 2 s). So the request runs asynchronously and this thread
// waits for each step only until the one deadline, then cancels by closing the handle.
#include "appsec_client.h"

#include <algorithm>
#include <new>

namespace csb {
namespace {

// Shared by the calling thread and WinHTTP's callbacks. Two references: the caller's, and WinHTTP's,
// dropped at HANDLE_CLOSING (the last notification for the handle).
struct Call {
    volatile LONG refs = 1;
    HANDLE step = nullptr;    // auto-reset: the pending operation finished (or failed)
    HANDLE closed = nullptr;  // manual-reset: HANDLE_CLOSING came
    volatile LONG connecting = 0, connected = 0;
    DWORD bytesRead = 0;  // READ_COMPLETE
    DWORD error = 0;      // REQUEST_ERROR
    char sink[512];       // the drained verdict; here, not on the stack, since a cancelled read may still write it
};

void Release(Call* c) {
    if (InterlockedDecrement(&c->refs) == 0) {
        if (c->step) CloseHandle(c->step);
        if (c->closed) CloseHandle(c->closed);
        delete c;
    }
}

void CALLBACK OnStatus(HINTERNET, DWORD_PTR context, DWORD status, LPVOID info, DWORD infoLen) {
    Call* c = reinterpret_cast<Call*>(context);
    if (!c) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER:
        InterlockedExchange(&c->connecting, 1);
        break;
    case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER:
        InterlockedExchange(&c->connected, 1);
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        c->bytesRead = infoLen;
        SetEvent(c->step);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: {
        DWORD e = static_cast<WINHTTP_ASYNC_RESULT*>(info)->dwError;
        c->error = e ? e : ERROR_WINHTTP_INTERNAL_ERROR;
        SetEvent(c->step);
        break;
    }
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        SetEvent(c->step);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        SetEvent(c->closed);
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
                    const void* body, DWORD bodyLen, ULONGLONG deadline, DWORD* err) {
    *err = 0;
    if (GetTickCount64() >= deadline) {  // e.g. the second (cooked-path) call after a slow first one
        *err = ERROR_WINHTTP_TIMEOUT;
        return 0;
    }
    Call* c = new (std::nothrow) Call;
    if (!c) {
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return 0;
    }
    c->step = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    c->closed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HINTERNET h = nullptr;
    if (c->step && c->closed)
        h = WinHttpOpenRequest(connect, bodyLen ? L"POST" : L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
                               WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h) {
        *err = SetupError();
        Release(c);
        return 0;
    }
    // Never follow a redirect (the API key would go with it); no automatic cookie handling (the client's
    // own Cookie header is still forwarded for inspection); a 3xx is a failure.
    DWORD features = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    DWORD_PTR context = reinterpret_cast<DWORD_PTR>(c);
    bool armed = false;
    if (WinHttpSetOption(h, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features)) &&
        WinHttpSetOption(h, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context))) {
        InterlockedIncrement(&c->refs);  // WinHTTP's, released at HANDLE_CLOSING
        armed = WinHttpSetStatusCallback(h, OnStatus,
                                         WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES |
                                             WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER,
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
    DWORD status = 0, size = sizeof(status);
    bool ok = step(WinHttpSendRequest(h, headers.c_str(), static_cast<DWORD>(headers.size()),
                                      const_cast<void*>(body), bodyLen, bodyLen, context)) &&
              step(WinHttpReceiveResponse(h, nullptr)) &&
              WinHttpQueryHeaders(h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                                  &status, &size, WINHTTP_NO_HEADER_INDEX);
    if (!ok && !*err) *err = GetLastError();
    // A refused loopback connect takes about 2 s on Windows (SYN retries): a deadline passed while still
    // connecting (no pooled connection) is a stopped engine, not a slow answer.
    if (late && c->connecting && !c->connected) *err = ERROR_WINHTTP_CANNOT_CONNECT;
    // Drain the small JSON verdict so the keep-alive connection goes back to the pool. The status is
    // already known, so a drain cut by the deadline keeps it.
    if (ok)
        while (step(WinHttpReadData(h, c->sink, sizeof(c->sink), nullptr)) && c->bytesRead) {}
    WinHttpCloseHandle(h);  // cancels a pending operation
    // A cancelled send may still read `body` until WinHTTP lets the handle go; closing aborts the socket,
    // so HANDLE_CLOSING follows at once.
    if (late) WaitForSingleObject(c->closed, INFINITE);
    Release(c);
    return ok ? status : 0;
}

}  // namespace csb
