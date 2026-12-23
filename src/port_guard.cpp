#include "port_guard.h"

#include <fwpmu.h>
#include <sddl.h>
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "advapi32.lib")

#include <cwchar>

namespace csb {
namespace {

// {6D0E3F4B-52C7-4B0E-9A41-7C1D2A95E700}, for nothing but the guard's filters. scripts\uninstall.ps1 deletes by the same keys.
const GUID kPortGuardSublayer = {0x6d0e3f4b, 0x52c7, 0x4b0e, {0x9a, 0x41, 0x7c, 0x1d, 0x2a, 0x95, 0xe7, 0x00}};
const int kFilters = 8;
wchar_t kName[] = L"CrowdSec IIS Bouncer port guard";

// {...E701} to {...E708}. Fixed keys: a rerun or an uninstall finds the filters of an earlier version.
GUID FilterKey(int i) {
    GUID g = kPortGuardSublayer;
    g.Data4[7] = static_cast<unsigned char>(1 + i);
    return g;
}

DWORD Delete(HANDLE engine) {
    for (int i = 0; i < kFilters; ++i) {
        const GUID key = FilterKey(i);
        const DWORD e = FwpmFilterDeleteByKey0(engine, &key);
        if (e && e != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) return e;
    }
    const DWORD e = FwpmSubLayerDeleteByKey0(engine, &kPortGuardSublayer);
    return e == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) ? 0 : e;
}

DWORD Add(HANDLE engine, USHORT port, const wchar_t* program, FWP_BYTE_BLOB* appId, FWP_BYTE_BLOB* systemOnly) {
    FWPM_SUBLAYER0 sub = {};
    sub.subLayerKey = kPortGuardSublayer;
    sub.displayData.name = kName;
    sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sub.weight = 0xFFFF;
    DWORD e = FwpmSubLayerAdd0(engine, &sub, nullptr);
    if (e) return e;

    // The accept layers keep connections from a socket that was bound before the guard: it can still listen (measured, the
    // listen layers did not stop it).
    const GUID* layers[] = {&FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                            &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
    for (int i = 0; i < kFilters; ++i) {
        const int layer = i / 2;
        const bool permit = i % 2 != 0;
        FWPM_FILTER_CONDITION0 c[4] = {};  // zero: FWP_MATCH_EQUAL
        UINT32 n = 0;
        c[n].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
        c[n].conditionValue.type = FWP_UINT16;
        c[n++].conditionValue.uint16 = port;
        c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        c[n].conditionValue.type = FWP_UINT8;
        c[n++].conditionValue.uint8 = IPPROTO_TCP;
        if (permit) {
            // Both: http.sys binds in the kernel for any user, and any user can start the program with a config of his own.
            c[n].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            c[n].conditionValue.type = FWP_BYTE_BLOB_TYPE;
            c[n++].conditionValue.byteBlob = appId;
            c[n].fieldKey = FWPM_CONDITION_ALE_USER_ID;
            c[n].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
            c[n++].conditionValue.sd = systemOnly;
        }
        FWPM_FILTER0 f = {};
        f.filterKey = FilterKey(i);
        f.displayData.name = kName;
        f.displayData.description = const_cast<wchar_t*>(program);  // for GetPortGuard: the app id is a device path
        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
        f.layerKey = *layers[layer];
        f.subLayerKey = kPortGuardSublayer;
        f.weight.type = FWP_UINT8;
        f.weight.uint8 = permit ? 2 : 1;  // the heaviest match in a sublayer decides
        f.numFilterConditions = n;
        f.filterCondition = c;
        f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
        e = FwpmFilterAdd0(engine, &f, nullptr, nullptr);
        if (e) return e;
    }
    return 0;
}

// Replaces the guard in one transaction; without appId it only removes it.
DWORD Replace(USHORT port, const wchar_t* program, FWP_BYTE_BLOB* appId, FWP_BYTE_BLOB* systemOnly) {
    HANDLE engine = nullptr;
    DWORD e = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (e) return e;
    e = FwpmTransactionBegin0(engine, 0);
    if (!e) {
        e = Delete(engine);
        if (!e && appId) e = Add(engine, port, program, appId, systemOnly);
        if (!e) e = FwpmTransactionCommit0(engine);
        if (e) FwpmTransactionAbort0(engine);
    }
    FwpmEngineClose0(engine);
    return e;
}

}  // namespace
}  // namespace csb

extern "C" DWORD WINAPI AddPortGuard(USHORT port, const wchar_t* program) {
    if (!port || !program) return ERROR_INVALID_PARAMETER;
    PSECURITY_DESCRIPTOR sd = nullptr;
    ULONG size = 0;
    // 0x1 = FWP_ACTRL_MATCH_FILTER
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;0x1;;;SY)", SDDL_REVISION_1, &sd, &size)) return GetLastError();
    FWP_BYTE_BLOB systemOnly = {size, static_cast<UINT8*>(sd)};
    FWP_BYTE_BLOB* appId = nullptr;
    DWORD e = FwpmGetAppIdFromFileName0(program, &appId);
    if (!e) {
        e = csb::Replace(port, program, appId, &systemOnly);
        FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    }
    LocalFree(sd);
    return e;
}

extern "C" DWORD WINAPI GetPortGuard(USHORT* port, wchar_t* program, DWORD size) {
    if (!port || !program || !size) return ERROR_INVALID_PARAMETER;
    *port = 0;
    *program = 0;
    HANDLE engine = nullptr;
    DWORD e = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (e) return e;
    const GUID key = csb::FilterKey(0);
    FWPM_FILTER0* f = nullptr;
    e = FwpmFilterGetByKey0(engine, &key, &f);
    if (e == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) {
        e = 0;
    } else if (!e) {
        for (UINT32 i = 0; i < f->numFilterConditions; ++i) {
            const FWPM_FILTER_CONDITION0& c = f->filterCondition[i];
            if (c.fieldKey == FWPM_CONDITION_IP_LOCAL_PORT && c.conditionValue.type == FWP_UINT16) *port = c.conditionValue.uint16;
        }
        const wchar_t* text = f->displayData.description;
        if (!*port || !text || wcslen(text) >= size) e = ERROR_INVALID_DATA;
        else wmemcpy(program, text, wcslen(text) + 1);
        FwpmFreeMemory0(reinterpret_cast<void**>(&f));
    }
    FwpmEngineClose0(engine);
    return e;
}

extern "C" DWORD WINAPI RemovePortGuard() { return csb::Replace(0, nullptr, nullptr, nullptr); }
