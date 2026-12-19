// sp_wmi.h — minimal WMI COM reader (fresh SMBIOS values after provider cache refresh).
#pragma once
#include "sp_common.h"
#define _WIN32_DCOM
#include <objbase.h>
#include <wbemidl.h>

static const CLSID kClsidWbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID kIidWbemLocator = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

struct WmiSession {
    bool inited = false;
    IWbemServices* cimv2 = nullptr;
    IWbemServices* rootwmi = nullptr;

    static IWbemServices* Connect(IWbemLocator* loc, const wchar_t* ns) {
        BSTR b = SysAllocString(ns); IWbemServices* svc = nullptr;
        HRESULT hr = loc->ConnectServer(b, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
        SysFreeString(b);
        if (FAILED(hr) || !svc) return nullptr;
        hr = CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        if (FAILED(hr)) { svc->Release(); return nullptr; }
        return svc;
    }
    bool Open() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        inited = SUCCEEDED(hr);
        CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
        IWbemLocator* loc = nullptr;
        if (FAILED(CoCreateInstance(kClsidWbemLocator, nullptr, CLSCTX_INPROC_SERVER, kIidWbemLocator, (void**)&loc)) || !loc) return false;
        cimv2 = Connect(loc, L"ROOT\\CIMV2");
        rootwmi = Connect(loc, L"ROOT\\WMI");
        loc->Release();
        return cimv2 && rootwmi;
    }
    void Close() {
        if (cimv2) { cimv2->Release(); cimv2 = nullptr; }
        if (rootwmi) { rootwmi->Release(); rootwmi = nullptr; }
        if (inited) { CoUninitialize(); inited = false; }
    }
    static bool QueryFirst(IWbemServices* svc, const wchar_t* wql, const wchar_t* prop, std::wstring& outStr, std::vector<uint8_t>* outBytes) {
        if (!svc) return false;
        BSTR lang = SysAllocString(L"WQL"); BSTR q = SysAllocString(wql);
        IEnumWbemClassObject* en = nullptr;
        HRESULT hr = svc->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
        SysFreeString(lang); SysFreeString(q);
        if (FAILED(hr) || !en) return false;
        IWbemClassObject* obj = nullptr; ULONG ret = 0;
        hr = en->Next(8000, 1, &obj, &ret);
        en->Release();
        if (FAILED(hr) || !obj || ret == 0) { if (obj) obj->Release(); return false; }
        bool ok = false;
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(obj->Get(prop, 0, &v, nullptr, nullptr))) {
            if (v.vt == VT_BSTR && v.bstrVal) { outStr = v.bstrVal; ok = true; }
            else if ((v.vt & VT_ARRAY) && v.parray && outBytes) {
                void* p = nullptr;
                if (SUCCEEDED(SafeArrayAccessData(v.parray, &p)) && p) {
                    LONG lb = 0, ub = -1;
                    SafeArrayGetLBound(v.parray, 1, &lb); SafeArrayGetUBound(v.parray, 1, &ub);
                    if (ub >= lb) {
                        UINT elem = SafeArrayGetElemsize(v.parray); if (!elem) elem = 1;
                        size_t cnt = (size_t)(ub - lb + 1) * elem;
                        outBytes->assign((uint8_t*)p, (uint8_t*)p + cnt); ok = true;
                    }
                    SafeArrayUnaccessData(v.parray);
                }
            }
        }
        VariantClear(&v); obj->Release();
        return ok;
    }
    static bool QueryStr(IWbemServices* svc, const wchar_t* wql, const wchar_t* prop, std::wstring& out) {
        std::wstring s; if (!QueryFirst(svc, wql, prop, s, nullptr)) return false; out = s; return true;
    }
    static bool QueryBytes(IWbemServices* svc, const wchar_t* wql, const wchar_t* prop, std::vector<uint8_t>& out) {
        std::wstring s; return QueryFirst(svc, wql, prop, s, &out);
    }
};

// Extract the SMBIOS table from MSSmBios_RawSMBiosTables.SMBiosData (bare table, no header)
// or from a RawSMBIOSData blob (8-byte header: length at +4).
static bool RawSmbTable(const std::vector<uint8_t>& raw, std::vector<uint8_t>& table) {
    if (raw.size() < 0x30) return false;
    if (WalkSmbios(raw).type1 >= 0) { table = raw; return true; }
    if (raw.size() >= 8) {
        uint32_t len = 0; memcpy(&len, raw.data() + 4, 4);
        if (len >= 0x30 && 8 + (size_t)len <= raw.size()) {
            std::vector<uint8_t> t(raw.begin() + 8, raw.begin() + 8 + len);
            if (WalkSmbios(t).type1 >= 0) { table = t; return true; }
        }
    }
    return false;
}
