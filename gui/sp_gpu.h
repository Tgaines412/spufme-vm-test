// sp_gpu.h — GPU adapter identity (DXGI / D3DKMT query + data-only kernel tuple patch).
#pragma once
#include "sp_common.h"
#include <dxgi.h>

struct GpuTuple { uint32_t bus = 0, vendor = 0, device = 0, subVendor = 0, subSystem = 0, revision = 0; };
struct GpuAdapter {
    int index = 0; std::wstring name; uint32_t vendor = 0, device = 0, subsys = 0, revision = 0;
    uint8_t luid[8] = {}; bool kmtOk = false; GpuTuple kmt; uint8_t guid[16] = {}; bool guidOk = false; bool software = false;
};
struct D3DKMT_OPENADAPTERFROMLUID_X { LUID AdapterLuid; uint32_t hAdapter; };
struct D3DKMT_CLOSEADAPTER_X { uint32_t hAdapter; };
struct D3DKMT_QUERYADAPTERINFO_X { uint32_t hAdapter; uint32_t Type; void* pPrivateDriverData; uint32_t PrivateDriverDataSize; };
typedef LONG (WINAPI* pOpenAdapterFromLuid)(D3DKMT_OPENADAPTERFROMLUID_X*);
typedef LONG (WINAPI* pCloseAdapter)(D3DKMT_CLOSEADAPTER_X*);
typedef LONG (WINAPI* pQueryAdapterInfo)(D3DKMT_QUERYADAPTERINFO_X*);

static pOpenAdapterFromLuid GpuOpenFn() { static pOpenAdapterFromLuid f = (pOpenAdapterFromLuid)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTOpenAdapterFromLuid"); return f; }
static pCloseAdapter GpuCloseFn() { static pCloseAdapter f = (pCloseAdapter)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTCloseAdapter"); return f; }
static pQueryAdapterInfo GpuQueryFn() { static pQueryAdapterInfo f = (pQueryAdapterInfo)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTQueryAdapterInfo"); return f; }

static bool GpuKmtForLuid(const LUID& luid, GpuTuple& t, uint8_t guid[16], bool& guidOk) {
    guidOk = false;
    pOpenAdapterFromLuid op = GpuOpenFn(); pCloseAdapter cl = GpuCloseFn(); pQueryAdapterInfo q = GpuQueryFn();
    if (!op || !cl || !q) return false;
    D3DKMT_OPENADAPTERFROMLUID_X o{}; o.AdapterLuid = luid;
    if (op(&o) != 0 || !o.hAdapter) return false;
    bool ok = false;
    // KMTQAITYPE_PHYSICALADAPTERDEVICEIDS = 31 (0x1C bytes: index, vendor, device, subvendor, subsystem, revision, bustype)
    struct { uint32_t idx, vendor, device, subVendor, subSystem, revision, bus; } ids{};
    D3DKMT_QUERYADAPTERINFO_X qi{}; qi.hAdapter = o.hAdapter; qi.Type = 31; qi.pPrivateDriverData = &ids; qi.PrivateDriverDataSize = sizeof(ids);
    if (q(&qi) == 0 && ids.vendor) {
        t.bus = ids.bus; t.vendor = ids.vendor; t.device = ids.device; t.subVendor = ids.subVendor; t.subSystem = ids.subSystem; t.revision = ids.revision; ok = true;
    }
    // KMTQAITYPE_ADAPTERGUID = 4 (16 bytes)
    uint8_t g[16] = {};
    D3DKMT_QUERYADAPTERINFO_X qg{}; qg.hAdapter = o.hAdapter; qg.Type = 4; qg.pPrivateDriverData = g; qg.PrivateDriverDataSize = 16;
    if (q(&qg) == 0) { memcpy(guid, g, 16); guidOk = true; }
    D3DKMT_CLOSEADAPTER_X ca{}; ca.hAdapter = o.hAdapter; cl(&ca);
    return ok;
}

static bool EnumGpuAdapters(std::vector<GpuAdapter>& out) {
    out.clear();
    using pCreateFactory1 = HRESULT (WINAPI*)(REFIID, void**);
    static pCreateFactory1 cf = nullptr;
    if (!cf) cf = (pCreateFactory1)GetProcAddress(LoadLibraryW(L"dxgi.dll"), "CreateDXGIFactory1");
    if (!cf) return false;
    static const GUID kIIDFactory1 = { 0x770aae78, 0xf26f, 0x4dba, { 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87 } };
    IDXGIFactory1* fac = nullptr;
    if (FAILED(cf(kIIDFactory1, (void**)&fac)) || !fac) return false;
    for (UINT i = 0; i < 16; i++) {
        IDXGIAdapter1* ad = nullptr;
        if (fac->EnumAdapters1(i, &ad) == DXGI_ERROR_NOT_FOUND || !ad) break;
        DXGI_ADAPTER_DESC1 d{}; bool ok = SUCCEEDED(ad->GetDesc1(&d));
        ad->Release();
        if (!ok) continue;
        GpuAdapter g; g.index = (int)i; g.name = d.Description; g.vendor = d.VendorId; g.device = d.DeviceId; g.subsys = d.SubSysId; g.revision = d.Revision;
        memcpy(g.luid, &d.AdapterLuid, 8);
        g.software = (d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0 || (g.vendor == 0x1414 && g.device == 0x008C);
        g.kmtOk = GpuKmtForLuid(d.AdapterLuid, g.kmt, g.guid, g.guidOk);
        out.push_back(g);
    }
    fac->Release();
    return !out.empty();
}

// Quick diagnostic mode: spufme.exe --gpuinfo
static int RunGpuInfoCli() {
    std::vector<GpuAdapter> gs; bool ok = EnumGpuAdapters(gs);
    std::wstring o = L"gpuinfo adapters=" + std::to_wstring(gs.size()) + (ok ? L"" : L" (dxgi enum failed)") + L"\n";
    for (auto& g : gs) {
        wchar_t b[512];
        swprintf(b, 512, L"GPUINFO idx=%d sw=%d name='%ls' dxgi=VEN_%04X&DEV_%04X&SUBSYS_%08X&REV_%04X kmtOk=%d kmt={bus=%u ven=%04X dev=%04X subven=%04X subsys=%04X rev=%04X} guidOk=%d guid=%02X%02X%02X%02X-%02X%02X-%02X%02X\n",
            g.index, g.software ? 1 : 0, g.name.c_str(), g.vendor, g.device, g.subsys, g.revision, g.kmtOk ? 1 : 0,
            g.kmt.bus, g.kmt.vendor, g.kmt.device, g.kmt.subVendor, g.kmt.subSystem, g.kmt.revision, g.guidOk ? 1 : 0,
            g.guid[0], g.guid[1], g.guid[2], g.guid[3], g.guid[4], g.guid[5], g.guid[6], g.guid[7]);
        o += b;
    }
    std::string s = W2U(o);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
    return 0;
}
