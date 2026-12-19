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

// ---------------- physical memory scan + alias write (Phase 2, data-only GPU patch) ----------------
struct PhysHit { uint64_t phys = 0; std::vector<uint8_t> orig; };
static bool PhysWriteAlias(HANDLE dev, uint64_t phys, const uint8_t* data, uint32_t len) {
    uint64_t page = phys & ~0xFFFULL; uint32_t off = (uint32_t)(phys & 0xFFF);
    if (off + len > 0x1000) return false;
    DWORD me = 0; uint64_t va = MapPhys(dev, page, 0x1000, me); if (!va) return false;
    memcpy((void*)(uintptr_t)(va + off), data, len);
    UnmapPhys(dev, va); return true;
}
static bool ScanPhysForPattern(HANDLE dev, const std::vector<uint8_t>& pat, std::vector<PhysHit>& hits, std::wstring& why, size_t maxHits = 24) {
    hits.clear(); why.clear();
    if (pat.size() != 24) { why = L"bad pattern"; return false; }
    unsigned long long kb = 0;
    if (!GetPhysicallyInstalledSystemMemory(&kb) || kb < 262144ULL) kb = 8ULL * 1024 * 1024;
    uint64_t ramBytes = kb * 1024ULL;
    if (ramBytes > (32ULL << 30)) ramBytes = 32ULL << 30;
    const uint32_t CH = 0x100000;
    std::vector<uint8_t> buf(CH);
    uint64_t pat0 = 0, pat1 = 0, pat2 = 0;
    memcpy(&pat0, pat.data(), 8); memcpy(&pat1, pat.data() + 8, 8); memcpy(&pat2, pat.data() + 16, 8);
    for (uint64_t p = 0x100000; p + CH <= ramBytes; p += CH) {
        DWORD me = 0; uint64_t va = MapPhys(dev, p, CH, me);
        if (!va) continue;
        SIZE_T got = 0;
        BOOL ok = ReadProcessMemory(GetCurrentProcess(), (LPCVOID)(uintptr_t)va, buf.data(), CH, &got) && got == CH;
        if (!ok) {
            for (uint32_t off = 0; off < CH; off += 0x1000) {
                SIZE_T g2 = 0;
                if (!ReadProcessMemory(GetCurrentProcess(), (LPCVOID)(uintptr_t)(va + off), buf.data() + off, 0x1000, &g2) || g2 != 0x1000)
                    memset(buf.data() + off, 0, 0x1000);
            }
        }
        UnmapPhys(dev, va);
        for (uint32_t off = 0; off + 24 <= CH; off += 8) {
            uint64_t q0 = 0; memcpy(&q0, buf.data() + off, 8); if (q0 != pat0) continue;
            uint64_t q1 = 0; memcpy(&q1, buf.data() + off + 8, 8); if (q1 != pat1) continue;
            uint64_t q2 = 0; memcpy(&q2, buf.data() + off + 16, 8); if (q2 != pat2) continue;
            uint64_t hp = p + off;
            if (((hp & 0xFFF) + 24) > 0x1000) continue;
            PhysHit h; h.phys = hp; h.orig.assign(buf.begin() + off, buf.begin() + off + 24);
            hits.push_back(h);
            if (hits.size() > maxHits) { why = L"too many pattern matches (" + std::to_wstring(hits.size()) + L"+); refusing to patch"; hits.clear(); return false; }
        }
    }
    if (hits.empty()) { why = L"pattern not found in physical memory"; return false; }
    return true;
}
// Returns true when every detected hardware GPU was successfully patched and verified.
static bool DoGpuApply(HANDLE dev, std::vector<GpuTgt>& out, int& okN, int& failN, int& naN, std::wstring& detail, std::wstring& whyOut) {
    out.clear(); detail.clear(); whyOut.clear();
    std::vector<GpuAdapter> gs; EnumGpuAdapters(gs);
    std::vector<GpuAdapter> tg; for (auto& g : gs) if (!g.software) tg.push_back(g);
    if (tg.empty()) { naN = 1; detail = L"no hardware GPU adapter detected (software renderer only)"; return true; }
    for (auto& g : tg) {
        if (!g.kmtOk) { failN++; whyOut += L" " + g.name + L": device ID query failed"; continue; }
        GpuTuple o = g.kmt, n = o;
        static const uint32_t partners[] = { 0x1043, 0x1458, 0x1462, 0x19DA, 0x3842, 0x1569, 0x1B4C, 0x1DA2, 0x148C, 0x1682 };
        uint8_t rb[8]; RandFill(rb, 8);
        n.subVendor = partners[rb[0] % 10]; if (n.subVendor == o.subVendor) n.subVendor = partners[(rb[0] + 3) % 10]; if (n.subVendor == o.subVendor) n.subVendor = 0x1458;
        n.subSystem = ((uint32_t)rb[1] << 8 | rb[2]) & 0xFFFF;
        if (n.subSystem == 0 || n.subSystem == o.subSystem) n.subSystem = (n.subSystem ^ 0x5A5A) & 0xFFFF; if (n.subSystem == 0) n.subSystem = 0x2C71;
        n.revision = (uint32_t)(rb[3] % 200) + 0x20; if ((n.revision & 0xFF) == (o.revision & 0xFF)) n.revision = (n.revision + 0x11) & 0xFF;
        std::vector<uint8_t> pat(24), npat(24);
        uint32_t oa[6] = { o.bus, o.vendor, o.device, o.subVendor, o.subSystem, o.revision };
        uint32_t na[6] = { n.bus, n.vendor, n.device, n.subVendor, n.subSystem, n.revision };
        memcpy(pat.data(), oa, 24); memcpy(npat.data(), na, 24);
        std::vector<PhysHit> hits; std::wstring why;
        if (!ScanPhysForPattern(dev, pat, hits, why)) { failN++; whyOut += L" " + g.name + L": " + why; continue; }
        bool wok = true; for (auto& h : hits) if (!PhysWriteAlias(dev, h.phys, npat.data(), 24)) { wok = false; break; }
        if (!wok) { for (auto& h : hits) PhysWriteAlias(dev, h.phys, h.orig.data(), 24); failN++; whyOut += L" " + g.name + L": physical write failed"; continue; }
        GpuTuple v{}; uint8_t vg[16]; bool vgOk = false; LUID luid; memcpy(&luid, g.luid, 8);
        bool vok = GpuKmtForLuid(luid, v, vg, vgOk) && v.bus == n.bus && v.vendor == n.vendor && v.device == n.device &&
                   v.subVendor == n.subVendor && v.subSystem == n.subSystem && (v.revision & 0xFF) == (n.revision & 0xFF);
        bool dxgiChg = false;
        { std::vector<GpuAdapter> now; EnumGpuAdapters(now); for (auto& a : now) if (a.index == g.index) { uint32_t expSub = ((n.subSystem & 0xFFFF) << 16) | (n.subVendor & 0xFFFF); dxgiChg = (a.subsys == expSub && (a.revision & 0xFFFF) == (n.revision & 0xFFFF)); } }
        if (!vok) { for (auto& h : hits) PhysWriteAlias(dev, h.phys, h.orig.data(), 24); failN++; whyOut += L" " + g.name + L": readback mismatch (restored)"; continue; }
        okN++;
        GpuTgt t; t.name = g.name; t.bus = o.bus; t.vendor = o.vendor; t.device = o.device; t.subVendor = o.subVendor; t.subSystem = o.subSystem; t.revision = o.revision;
        t.nSubVendor = n.subVendor; t.nSubSystem = n.subSystem; t.nRevision = n.revision; t.hits = (uint32_t)hits.size(); t.dxgiChanged = dxgiChg;
        out.push_back(t);
        wchar_t b[420];
        swprintf(b, 420, L"%ls: VEN_%04X&DEV_%04X SUBSYS_%04X%04X&REV_%02X \u2192 SUBSYS_%04X%04X&REV_%02X (%u match%s; DXGI %ls)",
            g.name.c_str(), o.vendor, o.device, o.subVendor, o.subSystem, o.revision & 0xFF, n.subVendor, n.subSystem, n.revision & 0xFF,
            (unsigned)hits.size(), hits.size() == 1 ? L"" : L"es", dxgiChg ? L"updated" : L"unchanged");
        if (!detail.empty()) detail += L" | "; detail += b;
    }
    return failN == 0 && okN > 0;
}
static bool VerifyGpu(const std::vector<GpuTgt>& tgts, std::wstring& detail) {
    detail = L"GPU Adapter ID : ";
    if (tgts.empty()) { detail += L"no recorded GPU targets"; return false; }
    std::vector<GpuAdapter> gs; EnumGpuAdapters(gs); bool all = true;
    for (size_t i = 0; i < tgts.size(); i++) {
        auto& t = tgts[i]; bool ok = false;
        for (auto& gpu : gs) {
            if (gpu.software || gpu.kmt.vendor != t.vendor || gpu.kmt.device != t.device) continue;
            GpuTuple k{}; uint8_t g[16]; bool gok = false; LUID luid; memcpy(&luid, gpu.luid, 8);
            if (GpuKmtForLuid(luid, k, g, gok) && k.bus == t.bus && k.vendor == t.vendor && k.device == t.device &&
                k.subVendor == t.nSubVendor && k.subSystem == t.nSubSystem && (k.revision & 0xFF) == (t.nRevision & 0xFF)) { ok = true; break; }
        }
        if (!ok) all = false;
        if (i) detail += L" | ";
        wchar_t b[360]; swprintf(b, 360, L"%ls: expected SUBSYS_%04X%04X&REV_%02X %ls", t.name.c_str(), t.nSubVendor, t.nSubSystem, t.nRevision & 0xFF, ok ? L"(spoofed)" : L"(not spoofed)");
        detail += b;
    }
    return all;
}
// Diagnostic: validates physical scan + alias write/restore on a marker placed in this process's memory.
static int RunPhysTestCli() {
    std::wstring res; KernelCompat kc = CheckKernelCompat(); KernelLayer kl; bool up = kc.ok && kl.Load();
    auto emit = [&]() { std::string s = W2U(res + L"\r\n"); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0; if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr); };
    if (!up) { res = L"PHYSTEST load_failed ok=" + std::to_wstring(kc.ok ? 1 : 0) + L" code=" + std::to_wstring(kl.lastCode); emit(); return 1; }
    uint8_t* buf = (uint8_t*)VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { kl.Unload(); res = L"PHYSTEST alloc_failed"; emit(); return 1; }
    std::vector<uint8_t> pat(24), npat(24); RandFill(pat.data(), 24); npat = pat;
    npat[0] ^= 0x5A; npat[8] ^= 0xA5; npat[16] ^= 0x3C;
    memcpy(buf + 0x800, pat.data(), 24);
    std::vector<PhysHit> hits; std::wstring why;
    bool ok = ScanPhysForPattern(kl.dev, pat, hits, why);
    bool changed = false, restored = false;
    if (ok) {
        for (auto& h : hits) PhysWriteAlias(kl.dev, h.phys, npat.data(), 24);
        changed = memcmp(buf + 0x800, npat.data(), 24) == 0;
        for (auto& h : hits) PhysWriteAlias(kl.dev, h.phys, h.orig.data(), 24);
        restored = memcmp(buf + 0x800, pat.data(), 24) == 0;
    }
    res = L"PHYSTEST scan_ok=" + std::to_wstring(ok ? 1 : 0) + L" hits=" + std::to_wstring(hits.size()) + L" changed=" + std::to_wstring(changed ? 1 : 0) + L" restored=" + std::to_wstring(restored ? 1 : 0) + L" why=" + why;
    kl.Unload(); VirtualFree(buf, 0, MEM_RELEASE); emit();
    return (ok && changed && restored) ? 0 : 1;
}
