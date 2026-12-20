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


// Read-only diagnostic: spufme.exe --gpucount
// Counts physical matches for each hardware adapter's 24-byte device-ID tuple without writing anything.
static int RunGpuCountCli() {
    std::wstring res;
    KernelCompat kc = CheckKernelCompat();
    KernelLayer kl; bool up = kc.ok && kl.Load();
    if (!up) res = L"GPUCOUNT kernel layer unavailable code=" + std::to_wstring(kc.ok ? kl.lastCode : 0xE100) + L"\n";
    else {
        if (!kl.ResolveBase(kc.prof)) res = L"GPUCOUNT kernel base unresolved\n";
        else {
            std::vector<GpuAdapter> gs; EnumGpuAdapters(gs);
            if (gs.empty()) res = L"GPUCOUNT no adapters\n";
            for (auto& g : gs) {
                if (g.software) continue;
                if (!g.kmtOk) { res += L"GPUCOUNT " + g.name + L": device ID query failed\n"; continue; }
                uint32_t oa[6] = { g.kmt.bus, g.kmt.vendor, g.kmt.device, g.kmt.subVendor, g.kmt.subSystem, g.kmt.revision };
                std::vector<uint8_t> pat(24); memcpy(pat.data(), oa, 24);
                std::vector<uint64_t> addrs; std::wstring why;
                bool ok = kl.ScanPhys(pat, addrs, 20000, why);
                wchar_t b[800];
                swprintf(b, 800, L"GPUCOUNT %ls: bus=%u VEN_%04X&DEV_%04X SUBSYS_%04X%04X&REV_%02X ok=%d matches=%u why=%ls\n",
                    g.name.c_str(), g.kmt.bus, g.kmt.vendor, g.kmt.device, g.kmt.subVendor, g.kmt.subSystem, g.kmt.revision & 0xFF,
                    ok ? 1 : 0, (unsigned)addrs.size(), why.c_str());
                res += b;
            }
        }
        kl.Unload();
    }
    std::string s = W2U(res);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
    return 0;
}

// ---------------- physical memory scan + write (Phase 2, data-only GPU patch) ----------------
// Note: "orig" is stored XOR-obfuscated so our own in-memory backup copies never match the scan pattern
// (and therefore are never patched). Use PhysUnxor() before writing them back.
struct PhysHit { uint64_t phys = 0; std::vector<uint8_t> orig; };
static std::vector<uint8_t> PhysXor(const std::vector<uint8_t>& v, uint8_t k = 0xA5) {
    std::vector<uint8_t> o(v.size()); for (size_t i = 0; i < v.size(); i++) o[i] = (uint8_t)(v[i] ^ (uint8_t)(k + i * 7)); return o;
}
static bool PhysWriteAlias(KernelLayer& kl, uint64_t phys, const uint8_t* data, uint32_t len) {
    return kl.PhysWriteVerify(phys, data, len);
}
static bool ScanPhysForPattern(KernelLayer& kl, const std::vector<uint8_t>& pat, std::vector<PhysHit>& hits, std::wstring& why, size_t maxHits = 4096) {
    hits.clear(); why.clear();
    if (pat.size() != 24) { why = L"bad pattern"; return false; }
    std::vector<uint8_t> patX = PhysXor(pat);
    std::vector<uint64_t> addrs;
    if (!kl.ScanPhys(pat, addrs, maxHits, why)) return false;
    for (uint64_t a : addrs) { PhysHit h; h.phys = a; h.orig = patX; hits.push_back(h); }
    return !hits.empty();
}
static void RestorePhysHits(KernelLayer& kl, const std::vector<PhysHit>& hits) {
    for (auto& h : hits) { std::vector<uint8_t> o = PhysXor(h.orig); PhysWriteAlias(kl, h.phys, o.data(), (uint32_t)o.size()); }
}
// Returns true when every detected hardware GPU was successfully patched and verified.
static bool DoGpuApply(KernelLayer& kl, std::vector<GpuTgt>& out, int& okN, int& failN, int& naN, std::wstring& detail, std::wstring& whyOut,
                       const std::vector<GpuTgt>* known = nullptr) {
    out.clear(); detail.clear(); whyOut.clear();
    std::vector<GpuAdapter> gs; EnumGpuAdapters(gs);
    std::vector<GpuAdapter> tg; for (auto& g : gs) if (!g.software) tg.push_back(g);
    if (tg.empty()) { naN = 1; detail = L"no hardware GPU adapter detected (software renderer only)"; return true; }
    for (auto& g : tg) {
        if (!g.kmtOk) { failN++; whyOut += L" " + g.name + L": device ID query failed"; continue; }
        GpuTuple o = g.kmt, n = o;
        const GpuTgt* reuse = nullptr; bool already = false;
        if (known) for (auto& k : *known) {
            if (k.vendor != o.vendor || k.device != o.device) continue;
            if (o.subVendor == k.nSubVendor && o.subSystem == k.nSubSystem && (o.revision & 0xFF) == (k.nRevision & 0xFF)) { reuse = &k; already = true; break; }  // same-session re-Apply
            if (o.subVendor == k.subVendor && o.subSystem == k.subSystem && (o.revision & 0xFF) == (k.revision & 0xFF)) { reuse = &k; break; }                    // persisted target
        }
        if (already && reuse) {   // tuple already carries the spoofed values in this session
            okN++; GpuTgt t = *reuse; t.name = g.name; t.hits = 0; out.push_back(t);
            wchar_t b[420]; swprintf(b, 420, L"%ls: SUBSYS_%04X%04X&REV_%02X already applied", g.name.c_str(), reuse->nSubVendor, reuse->nSubSystem, reuse->nRevision & 0xFF);
            if (!detail.empty()) detail += L" | "; detail += b;
            continue;
        }
        if (reuse) { n.subVendor = reuse->nSubVendor; n.subSystem = reuse->nSubSystem; n.revision = reuse->nRevision; }
        else {
            static const uint32_t partners[] = { 0x1043, 0x1458, 0x1462, 0x19DA, 0x3842, 0x1569, 0x1B4C, 0x1DA2, 0x148C, 0x1682 };
            uint8_t rb[8]; RandFill(rb, 8);
            n.subVendor = partners[rb[0] % 10]; if (n.subVendor == o.subVendor) n.subVendor = partners[(rb[0] + 3) % 10]; if (n.subVendor == o.subVendor) n.subVendor = 0x1458;
            n.subSystem = ((uint32_t)rb[1] << 8 | rb[2]) & 0xFFFF;
            if (n.subSystem == 0 || n.subSystem == o.subSystem) n.subSystem = (n.subSystem ^ 0x5A5A) & 0xFFFF; if (n.subSystem == 0) n.subSystem = 0x2C71;
            n.revision = (uint32_t)(rb[3] % 200) + 0x20; if ((n.revision & 0xFF) == (o.revision & 0xFF)) n.revision = (n.revision + 0x11) & 0xFF;
        }
        // The write below also converts copies of the original tuple that live in our own stack/heap
        // (o, oa, g.kmt, known entries). Keep the originals in obfuscated scalars so the persisted record
        // and the detail line still carry the real original values.
        const uint32_t XK = 0xA5C35A3Cu;
        uint32_t xb = o.bus ^ XK, xv = o.vendor ^ XK, xd = o.device ^ XK, xsv = o.subVendor ^ XK, xss = o.subSystem ^ XK, xr = o.revision ^ XK;
        std::vector<uint8_t> pat(24), npat(24);
        uint32_t oa[6] = { o.bus, o.vendor, o.device, o.subVendor, o.subSystem, o.revision };
        uint32_t na[6] = { n.bus, n.vendor, n.device, n.subVendor, n.subSystem, n.revision };
        memcpy(pat.data(), oa, 24); memcpy(npat.data(), na, 24);
        std::vector<PhysHit> hits; std::wstring why;
        if (!ScanPhysForPattern(kl, pat, hits, why)) { failN++; whyOut += L" " + g.name + L": " + why; continue; }
        bool wok = true; for (auto& h : hits) if (!PhysWriteAlias(kl, h.phys, npat.data(), 24)) { wok = false; break; }
        if (!wok) { RestorePhysHits(kl, hits); failN++; whyOut += L" " + g.name + L": physical write failed"; continue; }
        GpuTuple v{}; uint8_t vg[16]; bool vgOk = false; LUID luid; memcpy(&luid, g.luid, 8);
        bool vok = GpuKmtForLuid(luid, v, vg, vgOk) && v.bus == n.bus && v.vendor == n.vendor && v.device == n.device &&
                   v.subVendor == n.subVendor && v.subSystem == n.subSystem && (v.revision & 0xFF) == (n.revision & 0xFF);
        bool dxgiChg = false;
        { std::vector<GpuAdapter> now; EnumGpuAdapters(now); for (auto& a : now) if (a.index == g.index) { uint32_t expSub = ((n.subSystem & 0xFFFF) << 16) | (n.subVendor & 0xFFFF); dxgiChg = (a.subsys == expSub && (a.revision & 0xFFFF) == (n.revision & 0xFFFF)); } }
        if (!vok) { RestorePhysHits(kl, hits); failN++; whyOut += L" " + g.name + L": readback mismatch (restored)"; continue; }
        o.bus = xb ^ XK; o.vendor = xv ^ XK; o.device = xd ^ XK; o.subVendor = xsv ^ XK; o.subSystem = xss ^ XK; o.revision = xr ^ XK;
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
    std::vector<uint8_t> patX = PhysXor(pat);
    memcpy(buf + 0x800, pat.data(), 24);
    std::vector<PhysHit> hits; std::wstring why;
    bool ok = ScanPhysForPattern(kl, pat, hits, why);
    bool changed = false, restored = false;
    if (ok) {
        for (auto& h : hits) PhysWriteAlias(kl, h.phys, npat.data(), 24);
        changed = memcmp(buf + 0x800, npat.data(), 24) == 0;
        RestorePhysHits(kl, hits);
        std::vector<uint8_t> orig = PhysXor(patX);
        restored = memcmp(buf + 0x800, orig.data(), 24) == 0;
    }
    res = L"PHYSTEST scan_ok=" + std::to_wstring(ok ? 1 : 0) + L" hits=" + std::to_wstring(hits.size()) + L" changed=" + std::to_wstring(changed ? 1 : 0) + L" restored=" + std::to_wstring(restored ? 1 : 0) + L" why=" + why;
    kl.Unload(); VirtualFree(buf, 0, MEM_RELEASE); emit();
    return (ok && changed && restored) ? 0 : 1;
}
