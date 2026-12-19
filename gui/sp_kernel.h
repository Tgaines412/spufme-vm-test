// sp_kernel.h — kernel layer (embedded encrypted payload, random service name, kread/kwrite,
// KASLR resolution, module walk, physical map, disk serial patch). No user-facing names here.
#pragma once
#include "sp_common.h"
#include <winver.h>

// ---------------- kernel build gate ----------------
// Kernel offsets are only valid for the exact kernel/storage driver builds listed in kKernelProfiles.
// The check runs in user mode BEFORE the helper is loaded, so an unknown Windows build can never
// reach a pointer chase with stale offsets.
struct KernelProfile {
    const wchar_t* ntVer; const wchar_t* mssVer; const wchar_t* spVer; const wchar_t* cpVer;
    uint64_t rvaKiSystemCall64, rvaKiSystemCall64Shadow;
    uint64_t rvaWmipPhys, rvaWmipLen, rvaWmipVer;
    uint64_t rvaPsLoadedModuleList;
    uint32_t mssObj0, mssObj1;
    uint32_t fdoLowerPdo, unitSerialLen, unitSerialBuf, unitTag;
    // storage pass-through hooks (storport / classpnp), 0 = not available for this build
    uint64_t rvaSpAtaPt, rvaSpAtaMarshal, rvaSpScsiPt, rvaSpScsiMarshal, rvaSpScsiMarshalCl, rvaSpNvmeUnitComp, rvaSpNvmeAdpComp, rvaCpScsiPt;
};
static const KernelProfile kKernelProfiles[] = {
    // Windows 11 24H2 / Server 2025, ntoskrnl 10.0.26100.34029 (tested profile)
    { L"10.0.26100.34029", L"10.0.26100.1", L"10.0.26100.34029", L"10.0.26100.33822",
      0x6B8C40ULL, 0xBB3200ULL, 0xFD70E8ULL, 0xFD7038ULL, 0xFD7064ULL, 0xEF5230ULL,
      0x8480u, 0x84C0u, 0x200u, 0x78u, 0x80u, 0x554E4954u,
      0x4D658ULL, 0x33A34ULL, 0x1BDBBCULL, 0x32B88ULL, 0x32A40ULL, 0x116A30ULL, 0xDA9B0ULL, 0x17BB8ULL },
    // Windows 10 22H2 (19045.6456), ntoskrnl 10.0.19041.6456
    { L"10.0.19041.6456", L"10.0.19041.1", L"10.0.19041.6456", L"10.0.19041.5438",
      0x411000ULL, 0xA161C0ULL, 0xD2D100ULL, 0xD2D044ULL, 0xD2D068ULL, 0xC2A420ULL,
      0x7400u, 0x7440u, 0x200u, 0x70u, 0x78u, 1u,      // Win10 storport unit ext: ObjectType dword = 1 (observed)
      0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL },
};
struct KernelCompat { bool ok = false; bool diskOk = false; const KernelProfile* prof = nullptr; std::wstring ntVer, storportVer, mssVer, classpnpVer; };
static std::wstring FileVersionOf(const std::wstring& path) {
    DWORD dummy = 0; DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!sz) return L"";
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";
    VS_FIXEDFILEINFO* fi = nullptr; UINT n = 0;
    if (!VerQueryValueW(buf.data(), L"\\", (void**)&fi, &n) || !fi) return L"";
    wchar_t s[64];
    swprintf(s, 64, L"%u.%u.%u.%u", HIWORD(fi->dwFileVersionMS), LOWORD(fi->dwFileVersionMS), HIWORD(fi->dwFileVersionLS), LOWORD(fi->dwFileVersionLS));
    return s;
}
#include "sp_resolve.h"
static KernelCompat CheckKernelCompat() {
    KernelCompat k;
    wchar_t wd[MAX_PATH] = L""; UINT n = GetSystemWindowsDirectoryW(wd, MAX_PATH);
    std::wstring base = n ? std::wstring(wd, n) : L"C:\\Windows";
    k.ntVer = FileVersionOf(base + L"\\System32\\ntoskrnl.exe");
    k.storportVer = FileVersionOf(base + L"\\System32\\drivers\\storport.sys");
    k.mssVer = FileVersionOf(base + L"\\System32\\drivers\\mssmbios.sys");
    k.classpnpVer = FileVersionOf(base + L"\\System32\\drivers\\classpnp.sys");
    bool force = false;
    { wchar_t v[8] = L""; if (GetEnvironmentVariableW(L"SPUFME_RESOLVE", v, 8) && v[0] == L'1') force = true; }
    if (!force) {
        for (const auto& p : kKernelProfiles) {
            if (k.ntVer == p.ntVer && k.mssVer == p.mssVer) {
                k.ok = true; k.prof = &p;
                k.diskOk = (k.storportVer == p.spVer && k.classpnpVer == p.cpVer);
                break;
            }
        }
    } else Trace(L"resolve: forced dynamic");
    if (!k.prof && !k.ntVer.empty()) {
        static KernelProfile dyn; static std::wstring sNt, sMss, sSp, sCp, dynKey;
        if (dynKey.empty() || dynKey != k.ntVer) {
            std::wstring log;
            KernelProfile tmp{};
            bool ok = ResolveDynamicProfile(k, L"C:\\ProgramData\\Spufme\\cache", tmp, log);
            Trace(L"resolve dynamic: %ls", log.c_str());
            if (ok) {
                sNt = k.ntVer; sMss = k.mssVer; sSp = k.storportVer; sCp = k.classpnpVer;
                tmp.ntVer = sNt.c_str(); tmp.mssVer = sMss.c_str(); tmp.spVer = sSp.c_str(); tmp.cpVer = sCp.c_str();
                dyn = tmp; dynKey = k.ntVer;
                Trace(L"resolve hooks: ata=0x%llX ataMarshal=0x%llX scsi=0x%llX scsiMarshal=0x%llX scsiMarshalCl=0x%llX nvmeUnit=0x%llX nvmeAdp=0x%llX",
                (unsigned long long)dyn.rvaSpAtaPt, (unsigned long long)dyn.rvaSpAtaMarshal, (unsigned long long)dyn.rvaSpScsiPt,
                (unsigned long long)dyn.rvaSpScsiMarshal, (unsigned long long)dyn.rvaSpScsiMarshalCl, (unsigned long long)dyn.rvaSpNvmeUnitComp, (unsigned long long)dyn.rvaSpNvmeAdpComp);
            Trace(L"resolve offsets: ki=0x%llX shadow=0x%llX phys=0x%llX len=0x%llX ver=0x%llX mod=0x%llX mss=0x%X/0x%X fdo=0x%X serLen=0x%X serBuf=0x%X",
                    (unsigned long long)dyn.rvaKiSystemCall64, (unsigned long long)dyn.rvaKiSystemCall64Shadow, (unsigned long long)dyn.rvaWmipPhys,
                    (unsigned long long)dyn.rvaWmipLen, (unsigned long long)dyn.rvaWmipVer, (unsigned long long)dyn.rvaPsLoadedModuleList,
                    dyn.mssObj0, dyn.mssObj1, dyn.fdoLowerPdo, dyn.unitSerialLen, dyn.unitSerialBuf);
            }
        }
        if (!dynKey.empty() && dynKey == k.ntVer) { k.ok = true; k.prof = &dyn; k.diskOk = true; }
    }
    return k;
}

#pragma pack(push, 8)
struct MsrPacket { uint32_t op; uint32_t msr; uint64_t value; };
struct MapPacket { uint32_t iftype; uint32_t bus; uint64_t addr; uint32_t space; uint32_t length; };
struct CopyPacket { uint64_t dst; uint64_t src; uint32_t size; uint32_t pad; };
#pragma pack(pop)

static bool IsKernelVa(uint64_t va) { return (va >> 48) == 0xFFFF && va != 0xFFFFFFFFFFFFFFFFULL; }
static bool IsPoolVa(uint64_t va) { return va >= 0xFFFF800000000000ULL && va < 0xFFFFF00000000000ULL; }

static bool KRead(HANDLE dev, uint64_t va, void* dst, uint32_t size) {
    CopyPacket in{}; in.dst = (uint64_t)(uintptr_t)dst; in.src = va; in.size = size;
    uint8_t out[24]; DWORD ret = 0; SetLastError(0);
    return DeviceIoControl(dev, 0xC3502808, &in, sizeof(in), out, sizeof(out), &ret, nullptr) != 0;
}
static bool KWrite(HANDLE dev, uint64_t va, const void* src, uint32_t size) {
    CopyPacket in{}; in.dst = va; in.src = (uint64_t)(uintptr_t)src; in.size = size;
    uint8_t out[24]; DWORD ret = 0; SetLastError(0);
    return DeviceIoControl(dev, 0xC3502808, &in, sizeof(in), out, sizeof(out), &ret, nullptr) != 0;
}
static bool KRead64(HANDLE dev, uint64_t va, uint64_t& v) { v = 0; if (!IsKernelVa(va)) return false; return KRead(dev, va, &v, 8); }
static bool KRead32(HANDLE dev, uint64_t va, uint32_t& v) { v = 0; if (!IsKernelVa(va)) return false; return KRead(dev, va, &v, 4); }
static uint64_t ReadMsr(HANDLE dev, uint32_t msr) {
    MsrPacket in{}; in.op = 1; in.msr = msr; uint8_t out[16] = {}; DWORD ret = 0;
    if (!DeviceIoControl(dev, 0xC3502580, &in, 16, out, 16, &ret, nullptr)) return 0;
    uint64_t v = 0; memcpy(&v, out + 8, 8); return v;
}
static uint64_t MapPhys(HANDLE dev, uint64_t phys, uint32_t len, DWORD& errOut) {
    MapPacket in{}; in.iftype = 0; in.bus = 0; in.addr = phys; in.space = 0; in.length = len;
    uint8_t out[24] = {}; DWORD ret = 0; SetLastError(0);
    BOOL ok = DeviceIoControl(dev, 0xC3502004, &in, sizeof(in), out, sizeof(out), &ret, nullptr);
    errOut = ok ? 0 : GetLastError();
    uint64_t va = 0; if (ok) memcpy(&va, out, 8);
    return ok ? va : 0;
}
static bool UnmapPhys(HANDLE dev, uint64_t va) {
    uint8_t out[8]; DWORD ret = 0;
    return DeviceIoControl(dev, 0xC3502008, &va, 8, out, 8, &ret, nullptr) != 0;
}
static bool KGetPhysLow(HANDLE dev, uint64_t va, uint32_t& paLo) {
    struct { uint64_t va; } in{ va }; uint32_t out = 0; DWORD ret = 0;
    if (!DeviceIoControl(dev, 0xC350280C, &in, sizeof(in), &out, sizeof(out), &ret, nullptr)) return false;
    if (out == 0) return false; paLo = out; return true;
}
// physical read/write through the MapPhys alias (handles page crossings)
static bool KPhysRead(HANDLE dev, uint64_t pa, void* out, uint32_t len) {
    uint8_t* o = (uint8_t*)out; uint32_t done = 0;
    while (done < len) {
        uint64_t cur = pa + done; uint64_t pg = cur & ~0xFFFULL; uint32_t off = (uint32_t)(cur & 0xFFF);
        uint32_t take = 0x1000 - off; if (take > len - done) take = len - done;
        DWORD me = 0; uint64_t mv = MapPhys(dev, pg, 0x1000, me); if (!mv) return false;
        memcpy(o + done, (const void*)(uintptr_t)(mv + off), take);
        UnmapPhys(dev, mv); done += take;
    }
    return true;
}
static bool KPhysWrite(HANDLE dev, uint64_t pa, const void* data, uint32_t len) {
    const uint8_t* d = (const uint8_t*)data; uint32_t done = 0;
    while (done < len) {
        uint64_t cur = pa + done; uint64_t pg = cur & ~0xFFFULL; uint32_t off = (uint32_t)(cur & 0xFFF);
        uint32_t take = 0x1000 - off; if (take > len - done) take = len - done;
        DWORD me = 0; uint64_t mv = MapPhys(dev, pg, 0x1000, me); if (!mv) return false;
        memcpy((void*)(uintptr_t)(mv + off), d + done, take);
        UnmapPhys(dev, mv); done += take;
    }
    return true;
}
static bool KPhysWriteVerify(HANDLE dev, uint64_t pa, const void* data, uint32_t len) {
    if (!KPhysWrite(dev, pa, data, len)) return false;
    std::vector<uint8_t> back(len); if (!KPhysRead(dev, pa, back.data(), len)) return false;
    return memcmp(back.data(), data, len) == 0;
}
// VA -> PA using the driver's MmGetPhysicalAddress low-32 result, validated against KRead bytes at the PAGE START
// (unique code/data bytes; comparing only the target offset is unreliable for zero-filled tail caves) plus the target bytes.
static bool KVirtToPhys(HANDLE dev, uint64_t va, uint64_t& paOut) {
    uint32_t lo = 0; if (!KGetPhysLow(dev, va, lo)) return false;
    uint64_t pageVa = va & ~0xFFFULL; uint32_t pageOff = (uint32_t)(va & 0xFFF);
    uint8_t wantHead[48] = {}; if (!KRead(dev, pageVa, wantHead, sizeof(wantHead))) return false;
    uint8_t wantOff[16] = {}; if (!KRead(dev, va, wantOff, sizeof(wantOff))) return false;
    unsigned long long kb = 0; uint64_t maxHi = 1;
    if (!GetPhysicallyInstalledSystemMemory(&kb) || kb < 262144ULL) kb = 8ULL * 1024 * 1024;
    maxHi = ((uint64_t)kb * 1024ULL + (4ULL << 30) - 1) >> 32; if (maxHi > 16) maxHi = 16;
    for (uint64_t hi = 0; hi <= maxHi; hi++) {
        uint64_t cand = (hi << 32) | lo; uint64_t pg = cand & ~0xFFFULL;
        DWORD me = 0; uint64_t mv = MapPhys(dev, pg, 0x1000, me); if (!mv) continue;
        bool eq = memcmp((const void*)(uintptr_t)mv, wantHead, sizeof(wantHead)) == 0 &&
                  memcmp((const void*)(uintptr_t)(mv + pageOff), wantOff, sizeof(wantOff)) == 0;
        UnmapPhys(dev, mv);
        if (eq) { paOut = cand; return true; }
    }
    return false;
}
struct ModInfo { std::wstring name; uint64_t base = 0; uint32_t size = 0; };
static std::vector<ModInfo> WalkModules(HANDLE dev, uint64_t kbase, uint64_t rvaList) {
    std::vector<ModInfo> mods; uint64_t head = kbase + rvaList, flink = 0;
    if (!KRead64(dev, head, flink)) return mods;
    uint64_t cur = flink;
    for (int i = 0; i < 1024 && cur && cur != head && IsKernelVa(cur); i++) {
        uint8_t ent[0x70];
        if (!KRead(dev, cur, ent, sizeof(ent))) break;
        uint64_t next = *(uint64_t*)(ent + 0x00), dllBase = *(uint64_t*)(ent + 0x30);
        uint32_t sz = *(uint32_t*)(ent + 0x40);
        uint16_t nl = *(uint16_t*)(ent + 0x58); uint64_t nb = *(uint64_t*)(ent + 0x60);
        std::wstring name;
        if (nl > 0 && nl <= 128 && IsKernelVa(nb)) { wchar_t wb[66] = {}; if (KRead(dev, nb, wb, nl)) name.assign(wb, nl / 2); }
        ModInfo m; m.name = name; m.base = dllBase; m.size = sz; mods.push_back(m);
        cur = next;
    }
    return mods;
}

// device path built at runtime (never stored as plain text)
static std::wstring DevicePath() {
    static const uint8_t e[8] = { 0x06, 0x06, 0x74, 0x06, 0x1F, 0x0E, 0x13, 0x15 };
    wchar_t w[9]; for (int i = 0; i < 8; i++) w[i] = (wchar_t)(e[i] ^ 0x5A); w[8] = 0;
    return std::wstring(w, 8);
}

// Embedded payload: RCDATA 101 = [shareA 32][shareB 32][salt 32][len u32][ciphertext].
// Key is reconstructed at runtime: R = shareA ^ shareB ^ SHA256(tag1||salt); stream = SHA256-CTR(SHA256(R||salt||tag2)).
static bool LoadPayload(std::vector<uint8_t>& out) {
    HRSRC rs = FindResourceW(nullptr, MAKEINTRESOURCEW(101), RT_RCDATA);
    if (!rs) return false;
    DWORD sz = SizeofResource(nullptr, rs); HGLOBAL hg = LoadResource(nullptr, rs);
    if (!hg || sz < 104) return false;
    const uint8_t* p = (const uint8_t*)LockResource(hg); if (!p) return false;
    const uint8_t* shA = p; const uint8_t* shB = p + 32; const uint8_t* salt = p + 64;
    uint32_t n = 0; memcpy(&n, p + 96, 4);
    if ((uint64_t)100 + n > sz || n < 0x100) return false;
    const uint8_t* ct = p + 100;
    static const char kTag1[] = "SpufmeRuntime-v1";
    static const char kTag2[] = "spufme-blob-v1";
    std::vector<uint8_t> buf(kTag1, kTag1 + sizeof(kTag1) - 1);
    buf.insert(buf.end(), salt, salt + 32);
    uint8_t m[32]; if (!Sha256(buf.data(), buf.size(), m)) return false;
    uint8_t R[32]; for (int i = 0; i < 32; i++) R[i] = shA[i] ^ shB[i] ^ m[i];
    std::vector<uint8_t> kbuf(R, R + 32); kbuf.insert(kbuf.end(), salt, salt + 32);
    kbuf.insert(kbuf.end(), kTag2, kTag2 + sizeof(kTag2) - 1);
    uint8_t RK[32]; if (!Sha256(kbuf.data(), kbuf.size(), RK)) return false;
    out.resize(n);
    uint8_t blk[36]; memcpy(blk, RK, 32);
    for (uint32_t off = 0, ctr = 0; off < n; ctr++) {
        memcpy(blk + 32, &ctr, 4); uint8_t ks[32]; if (!Sha256(blk, 36, ks)) return false;
        for (uint32_t i = 0; i < 32 && off < n; i++, off++) out[off] = ct[off] ^ ks[i];
    }
    SecureZeroMemory(R, 32); SecureZeroMemory(RK, 32); SecureZeroMemory(m, 32);
    SecureZeroMemory(buf.data(), buf.size()); SecureZeroMemory(kbuf.data(), kbuf.size()); SecureZeroMemory(blk, sizeof(blk));
    return out.size() >= 2 && out[0] == 'M' && out[1] == 'Z';
}

// ---------------- kernel layer lifecycle ----------------
struct KernelLayer {
    std::wstring svcName, tmpPath;
    HANDLE dev = INVALID_HANDLE_VALUE;
    uint64_t ntBase = 0;
    uint32_t lastCode = 0;

    bool Load() {
        lastCode = 0;
        Trace(L"driver: load begin");
        std::vector<uint8_t> img;
        if (!LoadPayload(img)) { lastCode = 0xE001; Trace(L"driver: payload decrypt failed"); return false; }
        wchar_t tb[MAX_PATH]; DWORD tn = GetTempPathW(MAX_PATH, tb);
        if (!tn) { SecureZeroMemory(img.data(), img.size()); lastCode = 0xE002; return false; }
        std::wstring rnd = RandHexW(12, false);
        tmpPath = std::wstring(tb) + L"s" + rnd + L".tmp";
        svcName = L"Spufme" + RandNameSuffix(8);
        HANDLE f = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) { SecureZeroMemory(img.data(), img.size()); lastCode = 0xE003; return false; }
        DWORD wr = 0; BOOL wok = WriteFile(f, img.data(), (DWORD)img.size(), &wr, nullptr) && wr == img.size();
        FlushFileBuffers(f); CloseHandle(f);
        SecureZeroMemory(img.data(), img.size());
        if (!wok) { DeleteFileW(tmpPath.c_str()); tmpPath.clear(); lastCode = 0xE004; Trace(L"driver: temp write failed"); return false; }
        Trace(L"driver: temp image written (%u bytes)", (unsigned)wr);
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
        if (!scm) { lastCode = GetLastError(); DeleteFileW(tmpPath.c_str()); tmpPath.clear(); svcName.clear(); return false; }
        SC_HANDLE h = CreateServiceW(scm, svcName.c_str(), svcName.c_str(), SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                     SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, tmpPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!h) {
            lastCode = GetLastError(); Trace(L"driver: create service failed err=%lu", (unsigned long)lastCode); CloseServiceHandle(scm);
            DeleteFileW(tmpPath.c_str()); tmpPath.clear(); svcName.clear();
            return false;
        }
        Trace(L"driver: service created; starting");
        BOOL sok = StartServiceW(h, 0, nullptr); DWORD se = sok ? 0 : GetLastError();
        Trace(L"driver: start ok=%d err=%lu", sok ? 1 : 0, (unsigned long)se);
        CloseServiceHandle(h);
        if (!sok && se != ERROR_SERVICE_ALREADY_RUNNING) {
            lastCode = se; CloseServiceHandle(scm);
            Unload();
            return false;
        }
        // the loader has read the image: remove the temporary file right away
        for (int i = 0; i < 40; i++) { if (DeleteFileW(tmpPath.c_str())) break; Sleep(25); }
        CloseServiceHandle(scm);
        dev = CreateFileW(DevicePath().c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (dev == INVALID_HANDLE_VALUE) { lastCode = GetLastError(); Trace(L"driver: device open failed err=%lu", (unsigned long)lastCode); Unload(); return false; }
        Trace(L"driver: device open ok");
        return true;
    }

    void Unload() {
        Trace(L"driver: unload begin");
        if (dev != INVALID_HANDLE_VALUE) { CloseHandle(dev); dev = INVALID_HANDLE_VALUE; }
        Trace(L"driver: device handle closed");
        if (!svcName.empty()) {
            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
            if (scm) {
                SC_HANDLE h = OpenServiceW(scm, svcName.c_str(), SERVICE_ALL_ACCESS);
                if (h) {
                    SERVICE_STATUS st{};
                    ControlService(h, SERVICE_CONTROL_STOP, &st);
                    Trace(L"driver: stop requested");
                    bool stopped = false;
                    for (int i = 0; i < 160; i++) {
                        SERVICE_STATUS_PROCESS ssp{}; DWORD need = 0;
                        if (!QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &need)) break;
                        if (ssp.dwCurrentState == SERVICE_STOPPED) { stopped = true; break; }
                        if (i == 60) ControlService(h, SERVICE_CONTROL_STOP, &st);
                        Sleep(50);
                    }
                    Trace(L"driver: stop wait done stopped=%d", stopped ? 1 : 0);
                    DeleteService(h);
                    Trace(L"driver: service deleted");
                    CloseServiceHandle(h);
                }
                CloseServiceHandle(scm);
            }
            std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + svcName;
            for (int i = 0; i < 60; i++) {
                if (!RegKeyExists(key.c_str())) break;
                if (i == 25) RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.c_str());
                Sleep(50);
            }
        }
        if (!tmpPath.empty()) {
            for (int i = 0; i < 20; i++) { if (DeleteFileW(tmpPath.c_str())) break; Sleep(25); }
            if (GetFileAttributesW(tmpPath.c_str()) != INVALID_FILE_ATTRIBUTES) MoveFileExW(tmpPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        Trace(L"driver: unload end");
        svcName.clear(); tmpPath.clear(); ntBase = 0;
    }

    // Resolve kernel base via LSTAR -> KiSystemCall64 (or its KVA-shadow twin); the candidate base
    // must be 2 MB aligned and unique, otherwise no kernel memory is touched at all.
    bool ResolveBase(const KernelProfile* kp) {
        if (dev == INVALID_HANDLE_VALUE || !kp) return false;
        uint64_t lstar = ReadMsr(dev, 0xC0000082);
        if (lstar < 0xFFFF800000000000ULL) return false;
        uint64_t cands[2]; int nc = 0;
        uint64_t c1 = lstar - kp->rvaKiSystemCall64;
        if ((c1 & 0x1FFFFFULL) == 0) cands[nc++] = c1;
        uint64_t c2 = lstar - kp->rvaKiSystemCall64Shadow;
        if ((c2 & 0x1FFFFFULL) == 0 && (nc == 0 || c2 != cands[0])) cands[nc++] = c2;
        if (nc != 1) return false;
        uint64_t kbase = cands[0];
        uint8_t hdr[64] = {};
        if (!KRead(dev, kbase, hdr, sizeof(hdr)) || *(uint16_t*)hdr != 0x5A4D) return false;
        ntBase = kbase; return true;
    }
};

// ---------------- disk serial (verified path: LUN extension Identity.SerialNumber buffer) ----------------
#ifndef SystemExtendedHandleInformation
#define SystemExtendedHandleInformation 64
#endif
struct HandleEntryEx {
    void* Object; ULONG_PTR UniqueProcessId; ULONG_PTR HandleValue; ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex; USHORT ObjectTypeIndex; ULONG HandleAttributes; ULONG Reserved;
};
typedef LONG (WINAPI* pNtQSI)(ULONG, PVOID, ULONG, PULONG);
static uint64_t FindFileObject(HANDLE h) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto q = (pNtQSI)GetProcAddress(nt, "NtQuerySystemInformation");
    if (!q) return 0;
    ULONG sz = 1 << 20; std::vector<uint8_t> buf;
    for (int tries = 0; tries < 8; tries++) {
        buf.resize(sz); ULONG need = 0;
        LONG st = q(SystemExtendedHandleInformation, buf.data(), sz, &need);
        if (st == 0) break;
        if ((ULONG)st == 0xC0000004) { sz = need ? need + 0x10000 : sz * 2; if (sz > (128u << 20)) return 0; continue; }
        return 0;
    }
    auto* hdr = (ULONG_PTR*)buf.data(); ULONG_PTR n = hdr[0];
    auto* e = (HandleEntryEx*)(buf.data() + 2 * sizeof(ULONG_PTR));
    ULONG_PTR mypid = (ULONG_PTR)GetCurrentProcessId(), hv = (ULONG_PTR)h;
    for (ULONG_PTR i = 0; i < n; i++) if (e[i].UniqueProcessId == mypid && e[i].HandleValue == hv) return (uint64_t)(uintptr_t)e[i].Object;
    return 0;
}
static bool SerialQuery(HANDLE h, std::string& out) {
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    BYTE buf[1024] = {}; DWORD ret = 0;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &ret, nullptr)) return false;
    if (ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return false;
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    if (!d->SerialNumberOffset || d->SerialNumberOffset >= ret) return false;
    out.assign((char*)buf + d->SerialNumberOffset);
    return true;
}
static std::string DiskSerialProp(HANDLE h) {
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    BYTE buf[1024] = {}; DWORD ret = 0;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &ret, nullptr)) return "";
    if (ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return "";
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    if (!d->SerialNumberOffset || d->SerialNumberOffset >= ret) return "";
    return std::string((char*)buf + d->SerialNumberOffset);
}
static std::string DiskSerialAt(int drive) {
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", drive);
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    std::string s = DiskSerialProp(h); CloseHandle(h); return s;
}
// _RAID_UNIT_EXTENSION.Identity (_STOR_IDENTITY at +0x70): SerialNumber _STRING at +0x78 (Length u16, MaxLength u16), Buffer ptr at +0x80.
static std::wstring HexU32(uint32_t v) { wchar_t b[16]; swprintf(b, 16, L"0x%08X", v); return b; }
static bool PatchUnitExtSerial(HANDLE dev, HANDLE h, uint64_t devObj, const std::string& orig, const KernelProfile* kp, std::string& spoofOut, std::wstring& why) {
    why.clear();
    if (!kp) { why = L"no profile"; return false; }
    uint8_t d[0x60];
    if (!KRead(dev, devObj, d, sizeof(d))) { why = L"devobj unreadable"; return false; }
    uint64_t ext = *(uint64_t*)(d + 0x40); if (!IsKernelVa(ext)) { why = L"no extension"; return false; }
    uint32_t tag = 0; if (!KRead32(dev, ext, tag)) { why = L"tag unreadable"; return false; }
    Trace(L"    unit ext=0x%llX tag=0x%08X", (unsigned long long)ext, tag);
    if (kp->unitTag != 0 && tag != kp->unitTag) { why = L"tag=" + HexU32(tag); return false; }   // only touch a known LUN extension object
    uint16_t slen = 0; uint64_t sbuf = 0;
    if (!KRead(dev, ext + kp->unitSerialLen, &slen, 2)) { why = L"len unreadable"; return false; }
    if (!KRead64(dev, ext + kp->unitSerialBuf, sbuf)) { why = L"bufptr unreadable"; return false; }
    Trace(L"    unit len=%u buf=0x%llX", (unsigned)slen, (unsigned long long)sbuf);
    if (slen == 0 || slen >= 0x200) { why = L"tag=ok len=" + std::to_wstring(slen); return false; }
    if (!IsPoolVa(sbuf)) { why = L"tag=ok len=" + std::to_wstring(slen) + L" bufptr not pool"; return false; }
    std::vector<uint8_t> sb(slen, 0);
    if (!KRead(dev, sbuf, sb.data(), slen)) { why = L"tag=ok len=" + std::to_wstring(slen) + L" buf unreadable"; return false; }
    std::string cur((const char*)sb.data(), slen);
    std::string curT = TrimSp(cur);
    std::string nCur = NormSerial(curT), nOrig = NormSerial(orig);
    if (nCur.empty() || (curT != orig && nCur != nOrig)) {
        why = L"tag=ok len=" + std::to_wstring(slen) + L" cur='" + U2W(curT) + L"' orig='" + U2W(orig) + L"'";
        return false;
    }
    // spoof in the same shape as the buffer text
    std::string sp = RandomizeLike(curT);
    if (sp == curT) sp = RandomizeLike(orig);
    std::string rep = sp; while (rep.size() < slen) rep.push_back(' ');
    if (rep.size() > slen) rep.resize(slen);
    if (!KWrite(dev, sbuf, rep.data(), slen)) { why = L"write failed"; return false; }
    std::string after;
    bool qok = SerialQuery(h, after);
    std::string aT = TrimSp(after);
    if (qok && (aT == sp || (!NormSerial(aT).empty() && NormSerial(aT) == NormSerial(sp)))) { spoofOut = sp; why = L"ok"; return true; }
    KWrite(dev, sbuf, cur.data(), slen);
    why = L"tag=ok len=" + std::to_wstring(slen) + L" requery='" + U2W(aT) + L"' wrote='" + U2W(sp) + L"'"; return false;
}
// ---------------- volume serial (VPB->SerialNumber, memory-resident; clears on restart) ----------------
// FILE_OBJECT: +0x08 DeviceObject, +0x10 Vpb.  VPB: +0x08 DeviceObject, +0x18 SerialNumber (ULONG).
static bool PatchVolumeSerial(HANDLE dev, wchar_t letter, uint32_t& origOut, uint32_t& spoofOut, std::wstring& why) {
    why.clear();
    wchar_t path[16]; swprintf(path, 16, L"\\\\.\\%c:", letter);
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"open failed"; return false; }
    uint64_t fobj = FindFileObject(h); if (!IsKernelVa(fobj)) { CloseHandle(h); why = L"no file object"; return false; }
    uint8_t fo[0x18]; if (!KRead(dev, fobj, fo, sizeof(fo))) { CloseHandle(h); why = L"file object unreadable"; return false; }
    uint64_t dobj = *(uint64_t*)(fo + 0x08), vpb = *(uint64_t*)(fo + 0x10);
    CloseHandle(h);
    if (!IsKernelVa(dobj)) { why = L"no device object"; return false; }
    // Some volume opens leave FILE_OBJECT.Vpb empty: walk DEVICE_OBJECT.Vpb then the attached-device stack.
    uint64_t d = dobj;
    for (int i = 0; i < 10 && !IsKernelVa(vpb); i++) {
        uint64_t v = 0; if (!KRead64(dev, d + 0x38, v)) break;
        if (IsKernelVa(v)) { vpb = v; break; }
        uint64_t att = 0; if (!KRead64(dev, d + 0x18, att) || !IsKernelVa(att)) break;
        d = att;
    }
    if (!IsKernelVa(vpb)) { why = L"no vpb"; return false; }
    uint32_t vh = 0; if (!KRead32(dev, vpb, vh)) { why = L"vpb unreadable"; return false; }
    uint32_t cur = 0; if (!KRead32(dev, vpb + 0x18, cur)) { why = L"vpb serial unreadable"; return false; }
    wchar_t root[8]; swprintf(root, 8, L"%c:\\", letter);
    DWORD vs = 0; if (!GetVolumeInformationW(root, nullptr, 0, &vs, nullptr, nullptr, nullptr, 0)) { why = L"query failed"; return false; }
    if (cur != vs) { wchar_t b[96]; swprintf(b, 96, L"vpb 0x%08X != api 0x%08X", cur, vs); why = b; return false; }
    uint32_t ns = cur;
    for (int t = 0; t < 8 && ns == cur; t++) { uint8_t r[4]; RandFill(r, 4); memcpy(&ns, r, 4); if (ns == 0) ns = 1; }
    if (!KWrite(dev, vpb + 0x18, &ns, 4)) { why = L"write failed"; return false; }
    DWORD vs2 = 0; GetVolumeInformationW(root, nullptr, 0, &vs2, nullptr, nullptr, nullptr, 0);
    if (vs2 != ns) { KWrite(dev, vpb + 0x18, &cur, 4); why = L"api verify failed"; return false; }
    origOut = cur; spoofOut = ns; why = L"ok"; return true;
}
static bool PatchDiskViaStack(HANDLE dev, HANDLE h, const std::string& orig, const KernelProfile* kp, std::string& spoofOut, std::wstring& why) {
    why.clear();
    if (!kp) { why = L"no profile"; return false; }
    uint64_t fobj = FindFileObject(h); if (!IsKernelVa(fobj)) { why = L"no file object"; return false; }
    uint8_t fo[0x40]; if (!KRead(dev, fobj, fo, sizeof(fo))) { why = L"file object unreadable"; return false; }
    uint64_t dobj = *(uint64_t*)(fo + 0x08); if (!IsKernelVa(dobj)) { why = L"no device object"; return false; }
    uint8_t d[0x60]; if (!KRead(dev, dobj, d, sizeof(d))) { why = L"device object unreadable"; return false; }
    uint64_t ext = *(uint64_t*)(d + 0x40); if (!IsKernelVa(ext)) { why = L"no disk extension"; return false; }
    uint64_t lowerPdo = 0; if (!KRead64(dev, ext + kp->fdoLowerPdo, lowerPdo) || !IsKernelVa(lowerPdo)) { why = L"no lower device"; return false; }
    Trace(L"  disk fobj=0x%llX dobj=0x%llX ext=0x%llX lowerPdo=0x%llX", (unsigned long long)fobj, (unsigned long long)dobj, (unsigned long long)ext, (unsigned long long)lowerPdo);
    std::wstring w1, w2;
    if (PatchUnitExtSerial(dev, h, lowerPdo, orig, kp, spoofOut, w1)) { why = L"ok"; return true; }
    why = L"pdo: " + w1;
    uint8_t p[0x60];
    if (KRead(dev, lowerPdo, p, sizeof(p))) {
        uint64_t att = *(uint64_t*)(p + 0x18);
        Trace(L"    pdo why=%ls; attached=0x%llX", w1.c_str(), (unsigned long long)att);
        if (IsKernelVa(att) && PatchUnitExtSerial(dev, h, att, orig, kp, spoofOut, w2)) { why = L"ok"; return true; }
        if (!w2.empty()) why += L"; attached: " + w2;
        // last resort: cached serial bytes inside the lower PDO extension
        uint64_t pe = *(uint64_t*)(p + 0x40);
        Trace(L"    scan pe=0x%llX", (unsigned long long)pe);
        if (IsKernelVa(pe) && NormSerial(orig).size() >= 6) {
            std::vector<uint8_t> eb(0x2000, 0);
            if (KRead(dev, pe, eb.data(), (uint32_t)eb.size())) {
                std::string ssp = RandomizeLike(orig);
                std::string needle = TrimSp(orig); std::string rep = ssp;
                for (size_t k = 0; k + needle.size() <= eb.size(); k++) {
                    if (memcmp(&eb[k], needle.data(), needle.size()) == 0) {
                        if (KWrite(dev, pe + k, rep.data(), (uint32_t)rep.size())) {
                            std::string after;
                            if (SerialQuery(h, after) && TrimSp(after) == ssp) { spoofOut = ssp; why = L"ok(scan)"; return true; }
                            KWrite(dev, pe + k, needle.data(), (uint32_t)needle.size());
                            why += L"; scan requery='" + U2W(TrimSp(after)) + L"'";
                        }
                    }
                }
            }
        }
    }
    return false;
}
