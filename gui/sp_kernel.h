// sp_kernel.h — kernel layer (embedded WHQL-signed physical memory helper, random service name,
// physical read/write, MSR read, KASLR resolution, physical pattern scan, SMBIOS/volume identity).
#pragma once
#include "sp_common.h"
#include <winver.h>

// ---------------- kernel build gate ----------------
// Kernel offsets are only valid for the exact kernel builds listed in kKernelProfiles (or resolved at runtime).
// The check runs in user mode BEFORE the helper is loaded, so an unknown Windows build can never reach stale offsets.
struct KernelProfile {
    const wchar_t* ntVer; const wchar_t* mssVer; const wchar_t* spVer; const wchar_t* cpVer;
    uint64_t rvaKiSystemCall64, rvaKiSystemCall64Shadow;
    uint64_t rvaWmipPhys, rvaWmipLen, rvaWmipVer;
    uint64_t rvaPsLoadedModuleList;
    uint32_t mssObj0, mssObj1;
    uint32_t fdoLowerPdo, unitSerialLen, unitSerialBuf, unitTag;
    // legacy storage hook RVAs (diagnostics only)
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
      0x7400u, 0x7440u, 0x200u, 0x70u, 0x78u, 1u,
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
            bool ok = ResolveDynamicProfile(k, std::wstring(kDataDir) + L"\\cache", tmp, log);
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

static bool IsKernelVa(uint64_t va) { return (va >> 48) == 0xFFFF && va != 0xFFFFFFFFFFFFFFFFULL; }
static bool IsPoolVa(uint64_t va) { return va >= 0xFFFF800000000000ULL && va < 0xFFFFF00000000000ULL; }

// The helper's create handler requires the caller to hold SeLoadDriverPrivilege (enabled, not just present).
static void EnableLoadDriverPriv() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &luid)) {
        TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1; tp.Privileges[0].Luid = luid; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(tok);
}

// device path built at runtime (never stored as plain text)
static std::wstring XorW(const uint8_t* e, int n) {
    std::wstring w; w.resize(n);
    for (int i = 0; i < n; i++) w[i] = (wchar_t)(e[i] ^ 0x5A);
    return w;
}
static std::vector<std::wstring> DevicePaths() {
    static const uint8_t p0[31] = { 0x06,0x06,0x65,0x06,0x1D,0x16,0x15,0x18,0x1B,0x16,0x08,0x15,0x15,0x0E,0x06,0x1E,0x3F,0x2C,0x33,0x39,0x3F,0x06,0x09,0x13,0x0C,0x1E,0x08,0x13,0x0C,0x1F,0x08 };
    static const uint8_t p1[20] = { 0x06,0x06,0x74,0x06,0x1D,0x36,0x35,0x38,0x3B,0x36,0x06,0x09,0x13,0x0C,0x1E,0x08,0x13,0x0C,0x1F,0x08 };
    static const uint8_t p2[13] = { 0x06,0x06,0x74,0x06,0x09,0x13,0x0C,0x1E,0x08,0x13,0x0C,0x1F,0x08 };
    static const uint8_t p3[10] = { 0x06,0x06,0x74,0x06,0x09,0x13,0x0C,0x02,0x6C,0x6E };
    static const uint8_t p4[7]  = { 0x06,0x06,0x74,0x06,0x09,0x13,0x0C };
    return { XorW(p0, 31), XorW(p1, 20), XorW(p2, 13), XorW(p3, 10), XorW(p4, 7) };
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

// ---------------- physical RAM map (from the OS resource map) ----------------
struct PhysRange { uint64_t base = 0, size = 0; };
static std::vector<PhysRange> QueryRamRanges() {
    std::vector<PhysRange> out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory", 0, KEY_READ, &k) != ERROR_SUCCESS) return out;
    DWORD type = 0, len = 0;
    if (RegQueryValueExW(k, L".Translated", nullptr, &type, nullptr, &len) == ERROR_SUCCESS && len >= 0x14) {
        std::vector<uint8_t> b(len);
        if (RegQueryValueExW(k, L".Translated", nullptr, &type, b.data(), &len) == ERROR_SUCCESS) {
            auto r16 = [](const uint8_t* q) { uint16_t v; memcpy(&v, q, 2); return v; };
            auto r32 = [](const uint8_t* q) { uint32_t v; memcpy(&v, q, 4); return v; };
            auto r64 = [](const uint8_t* q) { uint64_t v; memcpy(&v, q, 8); return v; };
            const uint8_t* p = b.data(); size_t left = len;
            if (left >= 4) {
                uint32_t lists = r32(p); p += 4; left -= 4;
                for (uint32_t i = 0; i < lists && left >= 16; i++) {
                    p += 8; left -= 8; p += 4; left -= 4;
                    uint32_t n = r32(p); p += 4; left -= 4;
                    for (uint32_t j = 0; j < n && left >= 0x14; j++) {
                        uint8_t t = p[0]; uint16_t fl = r16(p + 2); uint64_t base = r64(p + 4); uint32_t raw = r32(p + 0xC); uint64_t sz = 0;
                        if (t == 3) sz = raw;
                        else if (t == 7) { if (fl & 0x0200) sz = (uint64_t)raw << 8; else if (fl & 0x0400) sz = (uint64_t)raw << 16; else if (fl & 0x0800) sz = (uint64_t)raw << 32; }
                        if (sz) out.push_back({ base, sz });
                        p += 0x14; left -= 0x14;
                    }
                }
            }
        }
    }
    RegCloseKey(k);
    return out;
}

static bool SmbTableEnd(const std::vector<uint8_t>& t, size_t& endOut) {
    size_t off = 0;
    while (off + 4 <= t.size()) {
        uint8_t type = t[off], slen = t[off + 1];
        if (slen < 4) return false;
        size_t next = off + slen;
        if (next + 2 > t.size()) return false;
        while (next + 1 < t.size() && !(t[next] == 0 && t[next + 1] == 0)) next++;
        next += 2;
        if (type == 127) { if (next <= t.size()) { endOut = next; return true; } return false; }
        if (next <= off) return false;
        off = next;
    }
    return false;
}

// ---------------- kernel layer lifecycle + physical primitives ----------------
struct KernelLayer {
    std::wstring svcName, tmpPath;
    HANDLE dev = INVALID_HANDLE_VALUE;
    uint64_t ntBase = 0;
    uint32_t lastCode = 0;
    int mapsSinceRestart = 0;
    int restartEvery = 0x40000000;   // regular refresh disabled: the helper maps/unmaps each request
    int restarts = 0;
    uint32_t readTopChunk = 0x400000;
    uint32_t ioCalls = 0, ioFails = 0;
    bool rangesTried = false;
    std::vector<PhysRange> ranges;
    std::wstring diag;

    bool OpenDev() {
        auto paths = DevicePaths();
        static const DWORD masks[] = { GENERIC_READ | GENERIC_WRITE, GENERIC_READ, FILE_READ_ATTRIBUTES, 0 };
        DWORD lastErr = 0;
        for (size_t pi = 0; pi < paths.size(); pi++) {
            DWORD e0 = 0;
            for (DWORD m : masks) {
                SetLastError(0);
                HANDLE h = CreateFileW(paths[pi].c_str(), m, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (h != INVALID_HANDLE_VALUE) { dev = h; return true; }
                e0 = GetLastError();
            }
            Trace(L"driver: open path %u failed err=%lu", (unsigned)pi, (unsigned long)e0);
            diag += L" p" + std::to_wstring(pi) + L"=" + std::to_wstring(e0);
            lastErr = e0;
        }
        SetLastError(lastErr);
        return false;
    }

    bool Load() {
        lastCode = 0; diag.clear();
        Trace(L"driver: load begin");
        EnableLoadDriverPriv();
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
        {
            SERVICE_STATUS_PROCESS ssp{}; DWORD need = 0;
            if (QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &need))
                diag += L" svc=" + std::to_wstring(ssp.dwCurrentState) + L"/" + std::to_wstring(ssp.dwWin32ExitCode) + L"/" + std::to_wstring(ssp.dwServiceSpecificExitCode);
            else diag += L" svcq=" + std::to_wstring(GetLastError());
        }
        CloseServiceHandle(h);
        if (!sok && se != ERROR_SERVICE_ALREADY_RUNNING) {
            lastCode = se; CloseServiceHandle(scm);
            Unload();
            return false;
        }
        // the loader has read the image: remove the temporary file right away
        for (int i = 0; i < 40; i++) { if (DeleteFileW(tmpPath.c_str())) break; Sleep(25); }
        CloseServiceHandle(scm);
        bool opened = false;
        for (int i = 0; i < 20 && !opened; i++) { opened = OpenDev(); if (!opened) Sleep(50); }
        if (!opened) { lastCode = GetLastError(); Trace(L"driver: device open failed err=%lu", (unsigned long)lastCode); Unload(); return false; }
        mapsSinceRestart = 0; restarts = 0;
        Trace(L"driver: device open ok");
        return true;
    }

    // Stops and restarts the helper service to reset its internal mapping cache, then reopens the device.
    bool RestartDriver() {
        if (dev != INVALID_HANDLE_VALUE) { CloseHandle(dev); dev = INVALID_HANDLE_VALUE; }
        if (svcName.empty()) return false;
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
        if (!scm) return false;
        SC_HANDLE h = OpenServiceW(scm, svcName.c_str(), SERVICE_ALL_ACCESS);
        if (!h) { CloseServiceHandle(scm); return false; }
        SERVICE_STATUS st{};
        ControlService(h, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 150; i++) {
            SERVICE_STATUS_PROCESS ssp{}; DWORD need = 0;
            if (!QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &need)) break;
            if (ssp.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(20);
        }
        BOOL sok = StartServiceW(h, 0, nullptr); DWORD se = sok ? 0 : GetLastError();
        CloseServiceHandle(h); CloseServiceHandle(scm);
        if (!sok && se != ERROR_SERVICE_ALREADY_RUNNING) { Trace(L"driver: refresh start failed err=%lu", (unsigned long)se); return false; }
        bool opened = false;
        for (int i = 0; i < 20 && !opened; i++) { opened = OpenDev(); if (!opened) Sleep(50); }
        if (!opened) { Trace(L"driver: refresh open failed err=%lu", (unsigned long)GetLastError()); return false; }
        mapsSinceRestart = 0; restarts++;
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

    // ---- raw IOCTL primitives (codes are plain integers; no names are stored) ----
    DWORD lastIoErr = 0;
    bool IoctlPhysRead(uint64_t pa, void* out, uint32_t len, bool bulk) {
        DWORD ret = 0; SetLastError(0);
        BOOL ok = DeviceIoControl(dev, bulk ? 0x13 : 0x10, &pa, 8, out, len, &ret, nullptr) && ret == len;
        lastIoErr = ok ? 0 : GetLastError();
        mapsSinceRestart++;
        ioCalls++; if (!ok) ioFails++;
        return ok != FALSE;
    }
    uint64_t ReadMsr(uint32_t msr) {
        if (dev == INVALID_HANDLE_VALUE) return 0;
        uint32_t in = msr; uint64_t out = 0; DWORD ret = 0;
        if (!DeviceIoControl(dev, 0x08, &in, 4, &out, 8, &ret, nullptr) || ret < 8) return 0;
        return out;
    }
    // One physical read attempt. A range that contains a page-table page cannot be mapped by the helper
    // (error 1360) and must be split by the caller; other failures refresh the helper once.
    bool PhysReadTry(uint64_t pa, void* dst, uint32_t len) {
        for (int attempt = 0; attempt < 2; attempt++) {
            if (dev == INVALID_HANDLE_VALUE) { if (!RestartDriver() && dev == INVALID_HANDLE_VALUE) return false; }
            if (mapsSinceRestart >= restartEvery) RestartDriver();
            bool ok = false;
            lastIoErr = 0;
            if (len >= 0x400) ok = IoctlPhysRead(pa, dst, len, true);
            if (!ok && lastIoErr != 1360 && len <= 0x40000) ok = IoctlPhysRead(pa, dst, len, false);
            if (ok) return true;
            if (lastIoErr == 1360) return false;
            if (attempt == 0) RestartDriver();
        }
        return false;
    }
    // Physical read: never fails; ranges that cannot be mapped are split down to single pages and zero-filled.
    bool PhysRead(uint64_t pa, void* out, uint32_t len) {
        uint8_t* o = (uint8_t*)out;
        if (len < 4) { uint64_t base = pa & ~3ULL; uint8_t t[4] = {}; PhysRead(base, t, 4); memcpy(o, t + (pa & 3), len); return true; }
        struct Job { uint64_t pa; uint8_t* dst; uint32_t len; };
        std::vector<Job> st; st.push_back({ pa, o, len });
        while (!st.empty()) {
            Job j = st.back(); st.pop_back();
            if (!j.len) continue;
            uint32_t chunk = j.len > readTopChunk ? readTopChunk : j.len;
            if (chunk == j.len) {
                if (PhysReadTry(j.pa, j.dst, j.len)) continue;
                uint64_t pgA = j.pa & ~0xFFFULL, pgB = (j.pa + j.len + 0xFFF) & ~0xFFFULL;
                uint64_t pages = (pgB - pgA) >> 12;
                if (pages <= 1) { memset(j.dst, 0, j.len); continue; }
                uint64_t mid = pgA + (pages / 2) * 0x1000;
                uint32_t leftLen = (uint32_t)(mid - j.pa);
                st.push_back({ mid, j.dst + leftLen, j.len - leftLen });
                st.push_back({ j.pa, j.dst, leftLen });
            } else {
                st.push_back({ j.pa + chunk, j.dst + chunk, j.len - chunk });
                st.push_back({ j.pa, j.dst, chunk });
            }
        }
        return true;
    }
    bool RawWrite14Page(uint64_t pageBase, uint32_t off, const uint8_t* data, uint32_t len) {
        if (off + len > 0x1000) return false;
        uint32_t firstDw = off & ~3u, lastDw = (off + len + 3u) & ~3u;
        uint32_t count = (lastDw - firstDw) / 4;
        if (count == 0 || count > 1024) return true;
        std::vector<uint8_t> page(0x1000, 0);
        if (!(((off & 3) == 0) && ((len & 3) == 0))) {
            if (!PhysRead(pageBase + firstDw, page.data() + firstDw, lastDw - firstDw)) return false;
        }
        memcpy(page.data() + off, data, len);
        size_t inlen = 0x30 + 0x18 * (size_t)count;
        std::vector<uint8_t> in(inlen, 0), ob(inlen, 0);
        *(uint64_t*)(in.data() + 0) = pageBase;
        *(uint32_t*)(in.data() + 8) = 0x1000;
        *(uint16_t*)(in.data() + 14) = 2;                   // flags: write
        *(uint16_t*)(in.data() + 20) = (uint16_t)count;
        for (uint32_t i = 0; i < count; i++) {
            uint8_t* e = in.data() + 0x30 + 0x18 * (size_t)i;
            *(uint32_t*)(e + 0) = firstDw + i * 4;
            uint32_t v = 0; memcpy(&v, page.data() + firstDw + i * 4, 4);
            *(uint32_t*)(e + 8) = v;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            if (dev == INVALID_HANDLE_VALUE) { if (!RestartDriver() && dev == INVALID_HANDLE_VALUE) return false; }
            if (mapsSinceRestart >= restartEvery) RestartDriver();
            DWORD ret = 0;
            BOOL ok = DeviceIoControl(dev, 0x14, in.data(), (DWORD)inlen, ob.data(), (DWORD)inlen, &ret, nullptr);
            mapsSinceRestart++;
            if (ok) return true;
            RestartDriver();
        }
        return false;
    }
    bool PhysWrite(uint64_t pa, const void* data, uint32_t len) {
        const uint8_t* d = (const uint8_t*)data; uint32_t done = 0;
        while (done < len) {
            uint64_t cur = pa + done; uint64_t pg = cur & ~0xFFFULL; uint32_t off = (uint32_t)(cur & 0xFFF);
            uint32_t take = 0x1000 - off; if (take > len - done) take = len - done;
            if (!RawWrite14Page(pg, off, d + done, take)) return false;
            done += take;
        }
        return true;
    }
    bool PhysWriteVerify(uint64_t pa, const void* data, uint32_t len) {
        if (!PhysWrite(pa, data, len)) return false;
        std::vector<uint8_t> back(len); if (!PhysRead(pa, back.data(), len)) return false;
        return memcmp(back.data(), data, len) == 0;
    }

    bool EnsureRanges() {
        if (!rangesTried) {
            ranges = QueryRamRanges(); rangesTried = true;
            if (ranges.empty()) {
                unsigned long long kb = 0;
                if (!GetPhysicallyInstalledSystemMemory(&kb) || kb < 262144ULL) kb = 8ULL * 1024 * 1024;
                uint64_t lim = (uint64_t)kb * 1024ULL; if (lim > (64ULL << 30)) lim = 64ULL << 30;
                if (lim > 0x1000) ranges.push_back({ 0x1000, lim - 0x1000 });
            }
        }
        return !ranges.empty();
    }

    // Iterates usable 128KB physical blocks, skipping free/unmappable chunks with cheap probe reads.
    template <typename Fn>
    void ForEachUsedRegion(size_t overlap, Fn fn) {
        EnsureRanges();
        const uint64_t REG = 0x20000;
        std::vector<uint8_t> probePage(0x1000);
        std::vector<uint8_t> buf;
        for (auto& r : ranges) {
            uint64_t pos = r.base, end = r.base + r.size;
            while (pos < end) {
                uint64_t nb = (pos & ~(REG - 1)) + REG; if (nb <= pos) nb = pos + REG;
                uint64_t blockEnd = nb < end ? nb : end;
                uint64_t blockLen = blockEnd - pos;
                bool use = false;
                if (blockLen <= 0x1000) use = true;
                else {
                    uint64_t p1 = pos + 0x1000; if (p1 + 0x1000 > blockEnd) p1 = pos;
                    if (PhysReadTry(p1, probePage.data(), 0x1000)) use = true;
                    else {
                        uint64_t p2 = pos + (blockLen > 0x10000 ? 0x10000 : 0);
                        if (p2 + 0x1000 <= blockEnd && p2 != p1 && PhysReadTry(p2, probePage.data(), 0x1000)) use = true;
                    }
                }
                if (use) {
                    uint64_t rd = blockLen + overlap; if (rd > end - pos) rd = end - pos;
                    buf.resize((size_t)rd);
                    PhysRead(pos, buf.data(), (uint32_t)rd);
                    fn(pos, blockLen, buf.data(), (uint32_t)rd);
                }
                pos = blockEnd;
            }
        }
    }

    // Scans all in-use physical memory blocks for the exact pattern. Returns every match (up to maxHits).
    bool ScanPhys(const std::vector<uint8_t>& pat, std::vector<uint64_t>& hits, size_t maxHits, std::wstring& why) {
        hits.clear(); why.clear();
        const size_t plen = pat.size();
        if (plen < 4 || plen > 0x20000) { why = L"bad pattern length"; return false; }
        if (!EnsureRanges()) { why = L"no memory map"; return false; }
        size_t aw = plen < 8 ? plen : 8;
        size_t anc = 0; int best = -1;
        for (size_t a = 0; a + aw <= plen; a++) {
            uint8_t f = pat[a];
            if (f == 0x00 || f == 0xFF) continue;          // anchor first byte must be selective for memchr
            int sc = 4;
            for (size_t k = 0; k < aw; k++) { uint8_t b = pat[a + k]; if (b == 0 || b == 0xFF) continue; sc += (b >= 0x20 && b < 0x7F) ? 2 : 3; }
            if (sc > best) { best = sc; anc = a; }
        }
        if (best < 0) { anc = 0; for (size_t a = 1; a + aw <= plen; a++) if (pat[a] != 0 && pat[a] != 0xFF) { anc = a; break; } }
        uint8_t first = pat[anc];
        bool tooMany = false;
        ForEachUsedRegion(plen - 1, [&](uint64_t blockPos, uint64_t blockLen, const uint8_t* data, uint32_t rd) {
            if (tooMany || rd < plen) return;
            uint64_t starts = rd - plen + 1; if (starts > blockLen) starts = blockLen;
            size_t limit = (size_t)(starts + anc); if (limit > rd) limit = (size_t)rd;
            size_t js = anc;
            while (js < limit) {
                void* p = memchr(data + js, first, limit - js);
                if (!p) break;
                size_t j = (size_t)((const uint8_t*)p - data);
                size_t cand = j - anc;
                if (cand >= starts) break;
                bool ok = true;
                for (size_t k = 0; k < aw; k++) if (data[cand + anc + k] != pat[anc + k]) { ok = false; break; }
                if (ok) for (size_t k = 0; k < anc; k++) if (data[cand + k] != pat[k]) { ok = false; break; }
                if (ok) for (size_t k = anc + aw; k < plen; k++) if (data[cand + k] != pat[k]) { ok = false; break; }
                if (ok) {
                    hits.push_back(blockPos + cand);
                    if (hits.size() > maxHits) { tooMany = true; return; }
                }
                js = j + 1;
            }
        });
        if (tooMany) { why = L"too many pattern matches (limit " + std::to_wstring(maxHits) + L")"; hits.clear(); return false; }
        if (hits.empty()) { why = L"pattern not found in physical memory"; return false; }
        return true;
    }

    // Verifies the LSTAR-derived kernel base against the OS loaded-module list (no kernel memory touched).
    static bool KernelBaseMatches(uint64_t kbase) {
        typedef BOOL (WINAPI* pEnum)(LPVOID*, DWORD, LPDWORD);
        typedef DWORD (WINAPI* pName)(LPVOID, LPWSTR, DWORD);
        static pEnum en = nullptr; static pName nm = nullptr;
        if (!en) { HMODULE k = GetModuleHandleW(L"kernel32.dll"); en = (pEnum)GetProcAddress(k, "K32EnumDeviceDrivers"); nm = (pName)GetProcAddress(k, "K32GetDeviceDriverBaseNameW"); }
        if (!en) return false;
        LPVOID bases[1024]; DWORD need = 0;
        if (!en(bases, sizeof(bases), &need)) return false;
        DWORD n = need / (DWORD)sizeof(LPVOID); if (n > 1024) n = 1024;
        for (DWORD i = 0; i < n; i++) {
            if ((uint64_t)(uintptr_t)bases[i] != kbase) continue;
            if (!nm) return true;
            wchar_t bn[128] = L"";
            if (!nm(bases[i], bn, 128) || !bn[0]) return true;
            std::wstring s = bn; for (auto& c : s) c = (wchar_t)towlower(c);
            if (s.find(L"ntoskrnl") == 0 || s.find(L"ntkrnl") == 0) return true;
        }
        return false;
    }

    // Resolve kernel base via LSTAR -> KiSystemCall64 (or its KVA-shadow twin); the candidate base
    // must be 2 MB aligned, unique and match a loaded kernel image, otherwise no kernel memory is touched.
    bool ResolveBase(const KernelProfile* kp) {
        if (dev == INVALID_HANDLE_VALUE || !kp) return false;
        uint64_t lstar = ReadMsr(0xC0000082);
        Trace(L"kaslr: lstar read ok=%d", lstar >= 0xFFFF800000000000ULL ? 1 : 0);
        if (lstar < 0xFFFF800000000000ULL) return false;
        uint64_t cands[2]; int nc = 0;
        uint64_t c1 = lstar - kp->rvaKiSystemCall64;
        if ((c1 & 0x1FFFFFULL) == 0) cands[nc++] = c1;
        uint64_t c2 = lstar - kp->rvaKiSystemCall64Shadow;
        if ((c2 & 0x1FFFFFULL) == 0 && (nc == 0 || c2 != cands[0])) cands[nc++] = c2;
        if (nc != 1) return false;
        if (!KernelBaseMatches(cands[0])) return false;
        ntBase = cands[0]; return true;
    }

    // Finds the firmware SMBIOS table through the SMBIOS 3.0 / 2.1 entry point and returns a copy.
    bool FindSmbiosTable(uint64_t& phys, uint32_t& tlen, std::vector<uint8_t>& table) {
        table.clear(); phys = 0; tlen = 0;
        std::vector<uint8_t> b(0x10000);
        PhysRead(0xF0000, b.data(), 0x10000);
        auto load = [&](uint64_t tp, uint32_t maxLen) -> bool {
            if (!tp || maxLen < 0x1E) return false;
            uint32_t rd = maxLen > 0x20000 ? 0x20000 : maxLen; if (rd < 0x1000) rd = 0x1000;
            std::vector<uint8_t> buf(rd);
            PhysRead(tp, buf.data(), rd);
            if (WalkSmbios(buf).type1 < 0) return false;
            size_t end = 0; if (!SmbTableEnd(buf, end) || end < 0x1E || end > rd) return false;
            table.assign(buf.begin(), buf.begin() + end); phys = tp; tlen = (uint32_t)end; return true;
        };
        for (size_t i = 0; i + 0x1F <= b.size(); i += 16) {
            if (memcmp(&b[i], "_SM3_", 5) != 0) continue;
            uint8_t elen = b[i + 6]; if (elen < 0x18 || i + elen > b.size()) continue;
            uint8_t cs = 0; for (int k = 0; k < elen; k++) cs = (uint8_t)(cs + b[i + k]); if (cs) continue;
            uint32_t maxLen = 0; uint64_t tp = 0; memcpy(&maxLen, &b[i + 0x0C], 4); memcpy(&tp, &b[i + 0x10], 8);
            if (load(tp, maxLen)) return true;
        }
        for (size_t i = 0; i + 0x1F <= b.size(); i += 16) {
            if (memcmp(&b[i], "_SM_", 4) != 0 || memcmp(&b[i + 0x0E], "_DMI_", 5) != 0) continue;
            uint8_t elen = b[i + 6]; uint8_t cs = 0; for (int k = 0; k < elen; k++) cs = (uint8_t)(cs + b[i + k]); if (cs) continue;
            uint16_t tl = 0; uint32_t tp = 0; memcpy(&tl, &b[i + 0x10], 2); memcpy(&tp, &b[i + 0x12], 4);
            if (load(tp, tl)) return true;
        }
        return false;
    }

    // Finds the SMBIOS table inside reserved (non-RAM) physical gaps below 4GB (UEFI machines without a
    // legacy 0xF0000 entry point keep the firmware table there, e.g. just below 4GB).
    bool FindSmbiosInGaps(const std::vector<uint8_t>& pat, uint64_t& physOut) {
        physOut = 0;
        if (pat.size() < 0x20 || pat.size() > 0x20000) return false;
        if (!EnsureRanges()) return false;
        const uint64_t LIM = 0x100000000ULL;
        uint64_t cur = 0x1000;
        std::vector<std::pair<uint64_t, uint64_t>> gaps;
        for (auto& r : ranges) {
            if (r.base >= LIM) continue;
            uint64_t e = r.base + r.size; if (e > LIM) e = LIM;
            if (r.base > cur) gaps.push_back({ cur, r.base - cur });
            if (e > cur) cur = e;
        }
        if (cur < LIM) gaps.push_back({ cur, LIM - cur });
        for (auto& g : gaps) {
            if (g.second > (128ULL << 20) || g.second < pat.size()) continue;
            std::vector<uint8_t> gb((size_t)g.second);
            PhysRead(g.first, gb.data(), (uint32_t)gb.size());
            for (size_t off = 0; off + pat.size() <= gb.size(); off += 16) {
                if (gb[off] == pat[0] && memcmp(gb.data() + off, pat.data(), pat.size()) == 0) { physOut = g.first + off; return true; }
            }
        }
        return false;
    }

    // Locates the loaded kernel image in physical memory by its on-disk PE header and reads the firmware
    // SMBIOS table physical address from the image's data variable (validated by the caller against the table).
    bool FindKernelFirmwareTablePhys(uint64_t wmipRva, uint64_t& physOut, std::wstring& why) {
        physOut = 0; why.clear();
        wchar_t wd[MAX_PATH] = L""; UINT n = GetSystemWindowsDirectoryW(wd, MAX_PATH);
        std::wstring path = (n ? std::wstring(wd, n) : L"C:\\Windows") + L"\\System32\\ntoskrnl.exe";
        std::vector<uint8_t> file;
        if (!FileReadAll(path, file) || file.size() < 0x400) { why = L"disk image unreadable"; return false; }
        uint32_t lf = 0; memcpy(&lf, file.data() + 0x3C, 4);
        if (lf < 0x40 || (size_t)lf + 0x40 > file.size()) { why = L"bad disk PE"; return false; }
        std::vector<uint8_t> pat(file.begin() + lf, file.begin() + lf + 0x40);
        std::vector<uint64_t> hits; std::wstring w2;
        std::wstring dbg;
        { wchar_t t[64]; swprintf(t, 64, L"lf=%X p0=%02X%02X%02X%02X:", lf, pat[0], pat[1], pat[2], pat[3]); dbg = t; }
        if (!ScanPhys(pat, hits, 12, w2)) { why = dbg + L" scan_fail(" + w2 + L")"; return false; }
        dbg += L"hits=" + std::to_wstring(hits.size());
        for (uint64_t h : hits) {
            if (h < lf) { dbg += L" [<lf]"; continue; }
            uint64_t imgPa = h - lf;
            uint8_t hdr[0x40]; if (!PhysRead(imgPa + lf, hdr, 0x40)) { dbg += L" [rd]"; continue; }
            int mis = -1; for (int i = 0; i < 0x40; i++) if (hdr[i] != pat[i]) { mis = i; break; }
            uint64_t cand = 0;
            if (!PhysRead(imgPa + wmipRva, &cand, 8)) { dbg += L" [var-rd]"; continue; }
            wchar_t t[160]; swprintf(t, 160, L" [@%llX img=%llX mis=%d var=%llX]", (unsigned long long)h, (unsigned long long)imgPa, mis, (unsigned long long)cand);
            dbg += t;
            if (mis >= 0) continue;
            if (cand == 0 || (cand & 0xFFF) != 0 || cand >= (1ULL << 40)) continue;
            physOut = cand; why = L"ok"; return true;
        }
        why = dbg;
        return false;
    }

    // Volume serial: finds the VPB record(s) carrying the current serial in physical RAM, writes a new one,
    // and confirms it through GetVolumeInformation (restores on mismatch).
    bool PatchVolumeSerial(wchar_t letter, uint32_t& origOut, uint32_t& spoofOut, std::wstring& why, uint32_t want = 0) {
        why.clear();
        wchar_t root[8]; swprintf(root, 8, L"%c:\\", letter);
        DWORD cur = 0;
        if (!GetVolumeInformationW(root, nullptr, 0, &cur, nullptr, nullptr, nullptr, 0)) { why = L"query failed"; return false; }
        origOut = cur;
        if (want != 0 && want == cur) { spoofOut = want; why = L"already"; return true; }   // re-Apply in the same session
        uint32_t ns = want;
        if (ns == 0) { ns = cur; for (int t = 0; t < 16 && ns == cur; t++) { uint8_t r[4]; RandFill(r, 4); memcpy(&ns, r, 4); if (ns == 0) ns = 1; } }
        if (!EnsureRanges()) { why = L"no memory map"; return false; }
        std::vector<uint64_t> cand;   // addresses of the serial dword inside VPB-like records
        bool tooMany = false;
        auto r16 = [](const uint8_t* q) { uint16_t v; memcpy(&v, q, 2); return v; };
        auto r32 = [](const uint8_t* q) { uint32_t v; memcpy(&v, q, 4); return v; };
        auto r64 = [](const uint8_t* q) { uint64_t v; memcpy(&v, q, 8); return v; };
        ForEachUsedRegion(0x40, [&](uint64_t blockPos, uint64_t blockLen, const uint8_t* data, uint32_t rd) {
            if (tooMany) return;
            uint64_t span = blockLen; if (span + 0x20 > rd) span = rd >= 0x20 ? rd - 0x20 : 0;
            for (uint64_t off = 0; off < span; off += 4) {
                if (r32(data + off + 0x18) != cur) continue;
                const uint8_t* v = data + off;
                uint16_t type = r16(v), size = r16(v + 2);
                if (type == 0 || type > 0x40 || size < 0x40 || size > 0x200 || (size & 7)) continue;
                uint64_t dev = r64(v + 8), real = r64(v + 0x10);
                if ((dev >> 48) != 0xFFFF || (real >> 48) != 0xFFFF) continue;
                uint32_t refc = r32(v + 0x1C);
                if (refc == 0 || refc > 0x100000) continue;
                uint64_t sa = blockPos + off + 0x18;
                if (cand.empty() || cand.back() != sa) cand.push_back(sa);
                if (cand.size() > 32) { tooMany = true; return; }
            }
        });
        if (tooMany) { why = L"too many volume candidates"; return false; }
        if (cand.empty()) { why = L"volume record not found"; return false; }
        bool wok = true;
        for (uint64_t p : cand) if (!PhysWrite(p, &ns, 4)) { wok = false; break; }
        DWORD now = 0; GetVolumeInformationW(root, nullptr, 0, &now, nullptr, nullptr, nullptr, 0);
        if (wok && now == ns) {
            // v1.31: also patch cached NTFS boot-sector copies that still carry the old serial, so raw/cached
            // volume reads agree with the spoofed VPB (low dword at 0x48, OEM id "NTFS    " at +3, 512-byte sector).
            // Data-only, 4 bytes; if the OS re-reads the sector from disk the original serial simply returns.
            int vbrN = 0;
            ForEachUsedRegion(0x60, [&](uint64_t blockPos, uint64_t blockLen, const uint8_t* data, uint32_t rd) {
                uint64_t lim = blockLen; if (lim > rd) lim = rd; if (lim < 0x4C) return;
                for (uint64_t so = 0; so + 0x4C <= lim; so += 8) {
                    if (memcmp(data + so + 3, "NTFS    ", 8) != 0) continue;
                    if (r16(data + so + 0x0B) != 0x0200) continue;
                    if (r32(data + so + 0x48) != cur) continue;
                    if (PhysWrite(blockPos + so + 0x48, &ns, 4)) vbrN++;
                }
            });
            spoofOut = ns;
            why = vbrN > 0 ? (L"ok; VBR cache updated (" + std::to_wstring(vbrN) + L")") : L"ok";
            return true;
        }
        for (uint64_t p : cand) PhysWrite(p, &cur, 4);
        why = wok ? L"readback mismatch (restored)" : L"write failed (restored)";
        return false;
    }

    // v1.34: runtime MAC layer — find every used-RAM occurrence of a 6-byte MAC. The caller's pattern buffer and
    // other copies in our own process are themselves hits; the caller keeps the true original XOR-obfuscated.
    std::vector<uint64_t> ScanMacHits(const uint8_t pat[6], size_t maxHits, std::wstring& why) {
        std::vector<uint64_t> hits; why.clear();
        if (!EnsureRanges()) { why = L"no memory map"; return hits; }
        bool tooMany = false;
        ForEachUsedRegion(0x40, [&](uint64_t blockPos, uint64_t blockLen, const uint8_t* data, uint32_t rd) {
            if (tooMany) return;
            uint64_t lim = blockLen; if (lim > rd) lim = rd; if (lim < 6) return;
            uint64_t j = 0;
            while (j + 6 <= lim) {
                const uint8_t* q = (const uint8_t*)memchr(data + j, pat[0], (size_t)(lim - j));
                if (!q) break;
                size_t idx = (size_t)(q - data);
                if (idx + 6 > lim) break;
                if (memcmp(data + idx, pat, 6) == 0) {
                    hits.push_back(blockPos + idx);
                    if (hits.size() > maxHits) { tooMany = true; return; }
                }
                j = idx + 1;
            }
        });
        if (tooMany) { hits.clear(); why = L"too many MAC matches"; }
        return hits;
    }
    int WriteMacHits(const std::vector<uint64_t>& hits, const uint8_t m[6]) {
        int n = 0;
        for (uint64_t a : hits) if (PhysWriteVerify(a, m, 6)) n++;
        return n;
    }
};

// ---------------- disk serial helpers (user-mode storage query) ----------------
static std::wstring HexU32(uint32_t v) { wchar_t b[16]; swprintf(b, 16, L"0x%08X", v); return b; }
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

// Diagnostic: kernel profile check (also warms the PDB resolver cache for later invocations).
static int RunKCheckCli() {
    KernelCompat kc = CheckKernelCompat();
    std::wstring o = L"KCHECK ok=" + std::to_wstring(kc.ok ? 1 : 0) + L" diskOk=" + std::to_wstring(kc.diskOk ? 1 : 0) +
        L" nt=" + kc.ntVer + L" mss=" + kc.mssVer + L" storport=" + kc.storportVer + L" classpnp=" + kc.classpnpVer;
    if (kc.prof) {
        wchar_t b[400]; swprintf(b, 400, L" rvas={ki=0x%llX shadow=0x%llX mss=0x%X/0x%X}",
            (unsigned long long)kc.prof->rvaKiSystemCall64, (unsigned long long)kc.prof->rvaKiSystemCall64Shadow, kc.prof->mssObj0, kc.prof->mssObj1);
        o += b;
    }
    std::string s = W2U(o + L"\r\n"); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
    return kc.ok ? 0 : 1;
}
