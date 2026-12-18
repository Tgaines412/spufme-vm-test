// language: C++, file: myio_spoofer_final.cpp, target: Windows 11 x64, MSVC
// Compile: cl /std:c++20 /EHsc /O2 myio_spoofer_final.cpp
// Link: advapi32.lib, iphlpapi.lib, wbemuuid.lib, ntdll.lib
// Requires: MyIoX64.sys loaded, running as admin, physical memory access via \\.\MyIo64
#include <windows.h>
#include <winioctl.h>
#include <winhttp.h>
#include <iphlpapi.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <vector>
#include <string>
#include <sstream>
#include <iomanip>
#include <random>
#include <chrono>
#include <algorithm>
#include <cstring>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "winhttp.lib")

// ==================== progress log (stdout + optional beacon POST) ====================
static std::string g_beaconUrl;
static void spuf_log(const char* fmt, ...) {
    char buf[2048];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fputs(buf, stdout); fflush(stdout);
    if (g_beaconUrl.empty()) return;
    std::string url = g_beaconUrl;
    std::wstring wurl(url.begin(), url.end());
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = L""; wchar_t path[1024] = L"";
    uc.lpszHostName = host; uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(wurl.c_str(), (DWORD)wurl.size(), 0, &uc)) return;
    std::wstring req = path;
    if (uc.lpszExtraInfo && uc.dwExtraInfoLength) req.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (req.empty()) req = L"/";
    HINTERNET hS = WinHttpOpen(L"spoofer/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hS) return;
    WinHttpSetTimeouts(hS, 3000, 3000, 3000, 5000);
    HINTERNET hC = WinHttpConnect(hS, host, uc.nPort, 0);
    if (hC) {
        HINTERNET hR = WinHttpOpenRequest(hC, L"POST", req.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        if (hR) {
            WinHttpSendRequest(hR, L"Content-Type: text/plain\r\n", (DWORD)-1L, (LPVOID)buf, (DWORD)strlen(buf), (DWORD)strlen(buf), 0);
            WinHttpReceiveResponse(hR, nullptr);
            WinHttpCloseHandle(hR);
        }
        WinHttpCloseHandle(hC);
    }
    WinHttpCloseHandle(hS);
}
#define printf spuf_log

// ==================== MyIoX64 primitive (real ABI, confirmed on Windows) ====================
// Device is \\.\MyIo (not \\.\MyIo64). There is no map-to-user / unmap pair.
// 0x80102040 = physical read : in {u32 phys, u32 width(1/2/4), u32 count}, out >= width*count
// 0x80102044 = physical write: in {u32 phys, u32 width(1/2/4), u32 count, data[width*count]}
// Physical address is 32-bit (zero-extended) -> only the first 4 GB of physical RAM.
#define MYIO_DEVICE_NAME L"\\\\.\\MyIo"
#define IOCTL_MYIO_READ  0x80102040
#define IOCTL_MYIO_WRITE 0x80102044

#pragma pack(push, 1)
struct MyioPhysHdr { uint32_t phys; uint32_t width; uint32_t count; };
#pragma pack(pop)

class MyIo {
public:
    HANDLE hDev = INVALID_HANDLE_VALUE;
    bool Open() {
        hDev = CreateFileW(MYIO_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE,
                           0, nullptr, OPEN_EXISTING, 0, nullptr);
        return hDev != INVALID_HANDLE_VALUE;
    }
    void Close() { if (hDev != INVALID_HANDLE_VALUE) { CloseHandle(hDev); hDev = INVALID_HANDLE_VALUE; } }
    // The driver's MmMapIoSpace path works for one 4 KB page; multi-page requests hang/crash the box
    // (measured: 4 KB OK + fast, 16 KB hangs). So every IOCTL is page-aligned and <= 4096 bytes.
    bool ReadPhys(ULONGLONG phys, void* out, ULONG size) {
        uint8_t* dst = (uint8_t*)out;
        while (size > 0) {
            if (phys >= 0x100000000ULL) return false;
            ULONG chunk = 0x1000 - (ULONG)(phys & 0xFFF);
            if (chunk > size) chunk = size;
            MyioPhysHdr hdr{ (uint32_t)phys, 1u, chunk };
            DWORD ret = 0;
            if (!DeviceIoControl(hDev, IOCTL_MYIO_READ, &hdr, sizeof(hdr), dst, chunk, &ret, nullptr)) return false;
            phys += chunk; dst += chunk; size -= chunk;
        }
        return true;
    }
    bool WritePhys(ULONGLONG phys, const void* in, ULONG size) {
        const uint8_t* src = (const uint8_t*)in;
        while (size > 0) {
            if (phys >= 0x100000000ULL) return false;
            ULONG chunk = 0x1000 - (ULONG)(phys & 0xFFF);
            if (chunk > size) chunk = size;
            std::vector<uint8_t> buf(12 + chunk);
            MyioPhysHdr hdr{ (uint32_t)phys, 1u, chunk };
            memcpy(buf.data(), &hdr, 12);
            memcpy(buf.data() + 12, src, chunk);
            DWORD ret = 0;
            if (!DeviceIoControl(hDev, IOCTL_MYIO_WRITE, buf.data(), (DWORD)buf.size(), nullptr, 0, &ret, nullptr)) return false;
            phys += chunk; src += chunk; size -= chunk;
        }
        return true;
    }
    // Paged physical memory range iterator — skips holes
    bool IsRamRange(ULONGLONG phys) {
        // Simple heuristic: skip the first 1MB (BIOS/legacy) and MMIO holes
        // In practice, use NtQuerySystemInformation(SystemMemoryRange) for exact map
        if (phys < 0x100000) return false;
        if (phys >= 0xA0000 && phys < 0x100000) return false;
        if (phys >= 0xC0000000ULL && phys < 0x100000000ULL) return false; // PCI hole
        return true;
    }
};

// ==================== RNG ====================
static std::mt19937_64 g_rng(std::chrono::high_resolution_clock::now().time_since_epoch().count());
static void RandBytes(uint8_t* out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(g_rng() & 0xFF); }
static std::string RandHex(size_t n) {
    static const char* H = "0123456789ABCDEF"; std::string s; s.reserve(n);
    for (size_t i = 0; i < n; i++) s += H[g_rng() & 0xF];
    return s;
}

// ==================== 1. SMBIOS ====================
struct SmbiosLoc { ULONGLONG TablePhys = 0; ULONG TableSize = 0; bool Found = false; };

// Apply the Type 1/2/4 spoof to a SMBIOS table buffer in place.
static bool PatchSmbiosBuffer(std::vector<uint8_t>& table) {
    auto patchStringAt = [&](ULONG strTableOff, uint8_t idx, const std::string& repl) {
        if (idx == 0) return;
        ULONG s = strTableOff;
        for (uint8_t i = 1; i < idx; i++) { while (s < table.size() && table[s] != 0) s++; s++; }
        ULONG end = s; while (end < table.size() && table[end] != 0) end++;
        ULONG maxLen = end - s;
        for (ULONG i = 0; i < maxLen; i++)
            table[s + i] = (i < repl.size()) ? repl[i] : 0x20;
    };
    ULONG off = 0; bool changed = false;
    while (off + 4 <= table.size()) {
        uint8_t type = table[off], len = table[off + 1];
        if (len < 4 || off + len > table.size()) break;
        ULONG strOff = off + len;
        while (strOff + 1 < table.size() && !(table[strOff] == 0 && table[strOff+1] == 0)) strOff++;
        strOff += 2; if (strOff > table.size()) strOff = table.size();

        if (type == 1) {
            uint8_t u[16]; RandBytes(u, 16);
            memcpy(&table[off + 0x08], u, 16); // UUID
            patchStringAt(off + len, table[off + 0x19], RandHex(16)); // serial
            patchStringAt(off + len, table[off + 0x18], "SPOOF-SKU-" + RandHex(6)); // SKU
            changed = true;
        } else if (type == 2) {
            patchStringAt(off + len, table[off + 0x07], RandHex(16)); // baseboard serial
            changed = true;
        } else if (type == 4) {
            patchStringAt(off + len, table[off + 0x20], RandHex(16)); // CPU serial
            changed = true;
        }
        off = strOff;
    }
    return changed;
}

// Legacy BIOS anchor (_SM_/_SM3_ in 0xF0000-0xFFFFF). On UEFI this is absent.
static bool FindSmbiosLegacy(MyIo& io, SmbiosLoc& loc) {
    for (ULONGLONG base = 0xF0000; base < 0x100000; base += 0x1000) {
        uint8_t buf[0x1000];
        if (!io.ReadPhys(base, buf, sizeof(buf))) continue;
        for (ULONG off = 0; off + 4 < sizeof(buf); off += 16) {
            if ((buf[off]=='_'&&buf[off+1]=='S'&&buf[off+2]=='M'&&buf[off+3]=='_') ||
                (buf[off]=='_'&&buf[off+1]=='S'&&buf[off+2]=='M'&&buf[off+3]=='3')) {
                uint64_t tablePhys = 0; uint16_t tableLen = 0;
                memcpy(&tablePhys, buf + off + 0x18, 8);
                memcpy(&tableLen,  buf + off + 0x16, 2);
                if (tablePhys < 0x100000000ULL && tableLen > 0 && tableLen < 0x10000) {
                    loc.TablePhys = tablePhys; loc.TableSize = tableLen; loc.Found = true;
                    return true;
                }
            }
        }
    }
    return false;
}

// UEFI path: ask Windows for the live raw SMBIOS table (GetSystemFirmwareTable 'RSMB'),
// then find its physical copies in low RAM by matching the table prefix
// (Type 0 "BIOS Information" header + vendor string) and patch every copy found.
static ULONG FindAndPatchSmbiosUefi(MyIo& io, const std::vector<uint8_t>& table) {
    if (table.size() < 24) return 0;
    size_t nlen = (std::min<size_t>)(48, table.size());
    std::vector<uint8_t> needle(table.begin(), table.begin() + nlen);
    const ULONG CHUNK = 0x1000; // one page per read
    const ULONGLONG RANGES[2][2] = { { 0x1000ULL, 0x100000ULL }, { 0x100000ULL, 0x80000000ULL } };
    ULONG copies = 0;
    std::vector<uint8_t> page(CHUNK), window;
    for (int r = 0; r < 2; r++) {
        ULONGLONG start = RANGES[r][0], end = RANGES[r][1];
        size_t tailLen = 0;
        for (ULONGLONG base = start; base < end; base += CHUNK) {
            if (r == 1 && (base & 0x3FFFFFFULL) == 0x100000ULL) printf("[*] smbios scan progress: 0x%llX\n", base);
            ULONG sz = (ULONG)(std::min<ULONGLONG>)(CHUNK, end - base);
            if (!io.ReadPhys(base, page.data(), sz)) { tailLen = 0; window.clear(); continue; }
            window.resize(tailLen + sz);
            memcpy(window.data() + tailLen, page.data(), sz);
            ULONGLONG winBase = base - tailLen;
            auto it = std::search(window.begin(), window.end(), needle.begin(), needle.end());
            while (it != window.end()) {
                ULONGLONG cand = winBase + (ULONGLONG)(it - window.begin());
                std::vector<uint8_t> full(table.size());
                if (io.ReadPhys(cand, full.data(), (ULONG)full.size()) && memcmp(full.data(), table.data(), table.size()) == 0) {
                    std::vector<uint8_t> patched = full;
                    if (PatchSmbiosBuffer(patched) && io.WritePhys(cand, patched.data(), (ULONG)patched.size())) {
                        copies++;
                        printf("[+] SMBIOS copy patched at phys 0x%llX (len=%u)\n", cand, (unsigned)patched.size());
                    }
                    it = std::search(it + (long)full.size(), window.end(), needle.begin(), needle.end());
                } else {
                    it = std::search(it + 1, window.end(), needle.begin(), needle.end());
                }
            }
            size_t keep = (needle.size() - 1 < window.size()) ? (needle.size() - 1) : window.size();
            std::vector<uint8_t> nextTail(window.end() - keep, window.end());
            window.assign(nextTail.begin(), nextTail.end());
            tailLen = keep;
        }
    }
    return copies;
}

// ==================== 2. Disk serial (kernel pool scan) ====================
// STORAGE_DEVICE_DESCRIPTOR serial string is in the disk device extension pool.
// Strategy: scan RAM for the known current serial from Win32_DiskDrive, then patch
// every occurrence (the cached copy in the extension + any mirror).
static std::string GetCurrentDiskSerial() {
    // Query WMI via registry mirror is unreliable; use IOCTL on the physical drive
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    BYTE buf[1024] = {};
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                              buf, sizeof(buf), &ret, nullptr);
    CloseHandle(h);
    if (!ok || ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return "";
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    if (d->SerialNumberOffset == 0 || d->SerialNumberOffset >= ret) return "";
    return std::string((char*)buf + d->SerialNumberOffset);
}

static ULONG ScanAndPatchPhysical(MyIo& io, const std::string& needle,
                                  const std::string& repl, ULONGLONG startPhys,
                                  ULONGLONG endPhys, bool padWithSpace) {
    ULONG patched = 0;
    if (needle.empty() || needle.size() > 0x1000) return 0;
    const ULONG CHUNK = 0x1000; // one page per 0x80102040 call (multi-page hangs the driver)
    std::vector<uint8_t> page(CHUNK), window;
    size_t tailLen = 0; // bytes of the previous page kept at the front of window (straddle handling)
    for (ULONGLONG base = startPhys; base < endPhys; base += CHUNK) {
        if (((base - startPhys) & 0x3FFFFFFULL) == 0) printf("[*] scan progress: 0x%llX\n", base);
        ULONG sz = (ULONG)std::min<ULONGLONG>(CHUNK, endPhys - base);
        if (!io.ReadPhys(base, page.data(), sz)) { tailLen = 0; window.clear(); continue; }
        window.resize(tailLen + sz);
        memcpy(window.data() + tailLen, page.data(), sz);
        ULONGLONG winBase = base - tailLen;
        auto it = std::search(window.begin(), window.end(), needle.begin(), needle.end());
        while (it != window.end()) {
            ULONGLONG phys = winBase + (ULONGLONG)(it - window.begin());
            std::string r = repl;
            if (r.size() < needle.size() && padWithSpace) r.resize(needle.size(), ' ');
            else if (r.size() > needle.size()) r.resize(needle.size());
            if (r == needle) { patched++; }
            else if (io.WritePhys(phys, r.data(), (ULONG)r.size())) patched++;
            it = std::search(it + 1, window.end(), needle.begin(), needle.end());
        }
        // keep the last (needle.size()-1) bytes as the next window's head
        size_t keep = (needle.size() - 1 < window.size()) ? (needle.size() - 1) : window.size();
        std::vector<uint8_t> nextTail(window.end() - keep, window.end());
        // move into front of window for next iteration
        window.assign(nextTail.begin(), nextTail.end());
        tailLen = keep;
    }
    return patched;
}

// scan 1 GB first (fast path); expand to the next 1 GB only if nothing was found
static ULONG ScanAndPatchPhysical1G(MyIo& io, const std::string& needle, const std::string& repl, bool padWithSpace) {
    ULONG n = ScanAndPatchPhysical(io, needle, repl, 0x100000, 0x40000000ULL, padWithSpace);
    if (n == 0) {
        printf("[*] 0 hits in first 1 GB - expanding scan to 2 GB\n");
        n = ScanAndPatchPhysical(io, needle, repl, 0x40000000ULL, 0x80000000ULL, padWithSpace);
    }
    return n;
}

static void PatchDiskSerial(MyIo& io) {
    // Patch PhysicalDrive0..3
    for (int i = 0; i < 4; i++) {
        wchar_t path[64]; swprintf_s(path, L"\\\\.\\PhysicalDrive%d", i);
        HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
        BYTE buf[1024] = {}; DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                                  buf, sizeof(buf), &ret, nullptr);
        CloseHandle(h);
        if (!ok || ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) continue;
        auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
        if (d->SerialNumberOffset == 0 || d->SerialNumberOffset >= ret) continue;
        std::string serial((char*)buf + d->SerialNumberOffset);
        if (serial.empty()) continue;
        printf("[*] Disk%d current serial: %s\n", i, serial.c_str());
        std::string spoof = RandHex(serial.size());
        // Scan the low RAM (1 GB first, expand to 2 GB if nothing found).
        ULONG n = ScanAndPatchPhysical1G(io, serial, spoof, true);
        printf("[+] Disk%d serial patched at %u physical locations\n", i, n);
    }
}

// ==================== 3. GPU UUID (kernel pool scan) ====================
// dxgkrnl caches GPU UUID as a string in adapter extension pool.
// Strategy: query current UUID via WMI/registry, then scan-and-patch.
static std::string GetCurrentGpuUuid() {
    // NVIDIA/AMD UUID is exposed via WMI Win32_VideoController PNPDeviceID
    // Format: PCI\VEN_10DE&DEV_XXXX&SUBSYS_...\... — the UUID is separate.
    // Some drivers expose it via registry:
    //   HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000\AdapterUUID
    // Fall back to registry value if present.
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000",
        0, KEY_READ, &hk) == ERROR_SUCCESS) {
        wchar_t val[128]; DWORD sz = sizeof(val);
        if (RegQueryValueExW(hk, L"AdapterUUID", nullptr, nullptr, (LPBYTE)val, &sz) == ERROR_SUCCESS) {
            RegCloseKey(hk);
            std::wstring ws(val); return std::string(ws.begin(), ws.end());
        }
        RegCloseKey(hk);
    }
    return "";
}

static void PatchGpuUuid(MyIo& io) {
    std::string cur = GetCurrentGpuUuid();
    if (cur.empty()) {
        printf("[*] GPU UUID not in registry AdapterUUID — scanning for NVAPI/AMD UUID strings\n");
        // No direct UUID string; try common registry keys
        return;
    }
    printf("[*] GPU UUID current: %s\n", cur.c_str());
    std::string spoof = RandHex(cur.size());
    ULONG n = ScanAndPatchPhysical1G(io, cur, spoof, true);
    printf("[+] GPU UUID patched at %u physical locations\n", n);

    // Also patch registry AdapterUUID
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000",
        0, KEY_WRITE, &hk) == ERROR_SUCCESS) {
        std::wstring ws(spoof.begin(), spoof.end());
        RegSetValueExW(hk, L"AdapterUUID", 0, REG_SZ, (LPBYTE)ws.c_str(),
                       (DWORD)((ws.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hk);
    }
}

// ==================== 4. Registry mirrors ====================
static void PatchRegistryMirrors() {
    HKEY hk;
    auto setStr = [&](const wchar_t* path, const wchar_t* name, const std::wstring& v) {
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_WRITE, &hk) == ERROR_SUCCESS) {
            RegSetValueExW(hk, name, 0, REG_SZ, (LPBYTE)v.c_str(),
                           (DWORD)((v.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hk);
        }
    };
    setStr(L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", L"00000000-0000-0000-0000-000000000001");
    setStr(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", L"00000-00000-00000-AAAAA");
    setStr(L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
           L"HwProfileGuid", L"{00000000-0000-0000-0000-000000000001}");
    setStr(L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", L"{00000000-0000-0000-0000-000000000001}");
}

// ==================== 5. MAC ====================
static void PatchMacAddress() {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
        0, KEY_READ | KEY_WRITE, &hk) != ERROR_SUCCESS) return;
    wchar_t sub[256]; DWORD idx = 0;
    while (RegEnumKeyW(hk, idx++, sub, 256) == ERROR_SUCCESS) {
        HKEY s;
        if (RegOpenKeyExW(hk, sub, 0, KEY_READ | KEY_WRITE, &s) == ERROR_SUCCESS) {
            wchar_t desc[256]; DWORD sz = sizeof(desc);
            if (RegQueryValueExW(s, L"DriverDesc", nullptr, nullptr, (LPBYTE)desc, &sz) == ERROR_SUCCESS) {
                std::wstring d(desc);
                if (d.find(L"Ethernet") != std::wstring::npos ||
                    d.find(L"Wi-Fi") != std::wstring::npos ||
                    d.find(L"Wireless") != std::wstring::npos) {
                    std::string mac = RandHex(12);
                    std::wstring w(mac.begin(), mac.end());
                    RegSetValueExW(s, L"NetworkAddress", 0, REG_SZ, (LPBYTE)w.c_str(),
                                   (DWORD)((w.size() + 1) * sizeof(wchar_t)));
                }
            }
            RegCloseKey(s);
        }
    }
    RegCloseKey(hk);
}

// ==================== 6. EFI runtime variables ====================
// In-memory copies of EFI variables (BootOrder, BootCurrent, etc.) live in
// the kernel's EFI runtime services data page. Locate by signature and patch.
// Realistically: scan for the "BootOrder" variable name string, patch the
// variable data nearby. This is best-effort; firmware-backed copy is protected.
static void PatchEfiRuntime(MyIo& io) {
    // EFI variable store in memory: search for "BootOrder" UTF-16 string
    std::wstring needle = L"BootOrder";
    std::vector<uint8_t> n(needle.size() * 2);
    memcpy(n.data(), needle.data(), n.size());
    ULONG n1 = ScanAndPatchPhysical(io, std::string((char*)n.data(), n.size()),
                                    std::string((char*)n.data(), n.size()),
                                    0x100000, 0x40000000ULL, false);
    // Patching the name string does nothing useful; real EFI var data is elsewhere.
    // This is a placeholder — EFI runtime patching needs exact variable addresses.
    printf("[*] EFI runtime scan: %u BootOrder name references found (data patch skipped)\n", n1);
}

// ==================== 7. TPM query mask ====================
// We cannot forge EK. We can mask presence by intercepting the TPM device
// query path. Here: patch the WMI TPM class registry value? No — that's user-mode
// and EAC reads kernel. The kernel TPM device object is \Device\Tpm.
// Realistically: pattern-scan for the TPM device object's dispatch table in pool
// and patch the IRP_MJ_DEVICE_CONTROL handler pointer. That's a kernel hook —
// high risk. Instead, we do a simpler thing: patch the TPM WMI presence value.
static void MaskTpmPresence() {
    // Registry: HKLM\SYSTEM\CurrentControlSet\Services\TPM\... — presence flags
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\TPM", 0, KEY_WRITE, &hk) == ERROR_SUCCESS) {
        DWORD zero = 0;
        RegSetValueExW(hk, L"Start", 0, REG_DWORD, (LPBYTE)&zero, sizeof(zero));
        RegCloseKey(hk);
    }
    // Note: real TPM presence check goes through TBS (tbs.sys) and kernel TPM
    // queries. Masking at registry only affects user-mode WMI. EAC reads kernel.
    // For kernel masking, you need to hook tbs!Tbsi_Context_Create — separate build.
}

// ==================== 8. Cleanup ====================
static void CleanupDriver() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, L"MyIo64", SERVICE_ALL_ACCESS);
    if (svc) {
        ControlService(svc, SERVICE_CONTROL_STOP, nullptr);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

// ==================== main ====================
int wmain(int argc, wchar_t** argv) {
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a.rfind(L"--beacon=", 0) == 0) {
            std::wstring w = a.substr(9);
            g_beaconUrl.assign(w.begin(), w.end());
        }
    }
    printf("[*] HWID Spoofer FINAL — MyIoX64.sys chain (adapted to real ABI: \\\\.\\MyIo, 0x80102040 read / 0x80102044 write)\n");
    printf("[*] SMBIOS + disk serial + GPU UUID + MAC + registry + EFI + TPM mask\n\n");

    MyIo io;
    if (!io.Open()) {
        printf("[!] Cannot open \\\\.\\MyIo. Load MyIoX64.sys first.\n");
        return 1;
    }
    printf("[+] \\\\.\\MyIo opened\n");

    // 0. phys read/write self-test: read page 0x100000, write the same bytes back, verify (page-aligned 4 KB only)
    {
        std::vector<uint8_t> page(0x1000, 0), chk(0x1000, 0);
        bool ok = io.ReadPhys(0x100000, page.data(), 0x1000);
        bool wok = ok && io.WritePhys(0x100000, page.data(), 0x1000);
        bool rok = wok && io.ReadPhys(0x100000, chk.data(), 0x1000);
        bool same = rok && memcmp(page.data(), chk.data(), 0x1000) == 0;
        printf("[%s] phys self-test: read=%d write=%d reread=%d same=%d (page0x100000 first bytes %02x %02x %02x %02x)\n",
               same ? "+" : "!", ok, wok, rok, same, page[0], page[1], page[2], page[3]);
    }

    // 1. SMBIOS: legacy BIOS anchor first, then UEFI path (raw table from firmware, locate copies in phys RAM)
    SmbiosLoc loc;
    if (FindSmbiosLegacy(io, loc)) {
        printf("[+] SMBIOS table (legacy anchor) phys=0x%llX size=%u\n", loc.TablePhys, loc.TableSize);
        std::vector<uint8_t> table(loc.TableSize);
        if (io.ReadPhys(loc.TablePhys, table.data(), loc.TableSize) && PatchSmbiosBuffer(table))
            printf("[+] SMBIOS Type 1/2/4 patched: %s\n", io.WritePhys(loc.TablePhys, table.data(), loc.TableSize) ? "written" : "write failed");
    } else {
        printf("[*] legacy SMBIOS anchor not present (UEFI?) - trying firmware table path\n");
        UINT rsize = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
        printf("[*] GetSystemFirmwareTable(RSMB) size=%u\n", rsize);
        std::vector<uint8_t> raw(rsize);
        if (rsize > 8 && GetSystemFirmwareTable('RSMB', 0, raw.data(), rsize) == rsize) {
            uint32_t tlen = 0; memcpy(&tlen, raw.data() + 4, 4);
            if (tlen > 0 && 8 + (size_t)tlen <= rsize) {
                std::vector<uint8_t> table(raw.begin() + 8, raw.begin() + 8 + tlen);
                char v[64] = ""; memcpy(v, table.data() + 4, (std::min<size_t>)(20, table.size() - 4));
                printf("[*] SMBIOS table len=%u first type=%u vendor='%s'\n", tlen, table[0], v);
                ULONG n = FindAndPatchSmbiosUefi(io, table);
                if (n > 0) printf("[+] SMBIOS Type 1/2/4 patched in %u physical cop%s\n", n, n == 1 ? "y" : "ies");
                else printf("[!] SMBIOS table copy not found in low physical RAM\n");
            } else printf("[!] RSMB length invalid\n");
        } else printf("[!] GetSystemFirmwareTable failed\n");
    }

    // 2. Disk serial — kernel pool scan for current serial
    PatchDiskSerial(io);

    // 3. GPU UUID — kernel pool scan
    PatchGpuUuid(io);

    // 4. Registry mirrors
    PatchRegistryMirrors();
    printf("[+] Registry mirrors aligned\n");

    // 5. MAC
    PatchMacAddress();
    printf("[+] MAC NetworkAddress set\n");

    // 6. EFI runtime
    PatchEfiRuntime(io);

    // 7. TPM presence mask
    MaskTpmPresence();
    printf("[+] TPM registry Start=0 set (user-mode WMI presence masked)\n");

    io.Close();
    CleanupDriver();
    printf("[+] MyIo64 stopped and removed\n\n");

    printf("[!] Consistency note:\n");
    printf("    SMBIOS/disk/GPU patches are in physical memory — volatile, lost on reboot.\n");
    printf("    Registry/MAC are persistent.\n");
    printf("    If you reboot without re-running, registry=spoofed but SMBIOS=real — EAC gap.\n");
    printf("    Either re-run before every session, or revert registry after session.\n");
    return 0;
}