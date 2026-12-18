// language: C++, file: spoofer_verify.cpp, target: Windows x64 (mingw-w64 static)
// v5 verify build: no physical scanning. Patches the layers reachable without the phys primitive
// (registry mirrors, MAC NetworkAddress, TPM Start, GPU AdapterUUID registry) and verifies each through
// independent read paths (registry readback, GetAdaptersAddresses, IOCTL_STORAGE_QUERY_PROPERTY, ATA IDENTIFY,
// GetSystemFirmwareTable RSMB). Anything not patchable is reported as NOT PATCHED / FAIL, never as PASS.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <iptypes.h>
#include <ipifcons.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <vector>
#include <string>
#include <algorithm>

static std::string S(const std::wstring& w) {
    if (w.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return std::string();
    std::string s; s.resize(need);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], need, nullptr, nullptr);
    return s;
}
static void P(const char* fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fputs(buf, stdout); fflush(stdout);
}

static std::wstring RegGetStr(const wchar_t* path, const wchar_t* name) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return L"";
    wchar_t buf[512]; DWORD sz = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)buf, &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return L"";
    buf[(sz / 2 < 511) ? (sz / 2) : 511] = 0;
    return buf;
}
static bool RegSetStr(const wchar_t* path, const wchar_t* name, const std::wstring& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_WRITE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk);
    return r == ERROR_SUCCESS;
}
static DWORD RegGetDword(const wchar_t* path, const wchar_t* name, bool& ok) {
    HKEY hk; ok = false;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return 0;
    DWORD v = 0, sz = sizeof(v), type = 0;
    LONG r = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)&v, &sz);
    RegCloseKey(hk);
    if (r == ERROR_SUCCESS && type == REG_DWORD) ok = true;
    return v;
}
static bool RegSetDword(const wchar_t* path, const wchar_t* name, DWORD v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_WRITE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk);
    return r == ERROR_SUCCESS;
}

// ---------- disk serial via IOCTL_STORAGE_QUERY_PROPERTY ----------
static std::string DiskSerialProp(int drive) {
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", drive);
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    BYTE buf[1024] = {}; DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &ret, nullptr);
    CloseHandle(h);
    if (!ok || ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return "";
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    if (d->SerialNumberOffset == 0 || d->SerialNumberOffset >= ret) return "";
    return std::string((char*)buf + d->SerialNumberOffset);
}

// ---------- disk serial via ATA PASS-THROUGH IDENTIFY DEVICE (0xEC) ----------
#ifndef IOCTL_ATA_PASS_THROUGH
#define IOCTL_ATA_PASS_THROUGH 0x4D02C
#endif
#ifndef ATA_FLAGS_DRDY_REQUIRED
#define ATA_FLAGS_DRDY_REQUIRED 0x01
#define ATA_FLAGS_DATA_IN       0x02
#endif
struct AtaPtEx {
    USHORT Length; USHORT AtaFlags; UCHAR PathId; UCHAR TargetId; UCHAR Lun; UCHAR ReservedAsUchar;
    ULONG DataTransferLength; ULONG TimeOutValue; ULONG ReservedAsUlong; ULONG_PTR DataBufferOffset;
    UCHAR PreviousTaskFile[8]; UCHAR CurrentTaskFile[8];
};
static std::string DiskSerialAta(int drive, std::string& errOut) {
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", drive);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { errOut = "open_failed"; return ""; }
    const ULONG structSz = (ULONG)sizeof(AtaPtEx);
    std::vector<BYTE> buf(structSz + 512 + 64, 0);
    auto* pt = (AtaPtEx*)buf.data();
    pt->Length = structSz;
    pt->AtaFlags = ATA_FLAGS_DRDY_REQUIRED | ATA_FLAGS_DATA_IN;
    pt->DataTransferLength = 512;
    pt->TimeOutValue = 10;
    pt->DataBufferOffset = structSz;
    pt->CurrentTaskFile[0] = 0xEC; // IDENTIFY DEVICE
    pt->CurrentTaskFile[1] = 0;
    pt->CurrentTaskFile[2] = 0; pt->CurrentTaskFile[3] = 0; pt->CurrentTaskFile[4] = 0;
    pt->CurrentTaskFile[5] = 0; pt->CurrentTaskFile[6] = 0x40; // LBA mid
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_ATA_PASS_THROUGH, buf.data(), (DWORD)buf.size(), buf.data(), (DWORD)buf.size(), &ret, nullptr);
    DWORD e = GetLastError();
    CloseHandle(h);
    if (!ok) { char b[64]; snprintf(b, sizeof(b), "ioctl_err_%lu", e); errOut = b; return ""; }
    const BYTE* id = buf.data() + structSz;
    std::string serial;
    for (int i = 0; i < 20; i += 2) { serial += (char)id[20 + i + 1]; serial += (char)id[20 + i]; }
    while (!serial.empty() && (serial.back() == ' ' || serial.back() == 0)) serial.pop_back();
    while (!serial.empty() && (serial.front() == ' ' || serial.front() == 0)) serial.erase(serial.begin());
    errOut = "ok";
    return serial;
}

// ---------- MAC via GetAdaptersAddresses ----------
struct MacInfo { std::wstring name; std::wstring desc; std::wstring guid; std::string mac; };
static std::vector<MacInfo> EnumerateMacs() {
    std::vector<MacInfo> out;
    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &sz);
    if (sz == 0) return out;
    std::vector<BYTE> buf(sz);
    auto* addrs = (IP_ADAPTER_ADDRESSES*)buf.data();
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, addrs, &sz) != NO_ERROR) return out;
    for (auto* a = addrs; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->PhysicalAddressLength == 0 && a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        MacInfo m; m.name = a->FriendlyName ? a->FriendlyName : L"(unnamed)";
        m.desc = a->Description ? std::wstring(a->Description) : L"";
        m.guid = a->AdapterName ? std::wstring(a->AdapterName, a->AdapterName + strlen(a->AdapterName)) : L"";
        char b[3];
        for (ULONG i = 0; i < a->PhysicalAddressLength; i++) { snprintf(b, 3, "%02X", a->PhysicalAddress[i]); m.mac += b; }
        out.push_back(m);
    }
    return out;
}

// ---------- registry MAC config (NetworkAddress) under the NIC class ----------
struct NicReg { std::wstring key; std::wstring desc; std::wstring netAddr; std::wstring guid; };
static std::vector<NicReg> EnumerateNicReg() {
    std::vector<NicReg> out;
    HKEY hk;
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    wchar_t sub[256]; DWORD idx = 0;
    while (RegEnumKeyW(hk, idx++, sub, 256) == ERROR_SUCCESS) {
        std::wstring path = std::wstring(base) + L"\\" + sub;
        std::wstring desc = RegGetStr(path.c_str(), L"DriverDesc");
        if (desc.empty()) continue;
        NicReg n; n.key = sub; n.desc = desc; n.netAddr = RegGetStr(path.c_str(), L"NetworkAddress");
        n.guid = RegGetStr(path.c_str(), L"NetCfgInstanceId");
        out.push_back(n);
    }
    RegCloseKey(hk);
    return out;
}
// v6 filter: match every real/Virtual NIC driver desc, skip pseudo devices (kernel debug, switch extension,
// WAN miniport / tunnel / loopback). Previous filter only matched Ethernet/Wi-Fi/Wireless and missed
// "Microsoft Hyper-V Network Adapter" / "Mellanox ConnectX-5 Ex Virtual Adapter" / "Hyper-V Virtual Ethernet Adapter".
static bool IsRealNicDesc(const std::wstring& d) {
    static const wchar_t* skip[] = { L"Kernel Debug", L"Virtual Switch Extension", L"WAN Miniport", L"LightWeight",
        L"Teredo", L"Tunneling", L"Loopback", L"IP-Tunnel", L"PPTP", L"L2TP", L"SSTP", L"IKEv2", L"PPP", L"6LoWPAN", nullptr };
    for (int i = 0; skip[i]; i++) if (d.find(skip[i]) != std::wstring::npos) return false;
    static const wchar_t* keep[] = { L"Ethernet", L"Wi-Fi", L"Wireless", L"802.11", L"Mellanox", L"ConnectX", L"Hyper-V Network",
        L"Hyper-V Virtual Ethernet", L"Azure Network Adapter", L"NetVSC", L"Realtek", L"Intel", L"Broadcom", L"Atheros", L"Marvell", L"Qualcomm",
        L"NVIDIA", L"Killer", L"Rivet", L"Virtio", L"Xen", L"VMware", L"VirtualBox", L"DEC", L"TAP", nullptr };
    for (int i = 0; keep[i]; i++) if (d.find(keep[i]) != std::wstring::npos) return true;
    return false;
}

// ---------- SMBIOS raw table parse (RSMB) ----------
static std::string GuidStr(const uint8_t* u) {
    char b[64];
    snprintf(b, sizeof(b), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        *(const uint32_t*)u, *(const uint16_t*)(u + 4), *(const uint16_t*)(u + 6),
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return b;
}
static std::string SmbiosString(const std::vector<uint8_t>& t, size_t strStart, uint8_t idx) {
    if (idx == 0) return "";
    size_t p = strStart; uint8_t cur = 1;
    while (p < t.size()) {
        size_t e = p; while (e < t.size() && t[e] != 0) e++;
        if (cur == idx) return std::string((const char*)t.data() + p, e - p);
        cur++; p = e + 1;
        if (p < t.size() && t[p] == 0) break;
    }
    return "";
}
static void PrintSmbiosInfo() {
    UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    std::vector<uint8_t> raw(sz);
    if (sz <= 8 || GetSystemFirmwareTable('RSMB', 0, raw.data(), sz) != sz) { P("SMBIOS RSMB unavailable\n"); return; }
    uint32_t len = *(uint32_t*)(raw.data() + 4);
    if (8 + (size_t)len > raw.size()) { P("SMBIOS RSMB bad len\n"); return; }
    std::vector<uint8_t> t(raw.begin() + 8, raw.begin() + 8 + len);
    size_t off = 0; std::string uuid, serial, sku, bbSerial;
    while (off + 4 <= t.size()) {
        uint8_t type = t[off], slen = t[off + 1];
        if (slen < 4) break;
        size_t strStart = off + slen;
        size_t next = strStart;
        while (next + 1 < t.size() && !(t[next] == 0 && t[next + 1] == 0)) next++;
        next += 2;
        if (type == 1 && slen >= 0x1A) {
            uuid = GuidStr(&t[off + 0x08]);
            serial = SmbiosString(t, strStart, t[off + 0x07]); // SMBIOS Type 1: serial idx 0x07, uuid 0x08, wakeup 0x18, sku 0x19
            sku = SmbiosString(t, strStart, t[off + 0x19]);
        } else if (type == 2 && slen >= 0x08) {
            bbSerial = SmbiosString(t, strStart, t[off + 0x07]);
        }
        if (type == 127) break;
        off = next;
    }
    P("SMBIOS RSMB (in-memory table read by OS): type1.uuid=%s type1.serial=%s type1.sku=%s type2.serial=%s\n",
      uuid.c_str(), serial.c_str(), sku.c_str(), bbSerial.c_str());
}

// ==================== main ====================
int wmain() {
    const wchar_t* REG_MG = L"SOFTWARE\\Microsoft\\Cryptography";
    const wchar_t* REG_PI = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    const wchar_t* REG_HP = L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
    const wchar_t* REG_MI = L"SOFTWARE\\Microsoft\\SQMClient";
    const wchar_t* REG_GPU = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000";
    const wchar_t* REG_TPM = L"SYSTEM\\CurrentControlSet\\Services\\TPM";
    const wchar_t* REG_NIC = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

    P("===== SPOOFER VERIFY BUILD (no physical scan) =====\n");
    P("--- BEFORE ---\n");
    P("BEFORE Registry MachineGuid=%s\n", S(RegGetStr(REG_MG, L"MachineGuid")).c_str());
    P("BEFORE Registry ProductId=%s\n", S(RegGetStr(REG_PI, L"ProductId")).c_str());
    P("BEFORE Registry HwProfileGuid=%s\n", S(RegGetStr(REG_HP, L"HwProfileGuid")).c_str());
    P("BEFORE Registry MachineId=%s\n", S(RegGetStr(REG_MI, L"MachineId")).c_str());
    P("BEFORE Registry GPU AdapterUUID='%s'\n", S(RegGetStr(REG_GPU, L"AdapterUUID")).c_str());
    bool tpmOk = false; DWORD tpmBefore = RegGetDword(REG_TPM, L"Start", tpmOk);
    P("BEFORE Registry TPM Start=%lu (present=%d)\n", tpmBefore, (int)tpmOk);
    for (auto& m : EnumerateMacs()) P("BEFORE MAC(current) adapter='%s' mac=%s\n", S(m.name).c_str(), m.mac.c_str());
    for (auto& n : EnumerateNicReg()) P("BEFORE NIC reg key=%s desc='%s' NetworkAddress='%s'\n", S(n.key).c_str(), S(n.desc).c_str(), S(n.netAddr).c_str());
    for (int i = 0; i < 4; i++) {
        std::string s = DiskSerialProp(i);
        if (!s.empty()) { std::string e; std::string a = DiskSerialAta(i, e); P("BEFORE Disk%d serial PROP=%s ATA=%s(%s)\n", i, s.c_str(), a.c_str(), e.c_str()); }
    }
    PrintSmbiosInfo();

    P("--- PATCH ---\n");
    const std::wstring SPOOF_MG = L"00000000-0000-0000-0000-000000000001";
    const std::wstring SPOOF_PI = L"00000-00000-00000-AAAAA";
    const std::wstring SPOOF_HP = L"{00000000-0000-0000-0000-000000000001}";
    const std::wstring SPOOF_MI = L"{00000000-0000-0000-0000-000000000001}";
    const std::wstring SPOOF_GPU = L"SPOOF-GPU-UUID-00000001";
    P("PATCH MachineGuid -> %s : %s\n", S(SPOOF_MG).c_str(), RegSetStr(REG_MG, L"MachineGuid", SPOOF_MG) ? "write_ok" : "write_FAIL");
    P("PATCH ProductId -> %s : %s\n", S(SPOOF_PI).c_str(), RegSetStr(REG_PI, L"ProductId", SPOOF_PI) ? "write_ok" : "write_FAIL");
    P("PATCH HwProfileGuid -> %s : %s\n", S(SPOOF_HP).c_str(), RegSetStr(REG_HP, L"HwProfileGuid", SPOOF_HP) ? "write_ok" : "write_FAIL");
    P("PATCH MachineId -> %s : %s\n", S(SPOOF_MI).c_str(), RegSetStr(REG_MI, L"MachineId", SPOOF_MI) ? "write_ok" : "write_FAIL");
    P("PATCH GPU AdapterUUID -> %s : %s\n", S(SPOOF_GPU).c_str(), RegSetStr(REG_GPU, L"AdapterUUID", SPOOF_GPU) ? "write_ok" : "write_FAIL");
    if (tpmOk) P("PATCH TPM Start=0 : %s\n", RegSetDword(REG_TPM, L"Start", 0) ? "write_ok" : "write_FAIL");
    std::vector<std::pair<std::wstring, std::wstring>> nicPatched;
    for (auto& n : EnumerateNicReg()) {
        if (!IsRealNicDesc(n.desc)) { P("SKIP NIC key=%s desc='%s' (pseudo/non-NIC)\n", S(n.key).c_str(), S(n.desc).c_str()); continue; }
        wchar_t suffix[8]; swprintf(suffix, 8, L"%04X", (unsigned)(nicPatched.size() & 0xFFFF));
        std::wstring mac = std::wstring(L"02A1B2C3") + suffix; // 12 hex, locally administered unicast
        std::wstring path = std::wstring(REG_NIC) + L"\\" + n.key;
        bool ok = RegSetStr(path.c_str(), L"NetworkAddress", mac);
        P("PATCH NIC key=%s desc='%s' guid=%s NetworkAddress=%s : %s\n", S(n.key).c_str(), S(n.desc).c_str(), S(n.guid).c_str(), S(mac).c_str(), ok ? "write_ok" : "write_FAIL");
        nicPatched.push_back({ n.key, mac });
    }

    P("--- AFTER / VERIFY ---\n");
    auto chk = [&](const char* label, const wchar_t* path, const wchar_t* name, const std::wstring& exp) {
        std::wstring got = RegGetStr(path, name);
        P("VERIFY REGISTRY %s: readback='%s' expected='%s' => %s\n", label, S(got).c_str(), S(exp).c_str(), got == exp ? "PASS" : "FAIL");
    };
    chk("MachineGuid", REG_MG, L"MachineGuid", SPOOF_MG);
    chk("ProductId", REG_PI, L"ProductId", SPOOF_PI);
    chk("HwProfileGuid", REG_HP, L"HwProfileGuid", SPOOF_HP);
    chk("MachineId", REG_MI, L"MachineId", SPOOF_MI);
    chk("GPU.AdapterUUID", REG_GPU, L"AdapterUUID", SPOOF_GPU);
    {
        bool ok = false; DWORD v = RegGetDword(REG_TPM, L"Start", ok);
        P("VERIFY REGISTRY TPM.Start: readback=%lu (present=%d) expected=0 => %s\n", v, (int)ok, (ok && v == 0) ? "PASS" : "FAIL");
    }
    P("-- MAC paths --\n");
    struct NicExp { std::wstring key, guid, mac; };
    std::vector<NicExp> nicExp;
    for (auto& n : EnumerateNicReg()) {
        P("VERIFY NICREG key=%s desc='%s' guid=%s NetworkAddress='%s'\n", S(n.key).c_str(), S(n.desc).c_str(), S(n.guid).c_str(), S(n.netAddr).c_str());
        for (auto& np : nicPatched) if (np.first == n.key) nicExp.push_back({ n.key, n.guid, np.second });
    }
    for (auto& m : EnumerateMacs()) {
        std::string exp;
        for (auto& e : nicExp) if (!e.guid.empty() && _wcsicmp(e.guid.c_str(), m.guid.c_str()) == 0) { exp = S(e.mac); break; }
        std::string up = m.mac; for (auto& c : up) c = (char)toupper((unsigned char)c);
        const char* verdict = exp.empty() ? "NO_REG_MATCH" : (up == exp ? "PASS" : "PENDING(registry set, OID still old until adapter restart)");
        P("VERIFY MAC path=GetAdaptersAddresses adapter='%s' desc='%s' guid=%s current=%s registry_expected=%s => %s\n",
          S(m.name).c_str(), S(m.desc).c_str(), S(m.guid).c_str(), m.mac.c_str(), exp.empty() ? "(none)" : exp.c_str(), verdict);
    }
    for (auto& np : nicPatched) {
        std::wstring path = std::wstring(REG_NIC) + L"\\" + np.first;
        std::wstring got = RegGetStr(path.c_str(), L"NetworkAddress");
        P("VERIFY MAC path=registry.NetworkAddress key=%s readback='%s' expected='%s' => %s\n", S(np.first).c_str(), S(got).c_str(), S(np.second).c_str(), got == np.second ? "PASS" : "FAIL");
    }
    P("-- DISK paths --\n");
    for (int i = 0; i < 4; i++) {
        std::string s = DiskSerialProp(i);
        if (s.empty()) continue;
        std::string e; std::string a = DiskSerialAta(i, e);
        std::string st = a.empty() ? ("ATA:" + e) : (a == s ? "ATA==PROP MATCH" : "ATA!=PROP DIFF");
        P("VERIFY DISK Disk%d path=IOCTL_STORAGE_QUERY_PROPERTY serial=%s | path=ATA_PASS_THROUGH serial=%s (%s) => %s (patched=NO: physical scan blocked)\n",
          i, s.c_str(), a.c_str(), e.c_str(), st.c_str());
    }
    P("-- SMBIOS --\n");
    PrintSmbiosInfo();
    P("VERIFY SMBIOS: patch NOT APPLIED (physical scan ceiling) — compare RSMB values above with WMI values printed by the workflow\n");
    P("===== DONE =====\n");
    return 0;
}
