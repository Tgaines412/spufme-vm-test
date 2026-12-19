// language: C++, file: common.h, target: Windows x64 (mingw-w64 static)
// Shared support for spufme_boot.exe and revert.exe: profile (DPAPI machine-scope encrypted),
// registry/string helpers, NIC + SMBIOS helpers. No driver calls in this header.
#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include <iptypes.h>
#include <ipifcons.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

// ---------------- logging ----------------
static std::vector<std::string> g_log;
static void Add(const char* fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    g_log.push_back(buf);
}
static void Emit() {
    for (auto& l : g_log) { fputs(l.c_str(), stdout); fputs("\n", stdout); }
    fflush(stdout);
}
static std::string S(const std::wstring& w) {
    if (w.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s; if (need > 0) { s.resize(need); WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], need, nullptr, nullptr); }
    return s;
}
static std::wstring W(const std::string& s) {
    if (s.empty()) return std::wstring();
    int need = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w; if (need > 0) { w.resize(need); MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], need); }
    return w;
}

// ---------------- registry ----------------
static bool RegGetStr(const wchar_t* path, const wchar_t* name, std::wstring& out) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    wchar_t buf[1024]; DWORD sz = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)buf, &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    buf[(sz / 2 < 1023) ? (sz / 2) : 1023] = 0; out = buf; return true;
}
static bool RegSetStr(const wchar_t* path, const wchar_t* name, const std::wstring& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegGetDword(const wchar_t* path, const wchar_t* name, DWORD& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD sz = sizeof(v), type = 0; LONG r = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)&v, &sz);
    RegCloseKey(hk); return r == ERROR_SUCCESS && type == REG_DWORD;
}
static bool RegSetDword(const wchar_t* path, const wchar_t* name, DWORD v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegGetBin(const wchar_t* path, const wchar_t* name, std::vector<uint8_t>& out) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD sz = 0, type = 0;
    if (RegQueryValueExW(hk, name, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || type != REG_BINARY) { RegCloseKey(hk); return false; }
    out.resize(sz);
    LONG r = RegQueryValueExW(hk, name, nullptr, &type, out.data(), &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS) { out.clear(); return false; }
    out.resize(sz); return true;
}
static bool RegSetBin(const wchar_t* path, const wchar_t* name, const std::vector<uint8_t>& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_BINARY, v.data(), (DWORD)v.size());
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegDelVal(const wchar_t* path, const wchar_t* name) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegDeleteValueW(hk, name);
    RegCloseKey(hk); return r == ERROR_SUCCESS;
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
    SmbInfo r; size_t off = 0;
    while (off + 4 <= t.size()) {
        uint8_t type = t[off], slen = t[off + 1];
        if (slen < 4) break;
        size_t strStart = off + slen; if (strStart > t.size()) break;
        if (type == 1 && r.type1 < 0) r.type1 = (int)off;
        else if (type == 2 && r.type2 < 0) r.type2 = (int)off;
        else if (type == 4 && r.type4 < 0) r.type4 = (int)off;
        if (type == 127) { r.ok = true; break; }
        size_t next = strStart;
        while (next + 1 < t.size() && !(t[next] == 0 && t[next + 1] == 0)) next++;
        next += 2; if (next <= off) break; off = next;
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
// Same transform as the session spoofer: fixed UUID + SpoofSameLen on Type 1 serial/SKU, Type 2 serial, Type 4 serial.
// Source structure header is type/len/handle(2): Type 1 serial idx 0x07, uuid 0x08..0x17, wakeup 0x18, sku 0x19;
// Type 2 serial idx 0x07; Type 4 serial idx 0x20.
static bool PatchSmbiosTableCopy(std::vector<uint8_t>& t) {
    SmbInfo s = WalkSmbios(t);
    if (s.type1 < 0) return false;
    uint8_t newUuid[16] = { 0x44,0x33,0x22,0x11, 0x66,0x55, 0x88,0x77, 0x99,0xaa, 0xbb,0xcc,0xdd,0xee,0xff,0x01 };
    memcpy(&t[s.type1 + 0x08], newUuid, 16);
    auto ps = [&](int off, uint8_t idxField) {
        if (off < 0) return;
        uint8_t idx = t[off + idxField]; if (!idx) return;
        size_t l = 0, o = SmbStrOff(t, off + t[off + 1], idx, l); if (o == (size_t)-1) return;
        std::string cur((const char*)t.data() + o, l), rep = SpoofSameLen(cur);
        if (!rep.empty()) memcpy(&t[o], rep.data(), l);
    };
    ps(s.type1, 0x07); ps(s.type1, 0x19); ps(s.type2, 0x07); ps(s.type4, 0x20);
    return true;
}
static void SmbSummary(const char* label, const std::vector<uint8_t>& t, const SmbInfo& si) {
    std::string uuid = "?", t1ser = "?", t1sku = "?", t2ser = "?", t4ser = "?";
    if (si.type1 >= 0) {
        const uint8_t* p = t.data() + si.type1; uuid = GuidStr(p + 0x08);
        size_t l = 0, o;
        o = SmbStrOff(t, si.type1 + p[1], p[0x07], l); if (o != (size_t)-1) t1ser.assign((const char*)t.data() + o, l);
        o = SmbStrOff(t, si.type1 + p[1], p[0x19], l); if (o != (size_t)-1) t1sku.assign((const char*)t.data() + o, l);
    }
    if (si.type2 >= 0) { const uint8_t* p = t.data() + si.type2; size_t l = 0, o = SmbStrOff(t, si.type2 + p[1], p[0x07], l); if (o != (size_t)-1) t2ser.assign((const char*)t.data() + o, l); }
    if (si.type4 >= 0) { const uint8_t* p = t.data() + si.type4; size_t l = 0, o = SmbStrOff(t, si.type4 + p[1], p[0x20], l); if (o != (size_t)-1) t4ser.assign((const char*)t.data() + o, l); }
    Add("%s uuid=%s t1serial=%s t1sku=%s t2serial=%s t4serial=%s", label, uuid.c_str(), t1ser.c_str(), t1sku.c_str(), t2ser.c_str(), t4ser.c_str());
}

// ---------------- NIC ----------------
struct NicKey { std::wstring key, desc, guid, netAddr; bool hadNetAddr = false; std::wstring spoofMac; };
static const wchar_t* kNicBase = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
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
static std::vector<NicKey> EnumNicKeys(bool realOnly) {
    std::vector<NicKey> out; HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNicBase, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    wchar_t sub[256]; DWORD idx = 0;
    while (RegEnumKeyW(hk, idx++, sub, 256) == ERROR_SUCCESS) {
        std::wstring path = std::wstring(kNicBase) + L"\\" + sub;
        std::wstring desc;
        if (!RegGetStr(path.c_str(), L"DriverDesc", desc) || desc.empty()) continue;
        if (realOnly && !IsRealNicDesc(desc)) continue;
        NicKey n; n.key = sub; n.desc = desc;
        RegGetStr(path.c_str(), L"NetCfgInstanceId", n.guid);
        n.hadNetAddr = RegGetStr(path.c_str(), L"NetworkAddress", n.netAddr);
        out.push_back(n);
    }
    RegCloseKey(hk);
    return out;
}
struct LiveNic { std::wstring name, guid; std::string mac; bool up = false; ULONG ifIndex = 0; };
static std::vector<LiveNic> EnumLiveNics() {
    std::vector<LiveNic> out; ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &sz);
    if (!sz) return out;
    std::vector<BYTE> buf(sz); auto* a0 = (IP_ADAPTER_ADDRESSES*)buf.data();
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, a0, &sz) != NO_ERROR) return out;
    for (auto* a = a0; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        LiveNic l; l.name = a->FriendlyName ? a->FriendlyName : L"";
        l.guid = a->AdapterName ? std::wstring(a->AdapterName, a->AdapterName + strlen(a->AdapterName)) : L"";
        l.ifIndex = a->IfIndex; l.up = a->OperStatus == IfOperStatusUp;
        char b[4]; for (ULONG i = 0; i < a->PhysicalAddressLength; i++) { snprintf(b, 4, "%02X", a->PhysicalAddress[i]); l.mac += b; }
        out.push_back(l);
    }
    return out;
}
static bool RunHidden(const std::wstring& cmdline, DWORD timeoutMs) {
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    std::wstring c = cmdline;
    if (!CreateProcessW(nullptr, &c[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    DWORD w = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (w == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return w == WAIT_OBJECT_0;
}
static bool RestartAdapterByName(const std::wstring& name) {
    std::wstring ps = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Restart-NetAdapter -Name '" + name + L"' -Confirm:$false -ErrorAction SilentlyContinue\"";
    return RunHidden(ps, 60000);
}
static void RestartAdaptersForKeys(const std::vector<std::wstring>& keys, int settleMs) {
    if (keys.empty()) return;
    auto keysNow = EnumNicKeys(false);
    auto live = EnumLiveNics();
    for (auto& a : live) {
        if (!a.up) continue;
        for (auto& k : keysNow) {
            if (!k.guid.empty() && _wcsicmp(k.guid.c_str(), a.guid.c_str()) == 0) {
                bool want = false; for (auto& wk : keys) if (wk == k.key) want = true;
                if (want) { Add("RESTART adapter='%s' (key=%s)", S(a.name).c_str(), S(k.key).c_str()); RestartAdapterByName(a.name); Sleep(1500); }
                break;
            }
        }
    }
    if (settleMs > 0) Sleep(settleMs);
}

// ---------------- profile (DPAPI machine-scope encrypted) ----------------
struct Profile {
    uint32_t version = 1;
    std::wstring origMachineGuid, origProductId, origHwProfileGuid, origMachineId;
    bool origTpmPresent = false; DWORD origTpmStart = 0;
    bool origAdapterUuidPresent = false; std::wstring origAdapterUuid;
    std::vector<uint8_t> origSmbiosReg;   // HKLM\SYSTEM\...\mssmbios\Data\SMBiosData (original)
    std::vector<uint8_t> origRsmb;        // GetSystemFirmwareTable('RSMB') raw at save time
    std::vector<uint8_t> origTable;       // SMBIOS table only
    std::vector<NicKey> nics;             // originals + spoof_mac per real NIC key
    bool spoofApplied = false;
};
static void PutU32(std::vector<uint8_t>& b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (8 * i))); }
static void PutWStr(std::vector<uint8_t>& b, const std::wstring& w) { PutU32(b, (uint32_t)w.size()); const uint8_t* p = (const uint8_t*)w.data(); b.insert(b.end(), p, p + w.size() * 2); }
static void PutBytes(std::vector<uint8_t>& b, const std::vector<uint8_t>& v) { PutU32(b, (uint32_t)v.size()); b.insert(b.end(), v.begin(), v.end()); }
struct Reader { const std::vector<uint8_t>& b; size_t p = 0; bool ok = true;
    uint32_t U32() { if (p + 4 > b.size()) { ok = false; return 0; } uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)b[p + i] << (8 * i); p += 4; return v; }
    std::wstring WStr() { uint32_t n = U32(); if (!ok || p + (size_t)n * 2 > b.size()) { ok = false; return L""; } std::wstring w((const wchar_t*)(b.data() + p), n); p += (size_t)n * 2; return w; }
    std::vector<uint8_t> Bytes() { uint32_t n = U32(); if (!ok || p + n > b.size()) { ok = false; return {}; } std::vector<uint8_t> v(b.begin() + p, b.begin() + p + n); p += n; return v; }
};
static std::vector<uint8_t> SerializeProfile(const Profile& pr) {
    std::vector<uint8_t> b; b.push_back('S'); b.push_back('P'); b.push_back('F'); b.push_back('1');
    PutU32(b, pr.version);
    PutWStr(b, pr.origMachineGuid); PutWStr(b, pr.origProductId); PutWStr(b, pr.origHwProfileGuid); PutWStr(b, pr.origMachineId);
    PutU32(b, pr.origTpmPresent ? 1 : 0); PutU32(b, pr.origTpmStart);
    PutU32(b, pr.origAdapterUuidPresent ? 1 : 0); PutWStr(b, pr.origAdapterUuid);
    PutBytes(b, pr.origSmbiosReg); PutBytes(b, pr.origRsmb); PutBytes(b, pr.origTable);
    PutU32(b, (uint32_t)pr.nics.size());
    for (auto& n : pr.nics) { PutWStr(b, n.key); PutWStr(b, n.desc); PutWStr(b, n.guid); PutU32(b, n.hadNetAddr ? 1 : 0); PutWStr(b, n.netAddr); PutWStr(b, n.spoofMac); }
    PutU32(b, pr.spoofApplied ? 1 : 0);
    return b;
}
static bool DeserializeProfile(const std::vector<uint8_t>& b, Profile& pr) {
    if (b.size() < 8 || b[0] != 'S' || b[1] != 'P' || b[2] != 'F' || b[3] != '1') return false;
    Reader r{ b, 4 };
    pr.version = r.U32();
    pr.origMachineGuid = r.WStr(); pr.origProductId = r.WStr(); pr.origHwProfileGuid = r.WStr(); pr.origMachineId = r.WStr();
    pr.origTpmPresent = r.U32() != 0; pr.origTpmStart = r.U32();
    pr.origAdapterUuidPresent = r.U32() != 0; pr.origAdapterUuid = r.WStr();
    pr.origSmbiosReg = r.Bytes(); pr.origRsmb = r.Bytes(); pr.origTable = r.Bytes();
    uint32_t nn = r.U32(); pr.nics.clear();
    for (uint32_t i = 0; i < nn && r.ok; i++) {
        NicKey n; n.key = r.WStr(); n.desc = r.WStr(); n.guid = r.WStr(); n.hadNetAddr = r.U32() != 0; n.netAddr = r.WStr(); n.spoofMac = r.WStr();
        pr.nics.push_back(n);
    }
    pr.spoofApplied = r.U32() != 0;
    return r.ok;
}
static bool DpapiCrypt(bool protect, const std::vector<uint8_t>& in, std::vector<uint8_t>& out) {
    static const char kEntropy[] = "spufme-profile-v1";
    DATA_BLOB ent{ (DWORD)strlen(kEntropy), (BYTE*)kEntropy };
    DATA_BLOB din{ (DWORD)in.size(), (BYTE*)in.data() };
    DATA_BLOB dout{};
    DWORD flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    BOOL ok = protect ? CryptProtectData(&din, L"spufme", &ent, nullptr, nullptr, flags, &dout)
                      : CryptUnprotectData(&din, nullptr, &ent, nullptr, nullptr, flags, &dout);
    if (!ok) return false;
    out.assign(dout.pbData, dout.pbData + dout.cbData);
    LocalFree(dout.pbData);
    return true;
}
static bool FileReadAll(const std::wstring& path, std::vector<uint8_t>& out) {
    FILE* f = _wfopen(path.c_str(), L"rb"); if (!f) return false;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    out.resize(n > 0 ? (size_t)n : 0); size_t rd = out.empty() ? 0 : fread(out.data(), 1, out.size(), f); fclose(f);
    return rd == out.size();
}
static bool FileWriteAll(const std::wstring& path, const std::vector<uint8_t>& v) {
    FILE* f = _wfopen(path.c_str(), L"wb"); if (!f) return false;
    size_t wr = v.empty() ? 0 : fwrite(v.data(), 1, v.size(), f); fclose(f); return wr == v.size();
}
static bool SaveProfile(const std::wstring& path, const Profile& pr) {
    std::vector<uint8_t> raw = SerializeProfile(pr), enc;
    if (!DpapiCrypt(true, raw, enc)) return false;
    return FileWriteAll(path, enc);
}
static bool LoadProfile(const std::wstring& path, Profile& pr) {
    std::vector<uint8_t> enc, raw;
    if (!FileReadAll(path, enc)) return false;
    if (!DpapiCrypt(false, enc, raw)) return false;
    return DeserializeProfile(raw, pr);
}
static bool ReadRsmbRaw(std::vector<uint8_t>& raw, std::vector<uint8_t>* table = nullptr) {
    UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz <= 8) return false;
    raw.resize(sz);
    if (GetSystemFirmwareTable('RSMB', 0, raw.data(), sz) != sz) return false;
    if (table) {
        uint32_t len = *(uint32_t*)(raw.data() + 4);
        if (8 + (size_t)len > raw.size()) return false;
        table->assign(raw.begin() + 8, raw.begin() + 8 + len);
    }
    return true;
}
static std::vector<uint8_t> MakePatchedRsmb(const std::vector<uint8_t>& origRsmb) {
    std::vector<uint8_t> r = origRsmb;
    if (r.size() < 8) return r;
    uint32_t len = *(uint32_t*)(r.data() + 4);
    if (8 + (size_t)len > r.size()) return r;
    std::vector<uint8_t> t(r.begin() + 8, r.begin() + 8 + len);
    if (!PatchSmbiosTableCopy(t)) return r;
    memcpy(&r[8], t.data(), len);
    return r;
}
static const wchar_t* kRegMg = L"SOFTWARE\\Microsoft\\Cryptography";
static const wchar_t* kRegPi = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
static const wchar_t* kRegHp = L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
static const wchar_t* kRegMi = L"SOFTWARE\\Microsoft\\SQMClient";
static const wchar_t* kRegGpu = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000";
static const wchar_t* kRegTpm = L"SYSTEM\\CurrentControlSet\\Services\\TPM";
static const wchar_t* kRegSmb = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
static const wchar_t* kSpoofMg = L"00000000-0000-0000-0000-000000000001";
static const wchar_t* kSpoofPi = L"00000-00000-00000-AAAAA";
static const wchar_t* kSpoofHp = L"{00000000-0000-0000-0000-000000000001}";
static const wchar_t* kSpoofMi = L"{00000000-0000-0000-0000-000000000001}";
static const wchar_t* kSpoofGpu = L"SPOOF-GPU-UUID-00000001";
static const wchar_t* kTaskName = L"SpufmeBoot";
static const wchar_t* kDataDir = L"C:\\ProgramData\\Spufme";
static const wchar_t* kDefaultProfile = L"C:\\ProgramData\\Spufme\\profile.bin";
