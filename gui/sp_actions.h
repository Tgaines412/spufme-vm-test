// sp_actions.h — Apply / Verify / Revert / boot task actions (UI-agnostic via UiSink).
#pragma once
#include "sp_common.h"
#include "sp_diag.h"
#include "sp_ids.h"
#include "sp_kernel.h"
#include "sp_gpu.h"
#include "sp_wmi.h"
#include "sp_cleanup.h"
#include "sp_gametrace.h"

enum LayerId { L_UUID = 0, L_SERS, L_DISK, L_VOL, L_MOUNT, L_MAC, L_REG, L_EXTRA, L_GPU, L_USB, L_TPM, L_KASLR, L_PHYSMAP, L_COUNT };
enum LStatus { ST_PENDING = 0, ST_PASS, ST_FAIL, ST_NA };
static const wchar_t* kLayerNames[L_COUNT] = {
    L"SMBIOS UUID", L"SMBIOS Serials", L"Disk Serial", L"Volume Serial", L"Mounted Volume ID", L"MAC Address",
    L"Registry ID", L"Display / Monitor ID", L"GPU Adapter ID", L"USB Serial", L"TPM Presence", L"Kernel Base (KASLR)", L"Physical Map"
};
static bool BootTaskInstalled();
static bool InstallResetTask();
static bool InstallBootTask();

struct UiSink {
    virtual ~UiSink() {}
    virtual void OnLayer(int idx, LStatus st, const std::wstring& preview) = 0;
    virtual void OnDetail(const std::wstring& line, bool clear = false) = 0;
    virtual void OnLog(const std::wstring& line) = 0;
    virtual void OnSummary(const std::wstring& text) = 0;
    virtual void OnBanner(bool show) = 0;
    virtual void OnChecklist(const std::wstring& text) { (void)text; }
};

struct HeadlessSink : UiSink {
    void Out(const std::wstring& w) {
        std::string s = W2U(w) + "\r\n";
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD wr = 0; if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
    }
    void OnLayer(int idx, LStatus st, const std::wstring& preview) override {
        const wchar_t* t = st == ST_PASS ? L"PASS" : st == ST_FAIL ? L"FAIL" : st == ST_NA ? L"N/A" : L"...";
        Out(std::wstring(L"LAYER ") + kLayerNames[idx] + L": " + t + (preview.empty() ? L"" : L"  " + preview));
    }
    void OnDetail(const std::wstring& line, bool) override { if (!line.empty()) Out(L"  " + line); }
    void OnLog(const std::wstring& line) override { Out(L"LOG " + line); }
    void OnSummary(const std::wstring& text) override { Out(L"SUMMARY " + text); }
    void OnBanner(bool show) override { if (show) Out(L"BANNER kernel layer unavailable"); }
    void OnChecklist(const std::wstring& text) override {
        std::wstring cur;
        for (size_t i = 0; i <= text.size(); i++) {
            if (i == text.size() || text[i] == L'\n') { if (!cur.empty() && cur.back() == L'\r') cur.pop_back(); if (!cur.empty()) Out(L"CHECK " + cur); cur.clear(); }
            else cur.push_back(text[i]);
        }
    }
};

struct SmbTargetSets {
    SmbTargets smb;
    std::string uuidStr;
    std::wstring machineGuid, productId, hwProfileGuid, machineId, adapterUuid;
    std::wstring susClientId, computerName;
    std::vector<uint8_t> digitalProductId, digitalProductId4;
};

// v1.27: mint the persistent spoof identity once (new profile, <=1.26 profile without a target block,
// or after Rotate Identity). Never touches prof.orig*.
static void EnsureTargets(Prof& prof) {
    TargetSet& t = prof.targets;
    if (t.valid) return;
    t = TargetSet{};
    MakeSmbTargets(prof.origTable, t.smb);
    t.machineGuid   = RandomGUID(false, HasLowerW(prof.origMachineGuid));
    t.productId     = U2W(RandomizeLike(W2U(prof.origProductId)));
    t.hwProfileGuid = RandomGUID(!prof.origHwProfileGuid.empty() && prof.origHwProfileGuid[0] == L'{', HasLowerW(prof.origHwProfileGuid));
    t.machineId     = RandomGUID(!prof.origMachineId.empty() && prof.origMachineId[0] == L'{', HasLowerW(prof.origMachineId));
    t.adapterUuid   = prof.origAdapterUuid.empty() ? RandomGUID(false, false) : U2W(RandomizeLike(W2U(prof.origAdapterUuid)));
    if (prof.origSusClientIdPresent)
        t.susClientId = RandomGUID(!prof.origSusClientId.empty() && prof.origSusClientId[0] == L'{', HasLowerW(prof.origSusClientId));
    if (prof.origDpPresent)  { t.digitalProductId  = prof.origDigitalProductId;  if (!t.digitalProductId.empty())  RandFill(t.digitalProductId.data(),  t.digitalProductId.size()); }
    if (prof.origDp4Present) { t.digitalProductId4 = prof.origDigitalProductId4; if (!t.digitalProductId4.empty()) RandFill(t.digitalProductId4.data(), t.digitalProductId4.size()); }
    if (!prof.origNames.empty()) t.computerName = RandomizeNameLike(prof.origNames[0].val);
    t.diskSer.assign(8, std::string());
    t.edidSpoof.resize(prof.edids.size());
    for (size_t i = 0; i < prof.edids.size(); i++) t.edidSpoof[i] = PatchEdid(prof.edids[i].orig);
    t.mintedStamp = (uint64_t)time(nullptr);
    t.valid = true;
    prof.version = 3;
}

// v1.27: materialize this run's targets from the persisted set. No RNG here.
static void BuildRunTargets(const Prof& prof, SmbTargetSets& tg) {
    const TargetSet& t = prof.targets;
    tg.smb = t.smb;
    tg.uuidStr = GuidStr(t.smb.uuid);
    tg.machineGuid = t.machineGuid; tg.productId = t.productId; tg.hwProfileGuid = t.hwProfileGuid;
    tg.machineId = t.machineId; tg.adapterUuid = t.adapterUuid;
    tg.susClientId = t.susClientId; tg.computerName = t.computerName;
    tg.digitalProductId = t.digitalProductId; tg.digitalProductId4 = t.digitalProductId4;
}


// ---------------- v1.34: runtime MAC layer helpers + SPUFME_SKIP test switches ----------------
static int g_skipMask = 0;
enum { SKIP_DISK = 1, SKIP_VOL = 2, SKIP_GPU = 4, SKIP_MAC = 8 };
static void ParseSkipEnv() {
    g_skipMask = 0;
    wchar_t b[128] = L""; DWORD n = GetEnvironmentVariableW(L"SPUFME_SKIP", b, 128);
    if (!n) return;
    std::wstring s(b, n); for (auto& c : s) c = (wchar_t)towlower(c);
    if (s.find(L"disk") != std::wstring::npos) g_skipMask |= SKIP_DISK;
    if (s.find(L"vol") != std::wstring::npos) g_skipMask |= SKIP_VOL;
    if (s.find(L"gpu") != std::wstring::npos) g_skipMask |= SKIP_GPU;
    if (s.find(L"mac") != std::wstring::npos) g_skipMask |= SKIP_MAC;
}

static bool NdisQueryMacOid(const std::wstring& adapterName, uint32_t oid, uint8_t out[6]) {
    if (adapterName.empty()) return false;
    std::wstring dev = L"\\\\.\\" + adapterName;
    HANDLE h = CreateFileW(dev.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    uint8_t buf[8] = {}; DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, 0x00170002u, (LPVOID)&oid, 4, buf, 6, &ret, nullptr);
    CloseHandle(h);
    if (!ok || ret < 6) return false;
    memcpy(out, buf, 6);
    return true;
}
static bool MacIsZero(const uint8_t m[6]) { for (int i = 0; i < 6; i++) if (m[i]) return false; return true; }
static std::wstring MacToW(const uint8_t m[6]) { wchar_t b[24]; swprintf(b, 24, L"%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5]); return b; }
struct MacAdapter { std::wstring guid, desc, name; uint8_t cur[6] = {}, perm[6] = {}; bool havePerm = false; };
static bool MacDescVirtual(const std::wstring& d) {
    std::wstring lo; for (auto c : d) lo.push_back((wchar_t)towlower(c));
    for (const wchar_t* n : { L"virtual", L"hyper-v", L"hyperv", L"vmware", L"virtualbox", L"vbox", L"tap-", L"wintun", L"loopback", L"pseudo",
                              L"wan miniport", L"tunnel", L"bluetooth", L"npcap", L"kernel debug", L"teredo", L"isatap", L"6to4", L"mellanox",
                              L"virtio", L"vmbus", L"vmxnet", L"xen", L"qemu", L"kvm", L"red hat", L"amazon", L"aws", L"ena ", L"elastic network",
                              L"google", L"gve", L"sriov", L"multiplexor", L"lbfo", L"microsoft network adapter", L"vswitch", L" nat " })
        if (lo.find(n) != std::wstring::npos) return true;
    return false;
}
static std::vector<MacAdapter> EnumMacAdapters() {
    std::vector<MacAdapter> out;
    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &sz);
    if (!sz) return out;
    std::vector<uint8_t> buf(sz);
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &sz) != NO_ERROR) return out;
    for (auto a = (PIP_ADAPTER_ADDRESSES)buf.data(); a; a = a->Next) {
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        if (a->PhysicalAddressLength != 6) continue;
        MacAdapter m; m.guid = a->AdapterName ? U2W(std::string(a->AdapterName)) : L""; m.name = a->FriendlyName ? a->FriendlyName : L"";
        m.desc = a->Description ? a->Description : L"";
        if (m.guid.empty() || MacDescVirtual(m.desc)) continue;
        memcpy(m.cur, a->PhysicalAddress, 6);
        if (MacIsZero(m.cur)) continue;
        m.havePerm = NdisQueryMacOid(m.guid, 0x01010101u, m.perm) && !MacIsZero(m.perm);
        out.push_back(m);
    }
    return out;
}


// ---------------- v1.35: telemetry / PnP registry value spoof (generic, HKCU/HKLM) ----------------
static bool RegReadRaw(bool hkcu, const wchar_t* path, const wchar_t* name, DWORD& type, std::vector<uint8_t>& data) {
    HKEY root = hkcu ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE, hk = nullptr;
    if (RegOpenKeyExW(root, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD sz = 0, ty = 0;
    LONG r = RegQueryValueExW(hk, name, nullptr, &ty, nullptr, &sz);
    if (r != ERROR_SUCCESS) { RegCloseKey(hk); return false; }
    data.resize(sz);
    r = RegQueryValueExW(hk, name, nullptr, &ty, data.data(), &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS) return false;
    data.resize(sz); type = ty; return true;
}
static bool RegWriteRaw(bool hkcu, const wchar_t* path, const wchar_t* name, DWORD type, const std::vector<uint8_t>& data) {
    HKEY root = hkcu ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE, hk = nullptr;
    if (RegCreateKeyExW(root, path, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hk, nullptr) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, type, data.empty() ? nullptr : data.data(), (DWORD)data.size());
    RegCloseKey(hk);
    return r == ERROR_SUCCESS;
}
struct TelDef { bool hkcu; const wchar_t* path; const wchar_t* name; int kind; };
static const TelDef kTelDefs[] = {
    { false, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", 2 },
    { false, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallationID", -1 },
    { true,  L"Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo", L"Id", -1 },
    { false, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CDP", L"DeviceId", -1 },
    { true,  L"Software\\Microsoft\\Windows\\CurrentVersion\\CDP", L"DeviceId", -1 },
    { false, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PushNotifications", L"DeviceId", -1 },
    { true,  L"Software\\Microsoft\\Windows\\CurrentVersion\\PushNotifications", L"DeviceId", -1 },
    { false, L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000", L"HardwareInformation.MatchingDeviceId", 5 },
    { false, L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0001", L"HardwareInformation.MatchingDeviceId", 5 },
    { false, L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0002", L"HardwareInformation.MatchingDeviceId", 5 },
};
static void EnsureTelCaptured(Prof& pr) {
    if (pr.telKnown) return;
    pr.telTgts.clear();
    for (auto& d : kTelDefs) {
        TelTgt t; t.hkcu = d.hkcu; t.path = d.path; t.name = d.name;
        DWORD ty = 0; std::vector<uint8_t> data;
        if (!RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, data)) { t.present = false; continue; }
        t.present = true; t.regType = ty; t.orig = data;
        if (d.kind >= 0) t.kind = d.kind;
        else if (ty == REG_SZ || ty == REG_EXPAND_SZ) t.kind = 0;
        else if (ty == REG_DWORD) t.kind = 2;
        else t.kind = 1;
        pr.telTgts.push_back(t);
    }
    // v1.36: NIC class PermanentAddress mirrors the runtime MAC target (EAC reads the NIC class key in ring 0)
    for (auto& n : pr.nics) {
        if (n.key.empty()) continue;
        std::wstring path = std::wstring(kNicBase) + L"\\" + n.key, v;
        if (!RegGetStr(path.c_str(), L"PermanentAddress", v) || v.empty()) continue;
        TelTgt t; t.hkcu = false; t.path = path; t.name = L"PermanentAddress"; t.regType = REG_SZ; t.kind = 6; t.present = true;
        std::vector<uint8_t> raw((v.size() + 1) * 2, 0); memcpy(raw.data(), v.c_str(), v.size() * 2); t.orig = raw;
        pr.telTgts.push_back(t);
    }
    pr.telKnown = true;
}
// v1.36: profiles saved by <=1.35 have telKnown=true but no kind-6 NIC entries yet
static void EnsureNicPermCaptured(Prof& pr) {
    bool added = false;
    for (auto& n : pr.nics) {
        if (n.key.empty()) continue;
        std::wstring path = std::wstring(kNicBase) + L"\\" + n.key;
        bool have = false;
        for (auto& t : pr.telTgts) if (!t.hkcu && t.kind == 6 && _wcsicmp(t.path.c_str(), path.c_str()) == 0) { have = true; break; }
        if (have) continue;
        std::wstring v;
        if (!RegGetStr(path.c_str(), L"PermanentAddress", v) || v.empty()) continue;
        TelTgt t; t.hkcu = false; t.path = path; t.name = L"PermanentAddress"; t.regType = REG_SZ; t.kind = 6; t.present = true;
        std::vector<uint8_t> raw((v.size() + 1) * 2, 0); memcpy(raw.data(), v.c_str(), v.size() * 2); t.orig = raw;
        pr.telTgts.push_back(t); added = true;
    }
    if (added) SaveProfile(pr);
}
static bool TelMintTarget(TelTgt& t, const TargetSet& ids) {
    if (!t.present) return true;
    if (!t.target.empty()) return true;
    if (t.kind == 0) {
        std::wstring w((const wchar_t*)t.orig.data(), t.orig.size() / 2);
        while (!w.empty() && w.back() == 0) w.pop_back();
        if (w.empty()) return false;
        std::wstring nt = w;
        for (int k = 0; k < 8 && nt == w; k++) nt = U2W(RandomizeLike(W2U(w)));
        if (nt == w) return false;
        std::vector<uint8_t> out((nt.size() + 1) * 2, 0);
        memcpy(out.data(), nt.c_str(), nt.size() * 2);
        t.target = out; return true;
    }
    if (t.kind == 1) {
        if (t.orig.empty()) return false;
        std::vector<uint8_t> out(t.orig.size()); RandFill(out.data(), out.size());
        if (out == t.orig) out[0] ^= 0x5A;
        t.target = out; return true;
    }
    if (t.kind == 2) {
        if (t.orig.size() != 4) return false;
        uint32_t v = 0; memcpy(&v, t.orig.data(), 4); uint32_t nv = v;
        for (int k = 0; k < 16 && nv == v; k++) {
            if (v >= 1500000000u && v <= 1900000000u) {
                uint8_t r[4]; RandFill(r, 4); uint32_t rv = 0; memcpy(&rv, r, 4);
                uint32_t span = 300u * 86400u; uint32_t off = 86400u + (rv % span);
                nv = (v > 1700000000u + 0) ? (v > off ? v - off : v + off) : v + off;
            } else { uint8_t r[4]; RandFill(r, 4); memcpy(&nv, r, 4); }
        }
        std::vector<uint8_t> out(4); memcpy(out.data(), &nv, 4); t.target = out; return true;
    }
    if (t.kind == 5) {
        // v1.36: GPU MatchingDeviceId is NEVER spoofed. EAC maps raw PCIe ECAM (ACPI MCFG) and reads the real
        // VEN/DEV/SUBSYS/REV from hardware config space; a rewritten registry/RAM tuple disagrees with silicon.
        t.target = t.orig; return true;
    }
    if (t.kind == 6) {
        // v1.36: NIC class PermanentAddress -> the spoofed runtime MAC chosen for this adapter GUID (12 hex chars).
        std::wstring w((const wchar_t*)t.orig.data(), t.orig.size() / 2);
        while (!w.empty() && w.back() == 0) w.pop_back();
        std::wstring nt = w;
        bool plain = w.size() == 12;
        for (auto c : w) if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'))) plain = false;
        if (plain) {
            std::wstring guid; RegGetStr(t.path.c_str(), L"NetCfgInstanceId", guid);
            std::string key = W2U(guid);
            for (size_t i = 0; i < ids.macKey.size() && i < ids.macVal.size(); i++) {
                if (ids.macKey[i] == key && ids.macVal[i].size() == 12) { nt = U2W(ids.macVal[i]); break; }
            }
        }
        std::vector<uint8_t> out((nt.size() + 1) * 2, 0);
        memcpy(out.data(), nt.c_str(), nt.size() * 2);
        t.target = out; return true;
    }
    return false;
}

static bool EnsureProfile(Prof& pr, bool& created) {
    created = false;
    if (LoadProfile(pr)) {
        if (!pr.chwKnown) {
            // <=1.28 profile: ComputerHardwareId was never touched by older builds, so the current value is the original
            pr.origChwPresent = RegGetStr(kRegSysInfo, L"ComputerHardwareId", pr.origChw);
            pr.chwKnown = true;
            SaveProfile(pr);
        }
        if (!pr.telKnown) { EnsureTelCaptured(pr); SaveProfile(pr); }
        EnsureNicPermCaptured(pr);
        if (!pr.targets.valid) { EnsureTargets(pr); SaveProfile(pr); }
        return true;
    }
    pr = Prof{};
    RegGetStr(kRegMg, L"MachineGuid", pr.origMachineGuid);
    RegGetStr(kRegPi, L"ProductId", pr.origProductId);
    RegGetStr(kRegHp, L"HwProfileGuid", pr.origHwProfileGuid);
    RegGetStr(kRegMi, L"MachineId", pr.origMachineId);
    pr.origAdapterUuidPresent = RegGetStr(kRegGpu, L"AdapterUUID", pr.origAdapterUuid);
    DWORD tpm = 0; pr.origTpmPresent = RegGetDword(kRegTpm, L"Start", tpm); pr.origTpmStart = tpm;
    RegGetBin(kRegSmb, L"SMBiosData", pr.origSmbiosReg);
    std::vector<uint8_t> table;
    if (ReadRsmbRaw(pr.origRsmb, &table)) pr.origTable = table;
    pr.nics = EnumNicKeys(true);
    for (auto& n : pr.nics) n.spoofMac.clear();
    pr.origSusClientIdPresent = RegGetStr(kRegWu, L"SusClientId", pr.origSusClientId);
    pr.origDpPresent = RegGetBin(kRegPi, L"DigitalProductId", pr.origDigitalProductId);
    pr.origDp4Present = RegGetBin(kRegPi, L"DigitalProductId4", pr.origDigitalProductId4);
    for (auto& d : kWinNameDefs) { std::wstring v; if (RegGetStr(d.path.c_str(), d.name.c_str(), v)) pr.origNames.push_back({ d.path, d.name, v }); }
    pr.edids = EnumEdids();
    pr.origChwPresent = RegGetStr(kRegSysInfo, L"ComputerHardwareId", pr.origChw);
    pr.chwKnown = true;
    EnsureTelCaptured(pr);
    pr.version = 3;
    EnsureTargets(pr);
    CreateSecureDataDir();
    if (!SaveProfile(pr)) return false;
    created = true;
    return true;
}

static bool SetStrChk(const wchar_t* path, const wchar_t* name, const std::wstring& val) {
    if (!RegSetStr(path, name, val)) return false;
    std::wstring got; return RegGetStr(path, name, got) && got == val;
}
static bool PatchRegistrySmbios(const SmbTargets& tg, bool& uuidOk, bool& serOk) {
    std::vector<uint8_t> v;
    if (!RegGetBin(kRegSmb, L"SMBiosData", v) || v.size() < 8 + 0x30) return false;
    uint32_t tl = 0; memcpy(&tl, v.data() + 4, 4);
    size_t tOff = 0, tLen = 0;
    if (tl >= 0x30 && 8 + (size_t)tl <= v.size()) { tOff = 8; tLen = tl; }
    else { tOff = 0; tLen = v.size(); }
    std::vector<uint8_t> t(v.begin() + tOff, v.begin() + tOff + tLen);
    SmbApplyRes ar = ApplySmbTargets(t, tg);
    std::vector<uint8_t> nv = v; memcpy(&nv[tOff], t.data(), tLen);
    if (!RegSetBin(kRegSmb, L"SMBiosData", nv)) return false;
    std::vector<uint8_t> rb; if (!RegGetBin(kRegSmb, L"SMBiosData", rb) || rb != nv) return false;
    uuidOk = ar.uuid; serOk = ar.t1;
    return true;
}

// ---------------- v1.36: HKLM\HARDWARE\DeviceMap\Scsi Identifier mirror ----------------
// EAC reads \Registry\Machine\Hardware\DeviceMap\Scsi\Scsi Port 0\Scsi Bus 0\Target Id 0\Logical Unit Id 0\Identifier
// inside ring 0 and compares it with the storage query. Align it to the same spoofed disk serial (volatile hive).
static void DevMapCollectKeys(HKEY parent, const std::wstring& rel, int depth, std::vector<std::wstring>& out) {
    if (depth > 6) return;
    HKEY hk = nullptr;
    if (RegOpenKeyExW(parent, rel.empty() ? nullptr : rel.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return;
    wchar_t buf[512]; DWORD sz = sizeof(buf), type = 0;
    LONG q = RegQueryValueExW(hk, L"Identifier", nullptr, &type, (LPBYTE)buf, &sz);
    if (q == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && !rel.empty()) out.push_back(rel);
    RegCloseKey(hk);
    HKEY rk = nullptr;
    if (RegOpenKeyExW(parent, rel.empty() ? nullptr : rel.c_str(), 0, KEY_READ, &rk) != ERROR_SUCCESS) return;
    for (DWORD i = 0; i < 128; i++) {
        wchar_t sub[256]; DWORD sl = 256;
        if (RegEnumKeyExW(rk, i, sub, &sl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        DevMapCollectKeys(parent, rel.empty() ? std::wstring(sub) : rel + L"\\" + sub, depth + 1, out);
    }
    RegCloseKey(rk);
}
struct DevMapSync { int changed = 0, already = 0, other = 0, failed = 0; std::wstring detail; };
static DevMapSync SyncDeviceMapScsi(const std::vector<DiskTgt>& disks, bool toSpoof) {
    DevMapSync r;
    if (disks.empty()) return r;
    std::vector<std::wstring> keys;
    DevMapCollectKeys(HKEY_LOCAL_MACHINE, kRegScsiMap, 0, keys);
    for (auto& k : keys) {
        std::wstring cur;
        if (!RegGetStr(k.c_str(), L"Identifier", cur)) continue;
        std::string curN = NormSerial(W2U(cur));
        if (curN.empty()) continue;
        const DiskTgt* hit = nullptr; bool isOrig = false, isSpoof = false;
        for (auto& d : disks) {
            std::string on = NormSerial(W2U(d.orig)), sn = NormSerial(W2U(d.spoof));
            if (!on.empty() && curN == on) { hit = &d; isOrig = true; break; }
            if (!sn.empty() && curN == sn) { hit = &d; isSpoof = true; break; }
        }
        if (!hit) { r.other++; continue; }
        const std::wstring& target = toSpoof ? hit->spoof : hit->orig;
        bool atTarget = toSpoof ? isSpoof : isOrig;
        if (atTarget) { r.already++; continue; }
        bool wok = RegSetStr(k.c_str(), L"Identifier", target);
        std::wstring back; bool rb = wok && RegGetStr(k.c_str(), L"Identifier", back);
        if (rb && NormSerial(W2U(back)) == NormSerial(W2U(target))) {
            r.changed++;
            r.detail += (r.detail.empty() ? L"" : L" | ") + cur + L" \u2192 " + target;
        } else {
            r.failed++;
            r.detail += (r.detail.empty() ? L"" : L" | ") + std::wstring(L"write failed (") + std::to_wstring(GetLastError()) + L")";
        }
    }
    return r;
}

static std::wstring WmiUuidNorm(const std::string& s) { return U2W(UpperA(TrimSp(s))); }
static bool SerEq(const std::string& a, const std::string& b) { return TrimSp(a) == TrimSp(b); }

struct WmiSnap {
    bool open = false; bool rawOk = false;
    std::string uuid, bios, bb; SmbVals raw; std::vector<uint8_t> rawBytes; std::vector<uint8_t> rawTable;
};
static void TakeWmiSnap(WmiSnap& w) {
    WmiSession wmi; w.open = wmi.Open();
    if (!w.open) return;
    std::wstring ws;
    if (WmiSession::QueryBytes(wmi.rootwmi, L"SELECT SMBiosData FROM MSSmBios_RawSMBiosTables", L"SMBiosData", w.rawBytes)) {
        if (RawSmbTable(w.rawBytes, w.rawTable)) { w.raw = ReadSmbVals(w.rawTable); w.rawOk = true; }
    }
    if (WmiSession::QueryStr(wmi.cimv2, L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID", ws)) w.uuid = W2U(ws);
    if (WmiSession::QueryStr(wmi.cimv2, L"SELECT SerialNumber FROM Win32_BIOS", L"SerialNumber", ws)) w.bios = W2U(ws);
    if (WmiSession::QueryStr(wmi.cimv2, L"SELECT SerialNumber FROM Win32_BaseBoard", L"SerialNumber", ws)) w.bb = W2U(ws);
    wmi.Close();
}

// Kill every WMI provider host (with debug privilege, waiting until they are really gone),
// then poll the fresh provider until the cimv2 classes report the expected values.
static void RefreshWmiSnap(WmiSnap& w, const std::string* wantUuid, const std::string* wantBios, const std::string* wantBb) {
    for (int attempt = 0; attempt < 6; attempt++) {
        KillWmiProvidersAndWait();
        Sleep(500 + attempt * 250);
        w = WmiSnap{};
        TakeWmiSnap(w);
        if (!wantUuid) break;
        bool okU = UpperA(TrimSp(w.uuid)) == UpperA(TrimSp(*wantUuid));
        bool okB = !wantBios || wantBios->empty() || SerEq(w.bios, *wantBios);
        bool okBb = !wantBb || wantBb->empty() || SerEq(w.bb, *wantBb);
        if (okU && okB && okBb) break;
    }
}

// ======================= APPLY =======================
struct ApplyResult { int failed = 0; int pass = 0; int na = 0; bool kernelUnavailable = false; uint32_t code = 0; };

static ApplyResult DoApply(UiSink* ui, bool bootMode, bool deskLog = true) {
    ApplyResult res;
    ParseSkipEnv();
    DIAG(L"apply begin");
    TraceReset();
    if (!bootMode && deskLog) DeskLogReset();
    Trace(L"apply start boot=%d", bootMode ? 1 : 0);
    ui->OnBanner(false);
    ui->OnDetail(L"", true);
    for (int i = 0; i < L_COUNT; i++) ui->OnLayer(i, ST_PENDING, L"pending");
    ui->OnSummary(L"Applying spoof\u2026");
    ui->OnLog(L"starting spoof");

    Prof prof; bool created = false;
    LStatus st[L_COUNT]; std::wstring pv[L_COUNT];
    for (int i = 0; i < L_COUNT; i++) { st[i] = ST_PENDING; pv[i] = L""; }
    auto setL = [&](int idx, LStatus s, const std::wstring& p) { st[idx] = s; pv[idx] = p; ui->OnLayer(idx, s, p); };
    auto failAll = [&]() {
        for (int i = 0; i < L_COUNT; i++) if (st[i] == ST_PENDING) setL(i, ST_FAIL, L"not applied");
        res.failed = L_COUNT; res.pass = 0;
        ui->OnSummary(L"Apply failed \u2014 see details");
    };
    if (!EnsureProfile(prof, created)) { ui->OnLog(L"could not save original values"); ui->OnLog(L"protected profile unavailable"); failAll(); return res; }
    ui->OnLog(created ? L"original values saved to protected profile" : L"protected profile loaded");
    DIAG(L"profile ready created=" + std::to_wstring(created ? 1 : 0) + L" origTbl=" + std::to_wstring(prof.origTable.size()));

    // v1.30: pre-spoof cleanup (before any spoof write): previous Steam-account / EAC / game / Windows recent traces.
    CleanupResult gcr; bool interactiveRun = !bootMode && deskLog;
    if (interactiveRun) {
        ui->OnLog(L"pre-spoof cleanup started");
        Trace(L"preclean begin");
        gcr = RunPreSpoofTraceCleanup();
        ui->OnDetail(L"Pre-spoof cleanup : " + gcr.ShortLine(L"pre-clean"));
        for (auto& l : gcr.lines) { ui->OnLog(L"pre-clean: " + l); ui->OnDetail(L"Pre-clean      : " + l); }
        Trace(L"preclean done cleaned=%d absent=%d skipped=%d", gcr.cleaned, gcr.absent, gcr.skipped);
    }

    SmbTargetSets tg; BuildRunTargets(prof, tg);
    SmbVals origVals = ReadSmbVals(prof.origTable);

    bool kaslrOk = false, kaslrAttempted = false;
    uint64_t kbase = 0;
    bool physTableOk = false, physUuidOk = false, physSerOk = false;
    bool mssUuidOk = false, mssSerOk = false;
    uint64_t physAddr = 0; uint32_t physLen = 0;
    std::vector<DiskTgt> diskTg;
    bool macRowSet = false;
    std::vector<uint8_t> patchedTable;
    std::wstring lastSus, lastName; std::vector<uint8_t> lastDp, lastDp4;
    std::vector<VolTgt> volTg;

    // ---------- kernel phase ----------
    KernelCompat kc = CheckKernelCompat();
    KernelLayer kl;
    Trace(L"compat ok=%d diskOk=%d nt=%ls", kc.ok ? 1 : 0, kc.diskOk ? 1 : 0, kc.ntVer.c_str());
    DIAG(L"kernel load begin");
    bool kernelUp = kc.ok && kl.Load();
    DIAG(L"kernel load ok=" + std::to_wstring(kernelUp ? 1 : 0) + L" code=" + std::to_wstring(kl.lastCode) + L" diag:" + kl.diag);
    Trace(L"kernel load ok=%d code=%u", kernelUp ? 1 : 0, kl.lastCode);
    if (!kernelUp) {
        res.kernelUnavailable = true; res.code = kc.ok ? kl.lastCode : 0xE100;
        ui->OnBanner(true);
        if (kc.ok) {
            std::wstring cs = std::to_wstring(kl.lastCode);
            ui->OnLog(L"kernel layer unavailable (code " + cs + L")");
            setL(L_KASLR, ST_FAIL, L"unavailable (code " + cs + L")");
            std::wstring hint = (kl.lastCode == 183) ? L" — a previous kernel session is still active; restart Windows and try again" : L"";
            ui->OnDetail(L"Kernel Base    : unavailable (code " + cs + L")" + hint);
        } else {
            ui->OnLog(L"kernel layer unavailable (unsupported Windows build " + kc.ntVer + L")");
            setL(L_KASLR, ST_FAIL, L"unsupported build");
            ui->OnDetail(L"Kernel Base    : unavailable (Windows build " + kc.ntVer + L" is not supported)");
        }
        setL(L_PHYSMAP, ST_FAIL, L"unavailable");
        ui->OnDetail(L"Physical Map   : unavailable");
        setL(L_DISK, ST_FAIL, L"kernel layer unavailable");
        ui->OnDetail(L"Disk Serial    : unavailable (kernel layer unavailable)");
        setL(L_GPU, ST_NA, L"left real (ECAM-consistent)");
        ui->OnDetail(L"GPU Adapter ID : left real \u2014 PCI identity unchanged (consistent with raw PCIe ECAM)");
    } else {
        ui->OnLog(L"kernel layer loaded");
        kaslrAttempted = true;
        Trace(L"kaslr begin");
        kaslrOk = kl.ResolveBase(kc.prof); kbase = kl.ntBase;
        DIAG(L"kaslr ok=" + std::to_wstring(kaslrOk ? 1 : 0) + L" base=" + HexW(kbase));
        Trace(L"kaslr ok=%d", kaslrOk ? 1 : 0);
        if (kaslrOk) {
            ui->OnLog(L"kernel layer ready");
            setL(L_KASLR, ST_PASS, HexW(kbase));
            ui->OnDetail(L"Kernel Base    : " + HexW(kbase) + L" (KASLR resolved, image verified)");
        } else {
            setL(L_KASLR, ST_FAIL, L"unresolved");
            ui->OnDetail(L"Kernel Base    : unresolved");
        }
        // SMBIOS table: firmware table (located through the loaded kernel image) plus every RAM copy
        // (system management cache / provider buffers / registry mirror) - patched and re-read.
        std::vector<uint8_t> patchedTbl; SmbApplyRes smbAr{};
        auto xorBuf = [](const std::vector<uint8_t>& v, uint8_t k) { std::vector<uint8_t> o(v.size()); for (size_t i = 0; i < v.size(); i++) o[i] = (uint8_t)(v[i] ^ (uint8_t)(k + i * 29)); return o; };
        if (kaslrOk) {
            Trace(L"smbios table lookup begin");
            std::vector<uint8_t> origTableX = xorBuf(prof.origTable, 0x5A), origRsmbX = xorBuf(prof.origRsmb, 0x3C), origSmbiosRegX = xorBuf(prof.origSmbiosReg, 0x96);
            std::vector<uint8_t> origTbl = prof.origTable;
            if (origTbl.empty()) { std::vector<uint8_t> raw; ReadRsmbRaw(raw, &origTbl); }
            if (origTbl.size() >= 0x1E && origTbl.size() <= 0x2000) {
                patchedTbl = origTbl; smbAr = ApplySmbTargets(patchedTbl, tg.smb);
                // v1.27: an earlier Apply in this session may have left the same (re-Apply) or a previous (rotated)
                // table in firmware / RAM. Same size as patchedTbl because only identifier strings/UUID change.
                std::vector<uint8_t> prevTbl;
                if (prof.lastSmbTable.size() == patchedTbl.size() && prof.lastSmbTable != patchedTbl) prevTbl = prof.lastSmbTable;
                bool fwOk = false, fwWrite = false, fwAlready = false, fwPrev = false;
                uint64_t fwPhys = 0; std::wstring fwWhy;
                {
                    DIAG(L"smbios fw lookup begin");
                    uint64_t ep = 0; uint32_t el = 0; std::vector<uint8_t> et;
                    bool haveEp = kl.FindSmbiosTable(ep, el, et) && et.size() == origTbl.size();
                    if (haveEp && et == origTbl) { fwOk = true; fwPhys = ep; fwWhy = L"entry point"; }
                    if (!fwOk) {
                        uint64_t gp = 0;
                        if (kl.FindSmbiosInGaps(origTbl, gp)) { fwOk = true; fwPhys = gp; fwWhy = L"reserved gap"; }
                    }
                    if (!fwOk && haveEp && et == patchedTbl) { fwOk = true; fwWrite = true; fwAlready = true; fwPhys = ep; fwWhy = L"already (entry point)"; }
                    if (!fwOk) {
                        uint64_t gp = 0;
                        if (kl.FindSmbiosInGaps(patchedTbl, gp)) { fwOk = true; fwWrite = true; fwAlready = true; fwPhys = gp; fwWhy = L"already (reserved gap)"; }
                    }
                    if (!fwOk && prevTbl.size() == patchedTbl.size()) {
                        // identity rotated in this session: the firmware table still carries the previous spoofed table
                        if (haveEp && et == prevTbl) { fwOk = true; fwPrev = true; fwPhys = ep; fwWhy = L"previous identity (entry point)"; }
                        else {
                            uint64_t gp = 0;
                            if (kl.FindSmbiosInGaps(prevTbl, gp)) { fwOk = true; fwPrev = true; fwPhys = gp; fwWhy = L"previous identity (reserved gap)"; }
                        }
                    }
                    if (!fwOk) fwWhy = L"not found";
                    DIAG(L"smbios fw lookup ok=" + std::to_wstring(fwOk ? 1 : 0) + L" phys=" + HexW(fwPhys) + L" why=" + fwWhy);
                    if (fwOk && !fwAlready) {
                        fwWrite = kl.PhysWriteVerify(fwPhys, patchedTbl.data(), (uint32_t)patchedTbl.size());
                        Trace(L"smbios firmware table @0x%llX write=%d", (unsigned long long)fwPhys, fwWrite ? 1 : 0);
                        DIAG(L"smbios fw write=" + std::to_wstring(fwWrite ? 1 : 0));
                    }
                }
                std::vector<uint64_t> hits; std::wstring why;
                const wchar_t* scanKind = L"orig";
                DIAG(L"smbios scan begin len=" + std::to_wstring(origTbl.size()));
                bool scanOk = kl.ScanPhys(origTbl, hits, 48, why);
                bool ramAlready = false;
                if (!scanOk && fwAlready) {
                    std::vector<uint64_t> ph; std::wstring pw;
                    if (kl.ScanPhys(patchedTbl, ph, 48, pw)) { hits = ph; scanOk = true; ramAlready = true; scanKind = L"already"; }
                } else if (!scanOk && fwPrev && prevTbl.size() == origTbl.size()) {
                    std::vector<uint64_t> ph; std::wstring pw;
                    if (kl.ScanPhys(prevTbl, ph, 48, pw)) { hits = ph; scanOk = true; scanKind = L"previous"; }
                }
                DIAG(L"smbios scan done ok=" + std::to_wstring(scanOk ? 1 : 0) + L" hits=" + std::to_wstring(hits.size()) + L" why=" + why);
                Trace(L"smbios table scan ok=%d hits=%u kind=%ls", scanOk ? 1 : 0, (unsigned)hits.size(), scanKind);
                if (scanOk) {
                    std::wstring hd;
                    for (uint64_t hp : hits) {
                        uint8_t pre[8] = {}; kl.PhysRead(hp - 8, pre, 8); uint32_t hl = 0; memcpy(&hl, pre + 4, 4);
                        wchar_t t[64]; swprintf(t, 64, L" @%llX(hl=%u)", (unsigned long long)hp, hl); hd += t;
                    }
                    DIAG(L"smbios hits:" + hd);
                }
                int patchedN = 0; bool ramRdOk = false;
                if (scanOk && ramAlready) {
                    ramRdOk = true;
                    for (uint64_t hp : hits) {
                        std::vector<uint8_t> rb(patchedTbl.size());
                        if (!kl.PhysRead(hp, rb.data(), (uint32_t)rb.size()) || rb != patchedTbl) { ramRdOk = false; break; }
                    }
                    Trace(L"smbios copies already=%u reread=%d", (unsigned)hits.size(), ramRdOk ? 1 : 0);
                } else if (scanOk) {
                    for (uint64_t hp : hits) {
                        bool w = kl.PhysWriteVerify(hp, patchedTbl.data(), (uint32_t)patchedTbl.size());
                        if (w) patchedN++;
                        Trace(L"  smbios copy @0x%llX write=%d", (unsigned long long)hp, w ? 1 : 0);
                    }
                    ramRdOk = patchedN == (int)hits.size();
                    if (ramRdOk) for (uint64_t hp : hits) {
                        std::vector<uint8_t> rb(patchedTbl.size());
                        if (!kl.PhysRead(hp, rb.data(), (uint32_t)rb.size()) || rb != patchedTbl) { ramRdOk = false; break; }
                    }
                    Trace(L"smbios copies patched=%d/%u reread=%d", patchedN, (unsigned)hits.size(), ramRdOk ? 1 : 0);
                    DIAG(L"smbios writes done patched=" + std::to_wstring(patchedN) + L"/" + std::to_wstring(hits.size()) + L" rdOk=" + std::to_wstring(ramRdOk ? 1 : 0));
                } else if (fwAlready) {
                    ramRdOk = true;   // no separate RAM copies found; firmware table already verified
                }
                physAddr = fwOk ? fwPhys : (hits.empty() ? 0 : hits[0]);
                physLen = (uint32_t)origTbl.size();
                physTableOk = (fwOk && fwWrite) || ((patchedN > 0 || ramAlready) && ramRdOk);
                if (ramAlready && !ramRdOk) physTableOk = false;
                physUuidOk = physTableOk && smbAr.uuid;
                physSerOk = physTableOk && smbAr.t1 && smbAr.t1sku && smbAr.t2 && smbAr.t4;
                mssUuidOk = physUuidOk;
                mssSerOk = physSerOk;
                if (physTableOk) patchedTable = patchedTbl;
                // our own in-memory blobs were among the patched copies: restore the clean originals
                prof.origTable = xorBuf(origTableX, 0x5A); prof.origRsmb = xorBuf(origRsmbX, 0x3C); prof.origSmbiosReg = xorBuf(origSmbiosRegX, 0x96);
                if (physTableOk) {
                    setL(L_PHYSMAP, ST_PASS, L"table @ " + HexW(physAddr) + L" (" + std::to_wstring(origTbl.size()) + L" B)");
                    ui->OnDetail(L"Physical Map   : SMBIOS table @ " + HexW(physAddr) + L" (" + std::to_wstring(origTbl.size()) + L" bytes, " + std::to_wstring(hits.size() + (fwOk ? 1 : 0)) + L" copy/copies, re-read match)");
                } else { setL(L_PHYSMAP, ST_FAIL, L"write verify failed"); ui->OnDetail(L"Physical Map   : write verify failed"); }
            } else { setL(L_PHYSMAP, ST_FAIL, L"table unavailable"); ui->OnDetail(L"Physical Map   : table unavailable"); }
        } else { setL(L_PHYSMAP, ST_FAIL, L"unresolved"); ui->OnDetail(L"Physical Map   : unavailable (kernel base unresolved)"); }
        // disk serials: scan physical RAM for the identity text, write in place, confirm through the storage query
        int disksSeen = 0, disksOk = 0, disksFail = 0, disksShort = 0; std::wstring diskWhy;
        if (kaslrOk && !(g_skipMask & SKIP_DISK)) {
            for (int di = 0; di < 8; di++) {
                Trace(L"disk probe %d", di);
                wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", di);
                HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (h == INVALID_HANDLE_VALUE) { DIAG(L"disk " + std::to_wstring(di) + L" open failed err=" + std::to_wstring(GetLastError())); continue; }
                std::string serial = TrimSp(DiskSerialProp(h)); CloseHandle(h);
                if (serial.empty()) { DIAG(L"disk " + std::to_wstring(di) + L" serial empty"); continue; }
                if (serial.size() < 4) { DIAG(L"disk " + std::to_wstring(di) + L" serial too short len=" + std::to_wstring(serial.size())); disksShort++; continue; }
                disksSeen++;
                std::wstring origW = U2W(serial);
                std::vector<uint8_t> origX(serial.size());
                for (size_t k = 0; k < serial.size(); k++) origX[k] = (uint8_t)(serial[k] ^ (uint8_t)(0x5A + k * 17));
                auto unxorSerial = [&]() { std::vector<uint8_t> o(origX.size()); for (size_t k = 0; k < origX.size(); k++) o[k] = (uint8_t)(origX[k] ^ (uint8_t)(0x5A + k * 17)); return o; };
                if (prof.targets.diskSer.size() < 8) prof.targets.diskSer.resize(8);
                std::string& want = prof.targets.diskSer[(size_t)di];
                bool already = false;
                std::string spoof;
                if (!want.empty() && want == serial) { already = true; spoof = want; }
                else if (!want.empty() && want.size() == serial.size() && want != serial) { spoof = want; }
                else { spoof = serial; for (int t = 0; t < 8 && spoof == serial; t++) spoof = RandomizeLike(serial); want = spoof; }
                if (already) for (auto& d : prof.lastDisks) if (d.index == (uint32_t)di) origW = d.orig;
                std::wstring why;
                std::vector<uint64_t> hits, written;
                bool ok = false;
                Trace(L"disk %d patch begin (len=%u)", di, (unsigned)serial.size());
                DIAG(L"disk " + std::to_wstring(di) + L" begin serial=" + origW);
                if (already) { ok = true; }   // same session: the live serial already is the spoofed value
                else if (spoof.size() != serial.size() || spoof == serial) { why = L"serial shape unsupported"; }
                else {
                    std::vector<uint8_t> pat(serial.begin(), serial.end());
                    SecureZeroMemory(&serial[0], serial.size()); serial.clear();
                    bool dsOk = kl.ScanPhys(pat, hits, 96, why);
                    DIAG(L"disk " + std::to_wstring(di) + L" scan ok=" + std::to_wstring(dsOk ? 1 : 0) + L" hits=" + std::to_wstring(hits.size()) + L" why=" + why);
                    if (dsOk) {
                        bool wok = true; std::wstring wdbg;
                        for (uint64_t hp : hits) {
                            if (!kl.PhysWriteVerify(hp, spoof.data(), (uint32_t)spoof.size())) {
                                wok = false;
                                bool w1 = kl.PhysWrite(hp, spoof.data(), (uint32_t)spoof.size());
                                if (w1) written.push_back(hp);
                                std::vector<uint8_t> bk(spoof.size()); kl.PhysRead(hp, bk.data(), (uint32_t)spoof.size());
                                std::vector<uint8_t> ob = unxorSerial();
                                size_t eq = 0; while (eq < spoof.size() && bk[eq] == (uint8_t)spoof[eq]) eq++;
                                size_t eq0 = 0; while (eq0 < spoof.size() && bk[eq0] == ob[eq0]) eq0++;
                                wchar_t wb[220]; swprintf(wb, 220, L" @%llX w1=%d eqNew=%u eqOrig=%u head=%02X%02X%02X%02X", (unsigned long long)hp, w1 ? 1 : 0, (unsigned)eq, (unsigned)eq0, bk[0], bk[1], bk[2], bk[3]);
                                wdbg = wb;
                                break;
                            }
                            written.push_back(hp);
                        }
                        DIAG(L"disk " + std::to_wstring(di) + L" write wok=" + std::to_wstring(wok ? 1 : 0) + L" written=" + std::to_wstring(written.size()) + wdbg);
                        if (!wok) {
                            std::vector<uint8_t> ob = unxorSerial();
                            for (uint64_t hp : written) kl.PhysWrite(hp, ob.data(), (uint32_t)ob.size());
                            why = L"physical write failed";
                        } else {
                            std::string after = TrimSp(DiskSerialAt(di));
                            DIAG(L"disk " + std::to_wstring(di) + L" requery=" + U2W(after));
                            if (after == spoof || (!NormSerial(after).empty() && NormSerial(after) == NormSerial(spoof))) ok = true;
                            else {
                                std::vector<uint8_t> ob = unxorSerial();
                                for (uint64_t hp : written) kl.PhysWrite(hp, ob.data(), (uint32_t)ob.size());
                                why = L"requery mismatch";
                            }
                        }
                    }
                }
                Trace(L"disk %d patch done ok=%d hits=%u why=%ls", di, ok ? 1 : 0, (unsigned)hits.size(), why.c_str());
                if (ok) {
                    disksOk++; diskTg.push_back({ (uint32_t)di, origW, U2W(spoof) });
                    ui->OnLog(L"disk serial patched (drive " + std::to_wstring(di) + L")");
                } else {
                    disksFail++;
                    diskWhy += std::wstring(diskWhy.empty() ? L"" : L" | ") + L"drive " + std::to_wstring(di) + L": " + why;
                    ui->OnLog(L"disk serial not patched (drive " + std::to_wstring(di) + L")");
                }
            }
        }
        if (kaslrOk) {
            Trace(L"disk row update (seen=%d ok=%d fail=%d)", disksSeen, disksOk, disksFail);
            if (g_skipMask & SKIP_DISK) {
                setL(L_DISK, ST_NA, L"skipped (test)");
                ui->OnDetail(L"Disk Serial    : skipped by SPUFME_SKIP");
            } else if (disksSeen == 0) {
                if (disksShort > 0) { setL(L_DISK, ST_NA, L"serial too short to spoof"); ui->OnDetail(L"Disk Serial    : " + std::to_wstring(disksShort) + L" drive(s) report a serial shorter than 4 characters \u2014 skipped"); }
                else { setL(L_DISK, ST_NA, L"no disk serial exposed"); ui->OnDetail(L"Disk Serial    : not exposed by this system"); }
            } else if (disksFail == 0) {
                setL(L_DISK, ST_PASS, Ellipsis(diskTg[0].spoof, 30));
                std::wstring d = L"Disk Serial    : ";
                for (size_t k = 0; k < diskTg.size(); k++) { if (k) d += L" | "; d += L"drive " + std::to_wstring(diskTg[k].index) + L": " + diskTg[k].orig + L" \u2192 " + diskTg[k].spoof; }
                ui->OnDetail(d);
            } else {
                setL(L_DISK, ST_FAIL, std::to_wstring(disksFail) + L" of " + std::to_wstring(disksSeen) + L" drives unpatched");
                std::wstring d = L"Disk Serial    : ";
                for (size_t k = 0; k < diskTg.size(); k++) { if (k) d += L" | "; d += L"drive " + std::to_wstring(diskTg[k].index) + L": " + diskTg[k].orig + L" \u2192 " + diskTg[k].spoof; }
                if (!diskTg.empty()) d += L" | ";
                d += std::to_wstring(disksFail) + L" drive(s) failed";
                if (!diskWhy.empty()) d += L"  (" + diskWhy + L")";
                ui->OnDetail(d);
            }
            Trace(L"disk row done");
        }
        // volume serials (VPB, memory-resident)
        Trace(L"vol begin");
        {
            int seen = 0, okN = 0, failN = 0; std::wstring whyAll, dd = L"Volume Serial  : ";
            if (kaslrOk && !(g_skipMask & SKIP_VOL)) {
                for (wchar_t L = 'A'; L <= 'Z'; L++) {
                    wchar_t root[8]; swprintf(root, 8, L"%c:\\", L);
                    if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
                    seen++;
                    uint32_t o = 0, sp = 0; std::wstring why;
                    DIAG(std::wstring(L"vol ") + L + L" begin");
                    VolTgt* tgt = nullptr;
                    for (auto& v : prof.targets.vols) if (v.drive.size() == 1 && v.drive[0] == L) { tgt = &v; break; }
                    uint32_t want = tgt ? tgt->spoof : 0;
                    bool ok = kl.PatchVolumeSerial(L, o, sp, why, want);
                    DIAG(std::wstring(L"vol ") + L + L" done ok=" + std::to_wstring(ok ? 1 : 0));
                    Trace(L"vol %c patch done ok=%d why=%ls", L, ok ? 1 : 0, why.c_str());
                    if (ok) {
                        if (!tgt) prof.targets.vols.push_back({ std::wstring(1, L), o, sp });
                        else { if (want != o) tgt->orig = o; tgt->spoof = sp; }
                        okN++; volTg.push_back({ std::wstring(1, L), (tgt && want == o) ? tgt->orig : o, sp });
                        wchar_t b[96]; swprintf(b, 96, L"%c: 0x%08X \u2192 0x%08X", L, o, sp);
                        if (okN > 1) dd += L" | "; dd += b;
                    } else {
                        failN++;
                        whyAll += std::wstring(whyAll.empty() ? L"" : L" | ") + std::wstring(1, L) + L": " + why;
                    }
                }
            }
            if (!kaslrOk) { setL(L_VOL, ST_FAIL, L"kernel layer unavailable"); ui->OnDetail(L"Volume Serial  : unavailable (kernel layer unresolved)"); }
            else if (g_skipMask & SKIP_VOL) { setL(L_VOL, ST_NA, L"skipped (test)"); ui->OnDetail(L"Volume Serial  : skipped by SPUFME_SKIP"); }
            else if (seen == 0) { setL(L_VOL, ST_NA, L"no fixed volume found"); ui->OnDetail(L"Volume Serial  : no fixed volume found"); }
            else if (failN == 0) { setL(L_VOL, ST_PASS, volTg[0].drive + L": " + HexU32(volTg[0].spoof)); ui->OnDetail(dd + L"  (GetVolumeInformation verified; clears on restart)"); ui->OnLog(L"volume serial updated"); }
            else { setL(L_VOL, ST_FAIL, std::to_wstring(failN) + L" of " + std::to_wstring(seen) + L" volumes failed"); ui->OnDetail(dd + (whyAll.empty() ? L"" : L"  (" + whyAll + L")")); }
        }
        Trace(L"vol end");
        // GPU adapter PCI IDs: v1.36 intentionally left real. EAC maps raw PCIe ECAM (ACPI MCFG) and reads
        // VEN/DEV/SUBSYS/REV straight off the card; any RAM/registry tuple rewrite disagrees with silicon (100% mismatch).
        // GPU VEN/DEV/SUBSYS/REV is a model ID, not a unit-unique HWID, so nothing is lost by keeping it real.
        Trace(L"gpu left real");
        DIAG(L"gpu left real");
        prof.gpus.clear(); prof.targets.gpus.clear();
        setL(L_GPU, ST_NA, L"left real (ECAM-consistent)");
        ui->OnDetail(L"GPU Adapter ID : left real \u2014 PCI identity (VEN/DEV/SUBSYS/REV) unchanged so raw PCIe ECAM and registry/DXGI/NVAPI agree");
        Trace(L"gpu end");
        // MAC address (v1.34): runtime physical-RAM patch of physical adapters, verified through NDIS OIDs (clears on restart)
        Trace(L"mac begin");
        DIAG(L"mac begin");
        macRowSet = false;
        if (!(g_skipMask & SKIP_MAC)) {
            std::vector<MacAdapter> mas = EnumMacAdapters();
            if (bootMode && mas.empty()) {
                // v1.36: at boot the NIC driver may still be initialising - wait for a physical adapter before patching
                for (int w = 0; w < 30 && mas.empty(); w++) { Sleep(2000); mas = EnumMacAdapters(); }
            }
            if (mas.empty()) {
                setL(L_MAC, ST_NA, L"no physical adapter");
                ui->OnDetail(L"MAC Address    : no physical network adapter found (virtual adapters are not changed)");
                macRowSet = true;
            } else {
                int mOk = 0, mFail = 0; std::wstring det = L"MAC Address    : ";
                for (size_t ai = 0; ai < mas.size(); ai++) {
                    MacAdapter& a = mas[ai];
                    uint8_t orig[6]; memcpy(orig, a.havePerm ? a.perm : a.cur, 6);
                    std::wstring origW = MacToW(orig), desc = a.desc;
                    std::string key = W2U(a.guid);
                    int idx = -1; for (size_t i = 0; i < prof.targets.macKey.size(); i++) if (prof.targets.macKey[i] == key) { idx = (int)i; break; }
                    uint8_t nw[6]; bool haveTarget = false;
                    if (idx >= 0 && idx < (int)prof.targets.macVal.size()) haveTarget = MacFromHex(prof.targets.macVal[idx], nw);
                    if (!haveTarget) {
                        for (int t = 0; t < 16; t++) {
                            uint8_t rb[3]; RandFill(rb, 3);
                            nw[0] = (uint8_t)(orig[0] & 0xFC); nw[1] = orig[1]; nw[2] = orig[2]; nw[3] = rb[0]; nw[4] = rb[1]; nw[5] = rb[2];
                            if (memcmp(nw, orig, 6) != 0) break;
                        }
                        if (idx < 0) { prof.targets.macKey.push_back(key); prof.targets.macVal.push_back(MacHex(nw)); }
                        else prof.targets.macVal[idx] = MacHex(nw);
                    }
                    std::wstring newW = MacToW(nw);
                    if (memcmp(nw, orig, 6) == 0) { mFail++; det += desc + L": target equals original | "; continue; }
                    uint8_t ox[6]; for (int k = 0; k < 6; k++) ox[k] = orig[k] ^ 0x5A;
                    std::wstring why; std::vector<uint64_t> hits = kl.ScanMacHits(orig, 4096, why);
                    bool ok = false;
                    if (hits.empty()) { why = why.empty() ? L"MAC pattern not found in RAM" : why; }
                    else {
                        int wrote = kl.WriteMacHits(hits, nw);
                        uint8_t p2[6] = {}, c2[6] = {};
                        bool pOk = NdisQueryMacOid(a.guid, 0x01010101u, p2) && memcmp(p2, nw, 6) == 0;
                        bool cOk = NdisQueryMacOid(a.guid, 0x01010102u, c2) && memcmp(c2, nw, 6) == 0;
                        if (!cOk) { std::vector<MacAdapter> chk = EnumMacAdapters(); for (auto& x : chk) if (_wcsicmp(x.guid.c_str(), a.guid.c_str()) == 0 && memcmp(x.cur, nw, 6) == 0) cOk = true; }
                        bool pReq = a.havePerm;   // if the driver answers the permanent OID, require both permanent + current to change
                        bool allOk = wrote == (int)hits.size() && cOk && (!pReq || pOk);
                        if (allOk) { ok = true; }
                        else {
                            uint8_t ob[6]; for (int k = 0; k < 6; k++) ob[k] = ox[k] ^ 0x5A;
                            kl.WriteMacHits(hits, ob);
                            if (!cOk) why = L"current address readback mismatch (restored)";
                            else if (pReq && !pOk) why = L"permanent address readback mismatch (restored)";
                            else why = L"physical write incomplete (restored)";
                        }
                    }
                    if (ok) { mOk++; det += desc + L" " + origW + L" \u2192 " + newW + L" (" + std::to_wstring(hits.size()) + L" copies; OID verified) | "; }
                    else { mFail++; det += desc + L": " + why + L" | "; }
                }
                if (det.size() >= 3) det.erase(det.size() - 3);
                Trace(L"mac done ok=%d fail=%d", mOk, mFail);
                if (mFail == 0 && mOk > 0) { setL(L_MAC, ST_PASS, std::to_wstring(mOk) + L" adapter(s)"); ui->OnDetail(det + L"  (physical RAM patch; clears on restart)"); }
                else { setL(L_MAC, ST_FAIL, std::to_wstring(mFail) + L" adapter(s) failed"); ui->OnDetail(det); }
                macRowSet = true;
            }
        } else {
            setL(L_MAC, ST_NA, L"skipped (test)");
            ui->OnDetail(L"MAC Address    : skipped by SPUFME_SKIP");
            macRowSet = true;
        }
        Trace(L"mac end");
        Trace(L"unload begin");
        DIAG(L"unload begin");
        kl.Unload();
        DIAG(L"unload done");
        Trace(L"unload end");
        ui->OnLog(L"kernel layer unloaded");
    }

    // v1.36: align HKLM\HARDWARE\DeviceMap\Scsi\...\Identifier with the spoofed disk serials (EAC reads this mirror in ring 0)
    if (!res.kernelUnavailable && !diskTg.empty() && !(g_skipMask & SKIP_DISK)) {
        DevMapSync dm = SyncDeviceMapScsi(diskTg, true);
        Trace(L"devicemap scsi changed=%d already=%d other=%d failed=%d", dm.changed, dm.already, dm.other, dm.failed);
        if (dm.changed || dm.failed) {
            std::wstring dmd = L"DeviceMap Scsi  : " + std::to_wstring(dm.changed) + L" identifier(s) aligned to spoofed disk serial" +
                (dm.failed ? (L", " + std::to_wstring(dm.failed) + L" failed") : L"");
            if (!dm.detail.empty()) dmd += L"  (" + dm.detail + L")";
            ui->OnDetail(dmd);
            if (dm.changed) ui->OnLog(L"device-map disk identifier aligned");
        }
    }

    // ---------- registry SMBIOS mirror ----------
    bool regUuidOk = false, regSerOk = false;
    Trace(L"reg smbios begin");
    bool regSmbOk = PatchRegistrySmbios(tg.smb, regUuidOk, regSerOk);
    Trace(L"reg smbios done ok=%d", regSmbOk ? 1 : 0);
    DIAG(L"reg smbios done ok=" + std::to_wstring(regSmbOk ? 1 : 0));

    // ---------- refresh system management cache, re-read via WMI / RSMB ----------
    Trace(L"wmi refresh begin");
    DIAG(L"wmi refresh begin");
    WmiSnap w;
    RefreshWmiSnap(w, &tg.uuidStr, &tg.smb.t1ser, &tg.smb.t2ser);
    Trace(L"wmi refresh end open=%d", w.open ? 1 : 0);
    DIAG(L"wmi refresh end");
    ui->OnLog(L"system management cache refreshed");
    std::vector<uint8_t> rr, rt; bool rsmbOk = ReadRsmbRaw(rr, &rt); SmbVals rv = rsmbOk ? ReadSmbVals(rt) : SmbVals{};
    std::string expUuidU = UpperA(tg.uuidStr);
    SmbVals tv; tv.ok = true; tv.uuid = tg.uuidStr; tv.t1ser = tg.smb.t1ser; tv.t1sku = tg.smb.t1sku; tv.t2ser = tg.smb.t2ser; tv.t4ser = tg.smb.t4ser;
    tv.t3ser = tg.smb.t3ser; tv.t3asset = tg.smb.t3asset; tv.memMfg = tg.smb.memMfg; tv.memSer = tg.smb.memSer; tv.memAsset = tg.smb.memAsset; tv.memPart = tg.smb.memPart;
    tv.t4mfg = tg.smb.t4mfg; tv.t4ver = tg.smb.t4ver; tv.t4asset = tg.smb.t4asset; tv.t4part = tg.smb.t4part;
    auto sveq = [](const SmbVals& a, const SmbVals& b) {
        return a.t1ser == b.t1ser && a.t1sku == b.t1sku && a.t2ser == b.t2ser && a.t4ser == b.t4ser && a.t3ser == b.t3ser && a.t3asset == b.t3asset &&
               a.t4mfg == b.t4mfg && a.t4ver == b.t4ver && a.t4asset == b.t4asset && a.t4part == b.t4part &&
               a.memSer == b.memSer && a.memMfg == b.memMfg && a.memAsset == b.memAsset && a.memPart == b.memPart;
    };

    // SMBIOS UUID row
    {
        bool rsmbEq = rsmbOk && UpperA(TrimSp(rv.uuid)) == expUuidU;
        bool wmiRawEq = w.rawOk && UpperA(TrimSp(w.raw.uuid)) == expUuidU;
        bool wmiEq = UpperA(TrimSp(w.uuid)) == expUuidU;
        bool pass = !res.kernelUnavailable && physUuidOk && mssUuidOk && regSmbOk && regUuidOk && rsmbEq && wmiRawEq && wmiEq;
        DIAG(L"row uuid phys=" + std::to_wstring(physUuidOk ? 1 : 0) + L" regsmb=" + std::to_wstring(regSmbOk ? 1 : 0) + L" reguuid=" + std::to_wstring(regUuidOk ? 1 : 0) + L" rsmb=" + std::to_wstring(rsmbEq ? 1 : 0) + L" wmiraw=" + std::to_wstring(wmiRawEq ? 1 : 0) + L" wmi=" + std::to_wstring(wmiEq ? 1 : 0) + L" pass=" + std::to_wstring(pass ? 1 : 0));
        if (pass) {
            setL(L_UUID, ST_PASS, U2W(tg.uuidStr));
            ui->OnDetail(L"SMBIOS UUID    : " + U2W(origVals.uuid) + L" \u2192 " + U2W(tg.uuidStr) + L"  (physical, RSMB, WMI verified)");
        } else {
            setL(L_UUID, ST_FAIL, L"verification failed");
            ui->OnDetail(L"SMBIOS UUID    : " + U2W(origVals.uuid) + L" \u2192 " + U2W(tg.uuidStr) + L"  (phys=" + std::to_wstring(physUuidOk ? 1 : 0) + L" mss=" + std::to_wstring(mssUuidOk ? 1 : 0) +
                L" reg=" + std::to_wstring((regSmbOk && regUuidOk) ? 1 : 0) + L" rsmb=" + (rsmbEq ? L"ok" : L"diff") + L" wmi=" + (wmiEq ? L"ok" : L"diff") + L" wmiraw=" + (wmiRawEq ? L"ok" : L"diff") + L")");
        }
    }
    // SMBIOS Serials row
    {
        bool rsmbEq = rsmbOk && sveq(rv, tv);
        bool wmiRawEq = w.rawOk && sveq(w.raw, tv);
        bool wmiBios = tg.smb.t1ser.empty() || SerEq(w.bios, tg.smb.t1ser);
        bool wmiBb = tg.smb.t2ser.empty() || SerEq(w.bb, tg.smb.t2ser);
        bool pass = !res.kernelUnavailable && physSerOk && mssSerOk && regSmbOk && regSerOk && rsmbEq && wmiRawEq && wmiBios && wmiBb;
        DIAG(L"row serials phys=" + std::to_wstring(physSerOk ? 1 : 0) + L" regsmb=" + std::to_wstring(regSmbOk ? 1 : 0) + L" regser=" + std::to_wstring(regSerOk ? 1 : 0) + L" rsmb=" + std::to_wstring(rsmbEq ? 1 : 0) + L" wmiraw=" + std::to_wstring(wmiRawEq ? 1 : 0) + L" wmibios=" + std::to_wstring(wmiBios ? 1 : 0) + L" wmibb=" + std::to_wstring(wmiBb ? 1 : 0) + L" pass=" + std::to_wstring(pass ? 1 : 0));
        std::wstring d = L"SMBIOS Serials : ";
        d += L"S1 " + U2W(origVals.t1ser) + L" \u2192 " + U2W(tg.smb.t1ser);
        d += L" | SKU " + U2W(origVals.t1sku) + L" \u2192 " + U2W(tg.smb.t1sku);
        d += L" | BB " + U2W(origVals.t2ser) + L" \u2192 " + U2W(tg.smb.t2ser);
        d += L" | T4 " + U2W(origVals.t4ser) + L" \u2192 " + U2W(tg.smb.t4ser);
        if (!origVals.t4mfg.empty() || !tg.smb.t4mfg.empty()) d += L" (CPU " + U2W(origVals.t4mfg) + L" " + U2W(origVals.t4ver) + L" \u2192 " + U2W(tg.smb.t4mfg) + L" " + U2W(tg.smb.t4ver) + L", part " + U2W(tg.smb.t4part) + L")";
        if (!origVals.t4asset.empty()) d += L" asset " + U2W(origVals.t4asset) + L" \u2192 " + U2W(tg.smb.t4asset);
        if (!origVals.t3ser.empty() || !tg.smb.t3ser.empty()) d += L" | Chassis " + U2W(origVals.t3ser) + L" \u2192 " + U2W(tg.smb.t3ser);
        for (size_t mi = 0; mi < tg.smb.memSer.size() && mi < 6; mi++) {
            if (tg.smb.memSer[mi].empty() && tg.smb.memPart[mi].empty()) continue;
            d += L" | RAM" + std::to_wstring(mi) + L" " + U2W(origVals.memSer[mi]) + L" \u2192 " + U2W(tg.smb.memSer[mi]);
            if (!tg.smb.memPart[mi].empty()) d += L" (part " + U2W(origVals.memPart[mi]) + L" \u2192 " + U2W(tg.smb.memPart[mi]) + L")";
        }
        if (pass) {
            setL(L_SERS, ST_PASS, Ellipsis(U2W(tg.smb.t1ser), 30));
            ui->OnDetail(d + L"  (physical, RSMB, WMI verified)");
        } else {
            setL(L_SERS, ST_FAIL, L"verification failed");
            ui->OnDetail(d + L"  (phys=" + std::to_wstring(physSerOk ? 1 : 0) + L" mss=" + std::to_wstring(mssSerOk ? 1 : 0) + L" reg=" + std::to_wstring((regSmbOk && regSerOk) ? 1 : 0) +
                L" rsmb=" + (rsmbEq ? L"ok" : L"diff") + L" wmi=" + ((wmiBios && wmiBb) ? L"ok" : L"diff") + L" wmiraw=" + (wmiRawEq ? L"ok" : L"diff") + L")");
        }
    }

    // ---------- MAC address (v1.34 row set in the kernel phase; here only heal <=1.26 registry overrides) ----------
    Trace(L"mac heal begin");
    {
        if (!macRowSet) {
            if (prof.nics.empty()) {
                setL(L_MAC, ST_NA, L"no adapter found");
                ui->OnDetail(L"MAC Address    : no adapter found");
            } else {
                std::vector<std::wstring> heal;
                for (auto& n : prof.nics) {
                    std::wstring path = std::wstring(kNicBase) + L"\\" + n.key, got;
                    bool have = RegGetStr(path.c_str(), L"NetworkAddress", got);
                    bool wantOrig = n.hadNetAddr && !n.netAddr.empty();
                    if (wantOrig) { if (!have || _wcsicmp(got.c_str(), n.netAddr.c_str()) != 0) { if (SetStrWithFix(path.c_str(), L"NetworkAddress", n.netAddr)) heal.push_back(n.key); } }
                    else if (have) { if (DelValWithFix(path.c_str(), L"NetworkAddress")) heal.push_back(n.key); }
                }
                if (!heal.empty()) { RestartAdaptersForKeys(heal, 3000); ui->OnLog(L"cleared a leftover network address override"); }
                setL(L_MAC, ST_NA, L"not changed (hardware address)");
                ui->OnDetail(L"MAC Address    : not changed \u2014 the adapter keeps its hardware address");
            }
        } else {
            // Heal overrides written by <=1.26 even when the runtime MAC layer already set the row.
            std::vector<std::wstring> heal;
            for (auto& n : prof.nics) {
                std::wstring path = std::wstring(kNicBase) + L"\\" + n.key, got;
                bool have = RegGetStr(path.c_str(), L"NetworkAddress", got);
                bool wantOrig = n.hadNetAddr && !n.netAddr.empty();
                if (wantOrig) { if (!have || _wcsicmp(got.c_str(), n.netAddr.c_str()) != 0) { if (SetStrWithFix(path.c_str(), L"NetworkAddress", n.netAddr)) heal.push_back(n.key); } }
                else if (have) { if (DelValWithFix(path.c_str(), L"NetworkAddress")) heal.push_back(n.key); }
            }
            if (!heal.empty()) { RestartAdaptersForKeys(heal, 3000); ui->OnLog(L"cleared a leftover network address override"); }
        }
    }

    Trace(L"mac end; registry begin");
    DIAG(L"mac end; registry begin");
    // ---------- registry identifiers ----------
    {
        DWORD e1 = 0, e2 = 0, e3 = 0, e4 = 0, e5 = 0, f1 = 0, f2 = 0, f3 = 0, f4 = 0, f5 = 0;
        bool r1 = SetStrWithFix(kRegMg, L"MachineGuid", tg.machineGuid, &e1, &f1);
        bool r2 = SetStrWithFix(kRegPi, L"ProductId", tg.productId, &e2, &f2);
        bool r3 = SetStrWithFix(kRegHp, L"HwProfileGuid", tg.hwProfileGuid, &e3, &f3);
        bool r4 = SetStrWithFix(kRegMi, L"MachineId", tg.machineId, &e4, &f4);
        bool r5 = SetStrWithFix(kRegGpu, L"AdapterUUID", tg.adapterUuid, &e5, &f5);
        // --- Windows session IDs: SusClientId, DigitalProductId(4), ComputerName / Hostname ---
        DWORD e6 = 0, e7 = 0, e8 = 0, e9 = 0;
        bool wSus = true, wDp = true, wDp4 = true, wNames = true;
        if (prof.origSusClientIdPresent) { lastSus = tg.susClientId; wSus = SetStrWithFix(kRegWu, L"SusClientId", lastSus, &e6); }
        if (prof.origDpPresent)          { lastDp  = tg.digitalProductId;  wDp  = SetBinWithFix(kRegPi, L"DigitalProductId", lastDp, &e7); }
        if (prof.origDp4Present)         { lastDp4 = tg.digitalProductId4; wDp4 = SetBinWithFix(kRegPi, L"DigitalProductId4", lastDp4, &e8); }
        if (!prof.origNames.empty()) {
            lastName = tg.computerName;
            for (auto& nv : prof.origNames) {
                std::wstring got; DWORD e = 0;
                if (!SetStrWithFix(nv.path.c_str(), nv.name.c_str(), lastName, &e) || !RegGetStr(nv.path.c_str(), nv.name.c_str(), got) || got != lastName) { wNames = false; e9 = e; }
            }
        }
        bool r6 = true; std::wstring chwNew;
        if (prof.chwKnown && prof.origChwPresent) {
            if (prof.chwTarget.empty()) {
                std::wstring t = U2W(RandomizeLike(W2U(prof.origChw)));
                for (int k = 0; k < 8 && t == prof.origChw; k++) t = U2W(RandomizeLike(W2U(prof.origChw)));
                prof.chwTarget = t;
            }
            chwNew = prof.chwTarget;
            DWORD eChw = 0; r6 = SetStrWithFix(kRegSysInfo, L"ComputerHardwareId", chwNew, &eChw);
            std::wstring back; r6 = r6 && RegGetStr(kRegSysInfo, L"ComputerHardwareId", back) && back == chwNew;
        }
        bool r7 = true; int telChanged = 0, telFail = 0, telSame = 0, nicReg = 0, gpuRestored = 0;
        for (auto& t : prof.telTgts) {
            if (!t.present) continue;
            DWORD ty = 0; std::vector<uint8_t> cur, back;
            if (t.kind == 5) {
                // v1.36: GPU MatchingDeviceId is kept real (raw PCIe ECAM reads the real silicon IDs)
                bool have = RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, cur);
                t.target = t.orig;
                if (have && cur == t.orig) continue;
                bool wok = RegWriteRaw(t.hkcu, t.path.c_str(), t.name.c_str(), t.regType, t.orig);
                bool rb = wok && RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, back) && back == t.orig;
                if (rb) gpuRestored++; else { telFail++; r7 = false; }
                continue;
            }
            if (!TelMintTarget(t, prof.targets)) { telFail++; r7 = false; continue; }
            bool hadCur = RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, cur);
            if (hadCur && cur == t.target) { telSame++; continue; }
            bool wok = RegWriteRaw(t.hkcu, t.path.c_str(), t.name.c_str(), t.regType, t.target);
            bool rb = wok && RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, back) && back == t.target;
            if (rb) { telChanged++; if (t.kind == 6) nicReg++; } else { telFail++; r7 = false; }
        }
        bool pass = r1 && r2 && r3 && r4 && r5 && r6 && r7 && wSus && wDp && wDp4 && wNames;
        std::wstring d = L"Registry ID    : MachineGuid " + prof.origMachineGuid + L" \u2192 " + tg.machineGuid +
            L" | ProductId " + prof.origProductId + L" \u2192 " + tg.productId +
            L" | HwProfileGuid " + prof.origHwProfileGuid + L" \u2192 " + tg.hwProfileGuid +
            L" | MachineId " + prof.origMachineId + L" \u2192 " + tg.machineId +
            L" | GPU AdapterUUID " + (prof.origAdapterUuidPresent ? prof.origAdapterUuid : std::wstring(L"(absent)")) + L" \u2192 " + tg.adapterUuid;
        if (prof.origSusClientIdPresent) d += L" | SusClientId " + prof.origSusClientId + L" \u2192 " + lastSus;
        if (prof.origDpPresent) d += L" | DigitalProductId \u2192 random (" + std::to_wstring(prof.origDigitalProductId.size()) + L" B)";
        if (prof.origDp4Present) d += L" | DigitalProductId4 \u2192 random";
        if (!prof.origNames.empty()) d += L" | ComputerName " + prof.origNames[0].val + L" \u2192 " + lastName;
        if (prof.chwKnown && prof.origChwPresent) d += L" | ComputerHardwareId " + prof.origChw + L" \u2192 " + chwNew;
        if (telChanged + telFail > 0) {
            d += L" | Telemetry/PnP IDs " + std::to_wstring(telChanged) + L" changed";
            if (nicReg > 0) d += L" (NIC class PermanentAddress " + std::to_wstring(nicReg) + L")";
            if (telFail) d += L", " + std::to_wstring(telFail) + L" failed";
        }
        if (gpuRestored > 0) d += L" | GPU MatchingDeviceId restored to real (ECAM-consistent)";
        if (pass) { setL(L_REG, ST_PASS, L"MachineGuid " + tg.machineGuid.substr(0, 8) + L"\u2026"); ui->OnDetail(d); }
        else {
            std::wstring g1, g2, g3, g4, g5;
            RegGetStr(kRegMg, L"MachineGuid", g1); RegGetStr(kRegPi, L"ProductId", g2); RegGetStr(kRegHp, L"HwProfileGuid", g3); RegGetStr(kRegMi, L"MachineId", g4); RegGetStr(kRegGpu, L"AdapterUUID", g5);
            setL(L_REG, ST_FAIL, L"verification failed");
            ui->OnDetail(d + L"  (verify=" + std::to_wstring(r1) + std::to_wstring(r2) + std::to_wstring(r3) + std::to_wstring(r4) + std::to_wstring(r5) +
                L" err=" + std::to_wstring(e1) + L"/" + std::to_wstring(e2) + L"/" + std::to_wstring(e3) + L"/" + std::to_wstring(e4) + L"/" + std::to_wstring(e5) +
                L" fix=" + std::to_wstring(f1) + L"/" + std::to_wstring(f2) + L"/" + std::to_wstring(f3) + L"/" + std::to_wstring(f4) + L"/" + std::to_wstring(f5) +
                L" win=" + std::to_wstring(wSus ? 1 : 0) + std::to_wstring(wDp ? 1 : 0) + std::to_wstring(wDp4 ? 1 : 0) + std::to_wstring(wNames ? 1 : 0) +
                L" winerr=" + std::to_wstring(e6) + L"/" + std::to_wstring(e7) + L"/" + std::to_wstring(e8) + L"/" + std::to_wstring(e9) +
                L" got=[" + g1 + L"][" + g2 + L"][" + g3 + L"][" + g4 + L"][" + g5 + L"])");
        }
    }

    Trace(L"edid begin");
    DIAG(L"edid begin");
    // ---------- Display / Monitor ID (EDID serial) ----------
    {
        if (prof.edids.empty()) {
            setL(L_EXTRA, ST_NA, L"no monitor EDID found");
            ui->OnDetail(L"Display / Monitor ID : no monitor EDID (EDID) found on this system");
        } else {
            int okN = 0, failN = 0; std::wstring d = L"Display / Monitor ID : ";
            for (size_t i = 0; i < prof.edids.size(); i++) {
                const auto& eo = prof.edids[i];
                std::vector<uint8_t> now; bool have = RegGetBin(eo.keyRel.c_str(), L"EDID", now) && now.size() >= 128;
                std::vector<uint8_t> patched;
                if (i < prof.targets.edidSpoof.size() && prof.targets.edidSpoof[i].size() == eo.orig.size()) patched = prof.targets.edidSpoof[i];
                else {
                    patched = PatchEdid(eo.orig);
                    if (prof.targets.edidSpoof.size() < prof.edids.size()) prof.targets.edidSpoof.resize(prof.edids.size());
                    prof.targets.edidSpoof[i] = patched;
                }
                DWORD e = 0; bool w = have && SetBinWithFix(eo.keyRel.c_str(), L"EDID", patched, &e);
                std::vector<uint8_t> back; bool rb = RegGetBin(eo.keyRel.c_str(), L"EDID", back) && back == patched;
                if (w && rb) okN++; else failN++;
                if (i) d += L" | ";
                wchar_t b1[32], b2[32]; swprintf(b1, 32, L"0x%08X", EdidSerial(eo.orig)); swprintf(b2, 32, L"0x%08X", EdidSerial(patched));
                d += L"monitor " + std::to_wstring(i) + L": serial " + b1 + L" \u2192 " + b2 + (w && rb ? L" (ok)" : L" (failed err=" + std::to_wstring(e) + L")");
            }
            if (failN == 0) { setL(L_EXTRA, ST_PASS, L"EDID serial randomized (" + std::to_wstring(okN) + L")"); ui->OnDetail(d); }
            else { setL(L_EXTRA, ST_FAIL, L"EDID write failed"); ui->OnDetail(d); }
        }
    }

    Trace(L"mounted begin");
    DIAG(L"mounted begin");
    // ---------- MountedDevices volume labels (names only; mapping data never altered) ----------
    {
        Phase1Res mr; if (bootMode) { mr.any = false; mr.detail = L"not applied in boot mode"; } else mr = DoMountedApply(prof);
        Trace(L"mounted done ok=%d fail=%d any=%d", mr.ok, mr.fail, mr.any ? 1 : 0);
        if (!mr.any) { setL(L_MOUNT, ST_NA, bootMode ? L"boot mode" : L"no stale volume labels"); ui->OnDetail(L"Mounted Volume ID : " + (mr.detail.empty() ? L"no stale volume labels" : mr.detail)); }
        else if (mr.fail == 0) { setL(L_MOUNT, ST_PASS, std::to_wstring(mr.ok) + L" volume label(s)"); ui->OnDetail(L"Mounted Volume ID : " + mr.detail + L"  (registry names verified; mapping data unchanged; clears on restart)"); ui->OnLog(L"mounted volume labels updated"); }
        else { setL(L_MOUNT, ST_FAIL, std::to_wstring(mr.fail) + L" of " + std::to_wstring(mr.ok + mr.fail) + L" failed"); ui->OnDetail(L"Mounted Volume ID : " + mr.detail + (mr.why.empty() ? L"" : L"  (" + mr.why + L")")); }
    }
    Trace(L"usb begin");
    DIAG(L"usb begin");
    // ---------- USBSTOR / USB serial instance names ----------
    {
        Phase1Res ur; if (bootMode) { ur.any = false; ur.detail = L"not applied in boot mode"; } else ur = DoUsbApply(prof);
        Trace(L"usb done ok=%d fail=%d any=%d", ur.ok, ur.fail, ur.any ? 1 : 0);
        if (!ur.any) { setL(L_USB, ST_NA, bootMode ? L"boot mode" : L"no offline USB serial"); ui->OnDetail(L"USB Serial     : " + (ur.detail.empty() ? L"no removable USB storage / serial instance found on this system" : ur.detail)); }
        else if (ur.fail == 0) { setL(L_USB, ST_PASS, std::to_wstring(ur.ok) + L" USB serial(s)"); ui->OnDetail(L"USB Serial     : " + ur.detail + L"  (registry readback verified; clears on restart)"); ui->OnLog(L"USB serial names updated"); }
        else { setL(L_USB, ST_FAIL, std::to_wstring(ur.fail) + L" of " + std::to_wstring(ur.ok + ur.fail) + L" failed"); ui->OnDetail(L"USB Serial     : " + ur.detail + (ur.why.empty() ? L"" : L"  (" + ur.why + L")")); }
    }

    Trace(L"registry end; tpm begin");
    DIAG(L"tpm begin");
    // ---------- TPM presence (v1.27: hiding is opt-in, default = leave the TPM alone) ----------
    {
        if (!prof.origTpmPresent) {
            setL(L_TPM, ST_NA, L"not present");
            ui->OnDetail(L"TPM Presence   : not present on this system");
        } else if (!prof.optHideTpm) {
            DWORD cur = 0xFFFFFFFF; bool have = RegGetDword(kRegTpm, L"Start", cur);
            if (have && cur != prof.origTpmStart && prof.origTpmStart != 0) {
                RegSetDword(kRegTpm, L"Start", prof.origTpmStart); RegGetDword(kRegTpm, L"Start", cur);
            }
            setL(L_TPM, ST_NA, L"left enabled (opt-in)");
            ui->OnDetail(L"TPM Presence   : left enabled (Start " + std::to_wstring(have ? cur : prof.origTpmStart) + L", not hidden)");
        } else {
            bool ok = RegSetDword(kRegTpm, L"Start", 0); DWORD got = 1; bool rb = RegGetDword(kRegTpm, L"Start", got);
            if (ok && rb && got == 0) { setL(L_TPM, ST_PASS, L"hidden (Start=0)"); ui->OnDetail(L"TPM Presence   : Start " + std::to_wstring(prof.origTpmStart) + L" \u2192 0"); }
            else { setL(L_TPM, ST_FAIL, L"could not disable"); ui->OnDetail(L"TPM Presence   : Start " + std::to_wstring(prof.origTpmStart) + L" \u2192 0 (write verify failed, readback=" + std::to_wstring(got) + L")"); }
        }
    }

    // ---------- persist per-run targets ----------
    prof.gpus.clear(); prof.targets.gpus.clear();   // v1.36: GPU PCI identity is never spoofed (ECAM-consistent)
    prof.applied = true;
    prof.lastUuid = tg.uuidStr; prof.lastUuidHex = HexStr(tg.smb.uuid, 16);
    prof.lastT1Ser = tg.smb.t1ser; prof.lastT1Sku = tg.smb.t1sku; prof.lastT2Ser = tg.smb.t2ser; prof.lastT4Ser = tg.smb.t4ser;
    prof.lastT4Mfg = U2W(tg.smb.t4mfg); prof.lastT4Ver = U2W(tg.smb.t4ver); prof.lastT4Asset = U2W(tg.smb.t4asset); prof.lastT4Part = U2W(tg.smb.t4part);
    prof.lastDisks = diskTg;
    prof.lastVols = volTg;
    prof.lastMachineGuid = tg.machineGuid; prof.lastProductId = tg.productId; prof.lastHwProfileGuid = tg.hwProfileGuid;
    prof.lastMachineId = tg.machineId; prof.lastAdapterUuid = tg.adapterUuid;
    prof.lastTpmDisabled = prof.origTpmPresent && prof.optHideTpm;
    prof.lastSusPresent = prof.origSusClientIdPresent; prof.lastSusClientId = lastSus;
    prof.lastDpPresent = prof.origDpPresent; prof.lastDigitalProductId = lastDp;
    prof.lastDp4Present = prof.origDp4Present; prof.lastDigitalProductId4 = lastDp4;
    prof.lastComputerName = lastName;
    prof.lastSmbTable = physTableOk ? patchedTable : std::vector<uint8_t>{};
    prof.lastStamp = (uint64_t)time(nullptr);
    prof.targets.valid = true;
    prof.version = 3;
    DIAG(L"save profile");
    SaveProfile(prof);
    DIAG(L"apply done");

    CleanupResult clr;
    if (interactiveRun) {
        clr = RunPostSpoofCleanup(false);
        for (auto& l : clr.lines) { ui->OnLog(L"cleanup: " + l); ui->OnDetail(L"Cleanup        : " + l); }
        Trace(L"cleanup cleaned=%d absent=%d skipped=%d", clr.cleaned, clr.absent, clr.skipped);
    }

    if (!bootMode) {
        if (BootTaskInstalled()) { RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kResetTaskName) + L" /F", 15000); ui->OnLog(L"boot task active \u2014 automatic reset disabled"); }
        else { bool rok = InstallResetTask(); ui->OnLog(rok ? L"automatic reset on restart scheduled" : L"could not schedule automatic reset"); }
    }

    int pass = 0, fail = 0, na = 0;
    for (int i = 0; i < L_COUNT; i++) { if (st[i] == ST_PASS) pass++; else if (st[i] == ST_FAIL) fail++; else if (st[i] == ST_NA) na++; else { st[i] = ST_FAIL; fail++; ui->OnLayer(i, ST_FAIL, L"not applied"); } }
    res.failed = fail; res.pass = pass; res.na = na;
    std::wstring sumTxt = (fail == 0) ? std::wstring(L"All layers PASS") : (std::to_wstring(fail) + L" layers failed \u2014 see details");
    if (interactiveRun && fail == 0) sumTxt += L" \u2014 " + gcr.ShortLine(L"pre-clean") + L"; " + clr.ShortLine();
    ui->OnSummary(sumTxt);
    ui->OnLog(L"spoof complete: " + std::to_wstring(pass) + L" passed, " + std::to_wstring(fail) + L" failed, " + std::to_wstring(na) + L" not applicable");
    if (interactiveRun && fail == 0) {
        wchar_t act[320];
        swprintf(act, 320, L"Spoof active: %d passed, %d failed, %d N/A  \u00B7  Pre-clean: %d cleaned, %d skipped  \u00B7  Cleanup: %d cleaned, %d skipped", pass, fail, na, gcr.cleaned, gcr.skipped, clr.cleaned, clr.skipped);
        std::wstring ck = L"POST-SPOOF CHECKLIST\r\n";
        ck += std::wstring(L"  \u2022 ") + act + L"\r\n";
        ck += L"  \u2022 Pre-spoof cleanup done: Steam / EasyAntiCheat / game / Windows recent traces checked before the spoof started\r\n";
        ck += L"  \u2022 USE A NEW GAME ACCOUNT \u2014 a banned account stays banned\r\n";
        ck += L"  \u2022 TURN YOUR VPN ON BEFORE LAUNCHING\r\n";
        ck += L"  \u2022 Do not launch during Apply \u00B7 Verify any time \u00B7 Install Boot Task to keep the spoof after restart";
        ui->OnChecklist(ck);
    }
    Trace(L"apply end pass=%d fail=%d na=%d", pass, fail, na);
    if (res.kernelUnavailable) ui->OnLog(L"spoof applied partially \u2014 kernel layer unavailable");
    return res;
}

// ======================= VERIFY =======================
static int DoVerify(UiSink* ui) {
    ui->OnDetail(L"", true);
    for (int i = 0; i < L_COUNT; i++) ui->OnLayer(i, ST_PENDING, L"checking\u2026");
    ui->OnSummary(L"Verifying layers\u2026");
    ui->OnLog(L"verification started");
    Prof prof;
    if (!LoadProfileFile(kProfPath, prof)) {
        ui->OnLog(L"no saved profile \u2014 run Apply first");
        for (int i = 0; i < L_COUNT; i++) ui->OnLayer(i, ST_NA, L"no profile");
        ui->OnSummary(L"No profile \u2014 run Apply first");
        return 0;
    }
    ui->OnLog(L"reading values through independent system paths");
    WmiSnap w;
    if (prof.applied) RefreshWmiSnap(w, &prof.lastUuid, &prof.lastT1Ser, &prof.lastT2Ser);
    else RefreshWmiSnap(w, nullptr, nullptr, nullptr);
    std::vector<uint8_t> rr, rt; bool rsmbOk = ReadRsmbRaw(rr, &rt); SmbVals rv = rsmbOk ? ReadSmbVals(rt) : SmbVals{};

    // kernel layer: physical read (brief load) + KASLR
    KernelCompat kc = CheckKernelCompat();
    KernelLayer kl; bool kup = kc.ok && kl.Load();
    bool kaslrOk = false, physRead = false; uint64_t kbase = 0, phys = 0; uint32_t tlen = 0;
    SmbVals pv;
    if (!kup) {
        if (kc.ok) ui->OnLog(L"kernel layer unavailable (code " + std::to_wstring(kl.lastCode) + L")");
        else ui->OnLog(L"kernel layer unavailable (unsupported Windows build " + kc.ntVer + L")");
    } else {
        ui->OnLog(L"kernel layer loaded");
        kaslrOk = kl.ResolveBase(kc.prof); kbase = kl.ntBase;
        if (kaslrOk) {
            ui->OnLog(L"kernel layer ready");
            bool got = false;
            size_t wantLen = prof.lastSmbTable.size() >= 0x1E ? prof.lastSmbTable.size() : prof.origTable.size();
            // preferred: firmware table in reserved gaps below 4GB (holds the patched table after Apply)
            if (wantLen >= 0x1E && wantLen <= 0x2000) {
                uint64_t fp = 0;
                if (!prof.lastSmbTable.empty() && kl.FindSmbiosInGaps(prof.lastSmbTable, fp)) {
                    std::vector<uint8_t> tbl(wantLen);
                    kl.PhysRead(fp, tbl.data(), (uint32_t)wantLen);
                    SmbVals v = ReadSmbVals(tbl);
                    if (v.ok) { pv = v; phys = fp; tlen = (uint32_t)wantLen; physRead = true; got = true; }
                }
                if (!got && !prof.origTable.empty() && kl.FindSmbiosInGaps(prof.origTable, fp)) {
                    std::vector<uint8_t> tbl(wantLen);
                    kl.PhysRead(fp, tbl.data(), (uint32_t)wantLen);
                    SmbVals v = ReadSmbVals(tbl);
                    if (v.ok) { pv = v; phys = fp; tlen = (uint32_t)wantLen; physRead = true; got = true; }
                }
            }
            if (!got) {
                uint64_t ph = 0; uint32_t len = 0; std::vector<uint8_t> tbl;
                if (kl.FindSmbiosTable(ph, len, tbl)) { pv = ReadSmbVals(tbl); phys = ph; tlen = len; physRead = true; got = true; }
            }
            if (!got && prof.lastSmbTable.size() >= 0x1E) {
                std::vector<uint64_t> hits; std::wstring why;
                if (kl.ScanPhys(prof.lastSmbTable, hits, 16, why)) {
                    std::vector<uint8_t> tbl(prof.lastSmbTable.size());
                    if (kl.PhysRead(hits[0], tbl.data(), (uint32_t)tbl.size()) && tbl == prof.lastSmbTable) {
                        pv = ReadSmbVals(tbl); phys = hits[0]; tlen = (uint32_t)tbl.size(); physRead = true;
                    }
                }
            }
        }
        kl.Unload();
        ui->OnLog(L"kernel layer unloaded");
    }

    LStatus st[L_COUNT]; std::wstring prv[L_COUNT]; std::wstring det[L_COUNT];
    for (int i = 0; i < L_COUNT; i++) { st[i] = ST_PENDING; prv[i] = L""; }
    std::string expUuidU = UpperA(TrimSp(prof.lastUuid));
    bool applied = prof.applied;

    // UUID
    {
        bool physEq = physRead && UpperA(TrimSp(pv.uuid)) == expUuidU;
        bool rsmbEq = rsmbOk && UpperA(TrimSp(rv.uuid)) == expUuidU;
        bool rawEq = w.rawOk && UpperA(TrimSp(w.raw.uuid)) == expUuidU;
        bool wmiEq = UpperA(TrimSp(w.uuid)) == expUuidU;
        bool pass = applied && physEq && rsmbEq && rawEq && wmiEq;
        st[L_UUID] = pass ? ST_PASS : ST_FAIL;
        prv[L_UUID] = pass ? U2W(prof.lastUuid) : L"mismatch";
        det[L_UUID] = L"SMBIOS UUID    : expected " + U2W(prof.lastUuid) + L" | physical " + U2W(physRead ? pv.uuid : std::string("unavailable")) + L" | RSMB " + U2W(rsmbOk ? rv.uuid : std::string("n/a")) +
            L" | WMI raw " + U2W(w.rawOk ? w.raw.uuid : std::string("n/a")) + L" | WMI " + U2W(w.uuid.empty() ? std::string("n/a") : w.uuid);
    }
    // Serials
    {
        auto cpuEq = [&](const SmbVals& x) {
            if (!prof.lastT4Mfg.empty() && U2W(x.t4mfg) != prof.lastT4Mfg) return false;
            if (!prof.lastT4Ver.empty() && U2W(x.t4ver) != prof.lastT4Ver) return false;
            if (!prof.lastT4Asset.empty() && U2W(x.t4asset) != prof.lastT4Asset) return false;
            if (!prof.lastT4Part.empty() && U2W(x.t4part) != prof.lastT4Part) return false;
            return true;
        };
        bool physEq = physRead && SerEq(pv.t1ser, prof.lastT1Ser) && SerEq(pv.t1sku, prof.lastT1Sku) && SerEq(pv.t2ser, prof.lastT2Ser) && SerEq(pv.t4ser, prof.lastT4Ser) && cpuEq(pv);
        bool rsmbEq = rsmbOk && SerEq(rv.t1ser, prof.lastT1Ser) && SerEq(rv.t1sku, prof.lastT1Sku) && SerEq(rv.t2ser, prof.lastT2Ser) && SerEq(rv.t4ser, prof.lastT4Ser) && cpuEq(rv);
        bool rawEq = w.rawOk && SerEq(w.raw.t1ser, prof.lastT1Ser) && SerEq(w.raw.t1sku, prof.lastT1Sku) && SerEq(w.raw.t2ser, prof.lastT2Ser) && SerEq(w.raw.t4ser, prof.lastT4Ser) && cpuEq(w.raw);
        bool wmiBios = prof.lastT1Ser.empty() || SerEq(w.bios, prof.lastT1Ser);
        bool wmiBb = prof.lastT2Ser.empty() || SerEq(w.bb, prof.lastT2Ser);
        bool pass = applied && physEq && rsmbEq && rawEq && wmiBios && wmiBb;
        st[L_SERS] = pass ? ST_PASS : ST_FAIL;
        prv[L_SERS] = pass ? Ellipsis(U2W(prof.lastT1Ser), 30) : L"mismatch";
        det[L_SERS] = L"SMBIOS Serials : expected S1 " + U2W(prof.lastT1Ser) + L" / SKU " + U2W(prof.lastT1Sku) + L" / BB " + U2W(prof.lastT2Ser) + L" / T4 " + U2W(prof.lastT4Ser) +
            L" | physical S1 " + U2W(physRead ? pv.t1ser : std::string("n/a")) + L" BB " + U2W(physRead ? pv.t2ser : std::string("n/a")) +
            L" | RSMB S1 " + U2W(rsmbOk ? rv.t1ser : std::string("n/a")) + L" BB " + U2W(rsmbOk ? rv.t2ser : std::string("n/a")) +
            L" | WMI BIOS " + U2W(w.bios.empty() ? std::string("n/a") : w.bios) + L" BB " + U2W(w.bb.empty() ? std::string("n/a") : w.bb);
    }
    // Disk
    {
        if (prof.lastDisks.empty()) {
            st[L_DISK] = applied ? ST_NA : ST_FAIL;
            prv[L_DISK] = applied ? L"no disk serial exposed" : L"not applied";
            det[L_DISK] = L"Disk Serial    : no recorded disk targets";
        } else {
            bool all = true; std::wstring d = L"Disk Serial    : "; 
            for (size_t k = 0; k < prof.lastDisks.size(); k++) {
                auto& dt = prof.lastDisks[k];
                std::string cur = TrimSp(DiskSerialAt((int)dt.index));
                bool eq = SerEq(cur, W2U(dt.spoof)) || (!NormSerial(cur).empty() && NormSerial(cur) == NormSerial(W2U(dt.spoof)));
                if (!eq) all = false;
                if (k) d += L" | ";
                d += L"drive " + std::to_wstring(dt.index) + L" StorageQuery '" + U2W(cur) + L"' expected '" + dt.spoof + L"' (original '" + dt.orig + L"')";
            }
            bool pass = applied && all;
            st[L_DISK] = pass ? ST_PASS : ST_FAIL;
            prv[L_DISK] = pass ? Ellipsis(prof.lastDisks[0].spoof, 30) : L"not spoofed";
            det[L_DISK] = d;
        }
    }
    // Volume serial
    {
        if (prof.lastVols.empty()) {
            st[L_VOL] = applied ? ST_NA : ST_FAIL;
            prv[L_VOL] = applied ? L"no volume recorded" : L"not applied";
            det[L_VOL] = L"Volume Serial  : no recorded volume targets";
        } else {
            bool all = true; std::wstring d = L"Volume Serial  : ";
            for (size_t k = 0; k < prof.lastVols.size(); k++) {
                auto& vt = prof.lastVols[k];
                wchar_t root[8]; swprintf(root, 8, L"%ls", vt.drive.c_str()); wcscat(root, L":\\");
                DWORD vs = 0; bool q = GetVolumeInformationW(root, nullptr, 0, &vs, nullptr, nullptr, nullptr, 0) != 0;
                bool eq = q && vs == vt.spoof;
                if (!eq) all = false;
                wchar_t b1[32], b2[32], b3[32]; swprintf(b1, 32, L"0x%08X", vt.orig); swprintf(b2, 32, L"0x%08X", vt.spoof); swprintf(b3, 32, L"0x%08X", vs);
                if (k) d += L" | ";
                d += vt.drive + L": original " + b1 + L" now " + b3 + L" expected " + b2 + (eq ? L" (spoofed)" : L" (not spoofed)");
            }
            bool pass = applied && all;
            st[L_VOL] = pass ? ST_PASS : ST_FAIL;
            prv[L_VOL] = pass ? (prof.lastVols[0].drive + L": " + HexU32(prof.lastVols[0].spoof)) : L"not spoofed";
            det[L_VOL] = d;
        }
    }
    // MAC (v1.34: runtime physical-RAM MAC patch, verified through NDIS permanent + current address OIDs)
    {
        bool leftover = false; std::wstring lv;
        for (auto& n : prof.nics) {
            std::wstring path = std::wstring(kNicBase) + L"\\" + n.key, got;
            bool have = RegGetStr(path.c_str(), L"NetworkAddress", got);
            if (have && !(n.hadNetAddr && _wcsicmp(got.c_str(), n.netAddr.c_str()) == 0)) { leftover = true; lv += L" | " + n.desc + L": leftover override present"; }
        }
        std::vector<MacAdapter> mas = EnumMacAdapters();
        if (mas.empty()) { st[L_MAC] = ST_NA; prv[L_MAC] = L"no physical adapter"; det[L_MAC] = L"MAC Address    : no physical adapter found" + lv; }
        else {
            int okN = 0, failN = 0; std::wstring d = L"MAC Address    : ";
            for (size_t ai = 0; ai < mas.size(); ai++) {
                MacAdapter& a = mas[ai];
                std::string key = W2U(a.guid), spoofHex;
                for (size_t i = 0; i < prof.targets.macKey.size(); i++) if (prof.targets.macKey[i] == key) { if (i < prof.targets.macVal.size()) spoofHex = prof.targets.macVal[i]; break; }
                uint8_t want[6]; bool haveWant = MacFromHex(spoofHex, want);
                uint8_t p2[6] = {}, c2[6] = {};
                bool pOk = NdisQueryMacOid(a.guid, 0x01010101u, p2);
                bool cOk = NdisQueryMacOid(a.guid, 0x01010102u, c2);
                if (!cOk) { cOk = true; memcpy(c2, a.cur, 6); }
                bool ok = applied && haveWant && pOk && memcmp(p2, want, 6) == 0 && memcmp(c2, want, 6) == 0;
                if (ok) okN++; else failN++;
                if (ai) d += L" | ";
                d += a.desc + L": perm " + (pOk ? MacToW(p2) : std::wstring(L"?")) + L" / cur " + (cOk ? MacToW(c2) : std::wstring(L"?")) + L" expected " + (haveWant ? MacToW(want) : std::wstring(L"(none)")) + (ok ? L" (spoofed)" : L" (not spoofed)");
            }
            if (leftover) { st[L_MAC] = applied ? ST_FAIL : ST_NA; prv[L_MAC] = L"leftover override"; det[L_MAC] = d + lv; }
            else if (failN == 0) { st[L_MAC] = ST_PASS; prv[L_MAC] = std::to_wstring(okN) + L" adapter(s)"; det[L_MAC] = d; }
            else { st[L_MAC] = ST_FAIL; prv[L_MAC] = L"not spoofed"; det[L_MAC] = d + lv; }
        }
    }
    // Registry ID
    {
        std::wstring g1, g2, g3, g4, g5;
        RegGetStr(kRegMg, L"MachineGuid", g1); RegGetStr(kRegPi, L"ProductId", g2); RegGetStr(kRegHp, L"HwProfileGuid", g3);
        RegGetStr(kRegMi, L"MachineId", g4); RegGetStr(kRegGpu, L"AdapterUUID", g5);
        bool susOk = true, dpOk = true, dp4Ok = true, nameOk = true;
        { std::wstring gs; if (prof.lastSusPresent) susOk = RegGetStr(kRegWu, L"SusClientId", gs) && gs == prof.lastSusClientId; }
        { std::vector<uint8_t> gd; if (prof.lastDpPresent) dpOk = RegGetBin(kRegPi, L"DigitalProductId", gd) && gd == prof.lastDigitalProductId; }
        { std::vector<uint8_t> gd; if (prof.lastDp4Present) dp4Ok = RegGetBin(kRegPi, L"DigitalProductId4", gd) && gd == prof.lastDigitalProductId4; }
        if (!prof.lastComputerName.empty()) { for (auto& nv : prof.origNames) { std::wstring g; if (!RegGetStr(nv.path.c_str(), nv.name.c_str(), g) || g != prof.lastComputerName) nameOk = false; } }
        bool chwOk = true;
        { std::wstring gc; if (prof.chwKnown && prof.origChwPresent) chwOk = RegGetStr(kRegSysInfo, L"ComputerHardwareId", gc) && gc == prof.chwTarget; }
        bool telOk = true; int telN = 0, gpuN = 0;
        for (auto& t : prof.telTgts) {
            if (!t.present) continue;
            DWORD ty = 0; std::vector<uint8_t> back;
            if (t.kind == 5) {   // GPU MatchingDeviceId must stay real (ECAM-consistent)
                gpuN++;
                if (!RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, back) || back != t.orig) telOk = false;
                continue;
            }
            telN++;
            if (t.target.empty() || !RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, back) || back != t.target) telOk = false;
        }
        bool pass = applied && g1 == prof.lastMachineGuid && g2 == prof.lastProductId && g3 == prof.lastHwProfileGuid && g4 == prof.lastMachineId && g5 == prof.lastAdapterUuid && chwOk && telOk && susOk && dpOk && dp4Ok && nameOk;
        st[L_REG] = pass ? ST_PASS : ST_FAIL;
        prv[L_REG] = pass ? L"MachineGuid " + prof.lastMachineGuid.substr(0, 8) + L"\u2026" : L"mismatch";
        det[L_REG] = L"Registry ID    : MachineGuid '" + g1 + L"' expected '" + prof.lastMachineGuid + L"' | ProductId '" + g2 + L"' expected '" + prof.lastProductId +
            L"' | HwProfileGuid '" + g3 + L"' expected '" + prof.lastHwProfileGuid + L"' | MachineId '" + g4 + L"' expected '" + prof.lastMachineId + L"' | GPU AdapterUUID '" + g5 + L"' expected '" + prof.lastAdapterUuid + L"'" + ((prof.chwKnown && prof.origChwPresent) ? (L" | ComputerHardwareId expected '" + prof.chwTarget + L"' " + (chwOk ? L"(spoofed)" : L"(mismatch)")) : L"") + (telN ? (L" | Telemetry/PnP IDs " + std::wstring(telOk ? L"verified" : L"mismatch") + L" (" + std::to_wstring(telN) + L")") : L"") + (gpuN ? (L" | GPU MatchingDeviceId real (ECAM-consistent)") : L"");
    }
    // TPM (v1.27: hiding is opt-in, default = left enabled)
    {
        if (!prof.origTpmPresent) { st[L_TPM] = ST_NA; prv[L_TPM] = L"not present"; det[L_TPM] = L"TPM Presence   : not present on this system"; }
        else {
            DWORD got = 0xFFFFFFFF; bool rb = RegGetDword(kRegTpm, L"Start", got);
            if (!prof.optHideTpm) {
                bool visible = rb && got != 0;
                st[L_TPM] = (applied && !visible) ? ST_FAIL : ST_NA;
                prv[L_TPM] = visible ? L"not hidden (opt-in)" : L"hidden (unexpected)";
                det[L_TPM] = L"TPM Presence   : Start readback " + std::to_wstring(rb ? got : 0xFFFFFFFF) + L" (hiding is opt-in; " + std::wstring(visible ? L"left enabled)" : L"Start=0 unexpected \u2014 run Apply or Revert)");
            } else {
                bool pass = applied && rb && got == 0;
                st[L_TPM] = pass ? ST_PASS : ST_FAIL;
                prv[L_TPM] = pass ? L"hidden (Start=0)" : L"visible";
                det[L_TPM] = L"TPM Presence   : Start readback " + std::to_wstring(rb ? got : 0xFFFFFFFF) + L" expected 0 (original " + std::to_wstring(prof.origTpmStart) + L")";
            }
        }
    }
    // Display / Monitor ID
    {
        if (prof.edids.empty()) { st[L_EXTRA] = ST_NA; prv[L_EXTRA] = L"no monitor EDID found"; det[L_EXTRA] = L"Display / Monitor ID : no monitor EDID found"; }
        else {
            bool all = true; std::wstring d = L"Display / Monitor ID : ";
            for (size_t i = 0; i < prof.edids.size(); i++) {
                const auto& eo = prof.edids[i]; std::vector<uint8_t> now; bool have = RegGetBin(eo.keyRel.c_str(), L"EDID", now) && now.size() >= 128;
                bool ch = have && EdidChecksumOk(now) && ((i < prof.targets.edidSpoof.size() && prof.targets.edidSpoof[i] == now) || EdidSerial(now) != EdidSerial(eo.orig));
                if (!ch) all = false;
                if (i) d += L" | ";
                wchar_t b1[32], b2[32]; swprintf(b1, 32, L"0x%08X", EdidSerial(eo.orig)); swprintf(b2, 32, L"0x%08X", have ? EdidSerial(now) : 0u);
                d += L"monitor " + std::to_wstring(i) + L": original " + b1 + L" now " + b2 + (ch ? L" (spoofed)" : L" (not spoofed)");
            }
            bool ok = applied && all; st[L_EXTRA] = ok ? ST_PASS : ST_FAIL; prv[L_EXTRA] = ok ? L"EDID serial spoofed" : L"not spoofed"; det[L_EXTRA] = d;
        }
    }
    // GPU Adapter ID (v1.36: intentionally left real so raw PCIe ECAM and registry/DXGI/NVAPI agree)
    {
        st[L_GPU] = ST_NA; prv[L_GPU] = L"left real (ECAM-consistent)";
        det[L_GPU] = L"GPU Adapter ID : left real \u2014 PCI identity not modified (raw PCIe ECAM and registry/DXGI/NVAPI agree)";
    }
    // Mounted Volume ID
    {
        if (prof.mnts.empty()) { st[L_MOUNT] = ST_NA; prv[L_MOUNT] = L"no recorded volume IDs"; det[L_MOUNT] = L"Mounted Volume ID : no recorded volume IDs"; }
        else { std::wstring d; bool ok = VerifyMounted(prof, d); bool pass = applied && ok; st[L_MOUNT] = pass ? ST_PASS : ST_FAIL; prv[L_MOUNT] = pass ? L"volume labels spoofed" : L"not spoofed"; det[L_MOUNT] = d; }
    }
    // USB Serial
    {
        if (prof.usbRenames.empty()) { st[L_USB] = ST_NA; prv[L_USB] = L"no recorded USB serials"; det[L_USB] = L"USB Serial     : no recorded USB serial instances"; }
        else { std::wstring d; bool ok = VerifyUsb(prof, d); bool pass = applied && ok; st[L_USB] = pass ? ST_PASS : ST_FAIL; prv[L_USB] = pass ? L"USB serial(s) spoofed" : L"not spoofed"; det[L_USB] = d; }
    }
    // KASLR
    if (kaslrOk) { st[L_KASLR] = ST_PASS; prv[L_KASLR] = HexW(kbase); det[L_KASLR] = L"Kernel Base    : " + HexW(kbase) + L" (KASLR resolved, image verified)"; }
    else { st[L_KASLR] = ST_FAIL; prv[L_KASLR] = kup ? L"unresolved" : (kc.ok ? (L"kernel layer unavailable (code " + std::to_wstring(kl.lastCode) + L")") : L"unsupported build"); det[L_KASLR] = kc.ok ? L"Kernel Base    : unavailable" : (L"Kernel Base    : unavailable (Windows build " + kc.ntVer + L" is not supported)"); }
    // Physical map
    if (physRead) { st[L_PHYSMAP] = ST_PASS; prv[L_PHYSMAP] = L"table @ " + HexW(phys) + L" (" + std::to_wstring(tlen) + L" B)"; det[L_PHYSMAP] = L"Physical Map   : SMBIOS table @ " + HexW(phys) + L" (" + std::to_wstring(tlen) + L" bytes)"; }
    else { st[L_PHYSMAP] = ST_FAIL; prv[L_PHYSMAP] = kup ? L"table not found" : L"unavailable"; det[L_PHYSMAP] = L"Physical Map   : unavailable"; }

    int pass = 0, fail = 0, na = 0;
    for (int i = 0; i < L_COUNT; i++) { ui->OnLayer(i, st[i], prv[i]); ui->OnDetail(det[i]); if (st[i] == ST_PASS) pass++; else if (st[i] == ST_FAIL) fail++; else na++; }
    if (!applied) ui->OnLog(L"profile shows no applied spoof \u2014 values compared against last targets");
    ui->OnSummary(fail == 0 ? L"All layers PASS" : (std::to_wstring(fail) + L" layers failed \u2014 see details"));
    ui->OnLog(L"verification complete: " + std::to_wstring(pass) + L" passed, " + std::to_wstring(fail) + L" failed, " + std::to_wstring(na) + L" not applicable");
    return fail;
}

// ======================= REVERT =======================
static bool BootTaskInstalled() { return RunHidden(L"schtasks.exe /Query /TN " + std::wstring(kTaskName), 15000); }

static int DoRevert(UiSink* ui) {
    ui->OnDetail(L"", true);
    for (int i = 0; i < L_COUNT; i++) ui->OnLayer(i, ST_PENDING, L"reverting\u2026");
    ui->OnSummary(L"Reverting\u2026");
    ui->OnLog(L"revert started");
    Prof prof;
    if (!LoadProfileFile(kProfPath, prof)) {
        ui->OnLog(L"no saved profile \u2014 nothing to revert");
        for (int i = 0; i < L_COUNT; i++) ui->OnLayer(i, ST_NA, L"no profile");
        ui->OnSummary(L"Nothing to revert");
        return 0;
    }
    int pass = 0, fail = 0;
    auto chkStr = [&](const wchar_t* label, const wchar_t* path, const wchar_t* name, const std::wstring& exp) {
        DWORD e = 0; bool ok = SetStrWithFix(path, name, exp, &e); std::wstring got; bool rb = RegGetStr(path, name, got);
        bool good = ok && rb && got == exp; good ? pass++ : fail++;
        std::wstring ex = good ? L"" : (L" err=" + std::to_wstring(e) + L" got='" + got + L"'");
        ui->OnDetail(std::wstring(L"Restore ") + label + L": \u2192 '" + exp + L"'  (" + (good ? L"restored" : L"failed") + L")" + ex);
    };
    if (!prof.origMachineGuid.empty()) chkStr(L"MachineGuid", kRegMg, L"MachineGuid", prof.origMachineGuid);
    if (!prof.origProductId.empty()) chkStr(L"ProductId", kRegPi, L"ProductId", prof.origProductId);
    if (!prof.origHwProfileGuid.empty()) chkStr(L"HwProfileGuid", kRegHp, L"HwProfileGuid", prof.origHwProfileGuid);
    if (!prof.origMachineId.empty()) chkStr(L"MachineId", kRegMi, L"MachineId", prof.origMachineId);
    if (prof.origChwPresent) chkStr(L"ComputerHardwareId", kRegSysInfo, L"ComputerHardwareId", prof.origChw);
    for (auto& t : prof.telTgts) {
        if (!t.present) continue;
        bool wok = RegWriteRaw(t.hkcu, t.path.c_str(), t.name.c_str(), t.regType, t.orig);
        DWORD ty = 0; std::vector<uint8_t> back;
        bool good = wok && RegReadRaw(t.hkcu, t.path.c_str(), t.name.c_str(), ty, back) && back == t.orig;
        good ? pass++ : fail++;
        ui->OnDetail(std::wstring(L"Restore ") + t.name + L": " + (good ? L"restored" : L"failed"));
    }
    if (prof.origTpmPresent) {
        DWORD cur = 0; bool had = RegGetDword(kRegTpm, L"Start", cur);
        if (had && cur == prof.origTpmStart) ui->OnDetail(L"Restore TPM.Start: already " + std::to_wstring(prof.origTpmStart) + L"  (nothing to restore)");
        else {
            bool ok = RegSetDword(kRegTpm, L"Start", prof.origTpmStart); DWORD got = 0; bool rb = RegGetDword(kRegTpm, L"Start", got);
            bool good = ok && rb && got == prof.origTpmStart; good ? pass++ : fail++;
            ui->OnDetail(L"Restore TPM.Start: \u2192 " + std::to_wstring(prof.origTpmStart) + L"  (" + (good ? L"restored" : L"failed") + L")");
        }
    } else ui->OnDetail(L"Restore TPM.Start: original absent \u2014 skipped");
    if (prof.origAdapterUuidPresent) chkStr(L"GPU.AdapterUUID", kRegGpu, L"AdapterUUID", prof.origAdapterUuid);
    else {
        std::wstring got; bool present = RegGetStr(kRegGpu, L"AdapterUUID", got);
        bool okDel = present ? DelValWithFix(kRegGpu, L"AdapterUUID") : true;
        bool still = RegGetStr(kRegGpu, L"AdapterUUID", got);
        bool good = okDel && !still; good ? pass++ : fail++;
        ui->OnDetail(L"Restore GPU.AdapterUUID: \u2192 (absent originally)  (" + std::wstring(good ? L"restored" : L"failed") + L")");
    }
    std::vector<std::wstring> touched;
    for (auto& n : prof.nics) {
        std::wstring path = std::wstring(kNicBase) + L"\\" + n.key;
        std::wstring got; bool present = RegGetStr(path.c_str(), L"NetworkAddress", got);
        bool good = false;
        if (n.hadNetAddr) {
            bool isOrig = present && _wcsicmp(got.c_str(), n.netAddr.c_str()) == 0;
            if (isOrig) { good = true; ui->OnDetail(L"Restore NIC " + n.desc + L": NetworkAddress already original"); }
            else {
                DWORD e = 0; bool ok = SetStrWithFix(path.c_str(), L"NetworkAddress", n.netAddr, &e); bool rb = RegGetStr(path.c_str(), L"NetworkAddress", got);
                good = ok && rb && got == n.netAddr;
                ui->OnDetail(L"Restore NIC " + n.desc + L": NetworkAddress restored  (" + (good ? L"restored" : L"failed") + L")");
                if (present || !good) touched.push_back(n.key);
            }
        } else {
            bool okDel = present ? DelValWithFix(path.c_str(), L"NetworkAddress") : true;
            bool still = RegGetStr(path.c_str(), L"NetworkAddress", got);
            good = okDel && !still;
            ui->OnDetail(L"Restore NIC " + n.desc + L": NetworkAddress \u2192 (absent originally)  (" + std::wstring(good ? L"restored" : L"failed") + L")");
            if (present) touched.push_back(n.key);
        }
        good ? pass++ : fail++;
    }
    if (!prof.origSmbiosReg.empty()) {
        bool ok = RegSetBin(kRegSmb, L"SMBiosData", prof.origSmbiosReg);
        std::vector<uint8_t> got; bool rb = RegGetBin(kRegSmb, L"SMBiosData", got);
        bool good = ok && rb && got == prof.origSmbiosReg; good ? pass++ : fail++;
        ui->OnDetail(L"Restore SMBIOS registry data: " + std::to_wstring(prof.origSmbiosReg.size()) + L" bytes  (" + (good ? L"restored" : L"failed") + L")");
    } else ui->OnDetail(L"Restore SMBIOS registry data: no original saved \u2014 skipped");
    // v1.36: restore HKLM\HARDWARE\DeviceMap\Scsi\...\Identifier to the original disk serials
    {
        DevMapSync dm = SyncDeviceMapScsi(prof.lastDisks, false);
        if (dm.changed + dm.already + dm.failed > 0) {
            bool good = dm.failed == 0; good ? pass++ : fail++;
            ui->OnDetail(L"Restore DeviceMap\\Scsi Identifier: " + std::to_wstring(dm.changed) + L" restored" + (dm.failed ? (L", " + std::to_wstring(dm.failed) + L" failed") : L"") + L"  (" + (good ? L"restored" : L"failed") + L")");
        } else ui->OnDetail(L"Restore DeviceMap\\Scsi Identifier: no matching value");
    }
    // --- v20: Windows session IDs / names / monitor EDIDs ---
    for (auto& nv : prof.origNames) chkStr(nv.name.c_str(), nv.path.c_str(), nv.name.c_str(), nv.val);
    if (prof.origSusClientIdPresent) chkStr(L"SusClientId", kRegWu, L"SusClientId", prof.origSusClientId);
    else ui->OnDetail(L"Restore SusClientId: not present originally \u2014 skipped");
    if (prof.origDpPresent) {
        bool ok = SetBinWithFix(kRegPi, L"DigitalProductId", prof.origDigitalProductId); std::vector<uint8_t> got; bool rb = RegGetBin(kRegPi, L"DigitalProductId", got);
        bool good = ok && rb && got == prof.origDigitalProductId; good ? pass++ : fail++;
        ui->OnDetail(L"Restore DigitalProductId: " + std::to_wstring(prof.origDigitalProductId.size()) + L" bytes  (" + (good ? L"restored" : L"failed") + L")");
    }
    if (prof.origDp4Present) {
        bool ok = SetBinWithFix(kRegPi, L"DigitalProductId4", prof.origDigitalProductId4); std::vector<uint8_t> got; bool rb = RegGetBin(kRegPi, L"DigitalProductId4", got);
        bool good = ok && rb && got == prof.origDigitalProductId4; good ? pass++ : fail++;
        ui->OnDetail(L"Restore DigitalProductId4: " + std::to_wstring(prof.origDigitalProductId4.size()) + L" bytes  (" + (good ? L"restored" : L"failed") + L")");
    }
    for (size_t i = 0; i < prof.edids.size(); i++) {
        auto& eo = prof.edids[i];
        bool ok = SetBinWithFix(eo.keyRel.c_str(), L"EDID", eo.orig); std::vector<uint8_t> got; bool rb = RegGetBin(eo.keyRel.c_str(), L"EDID", got);
        bool good = ok && rb && got == eo.orig; good ? pass++ : fail++;
        ui->OnDetail(L"Restore Monitor EDID[" + std::to_wstring(i) + L"]: " + std::to_wstring(eo.orig.size()) + L" bytes  (" + (good ? L"restored" : L"failed") + L")");
    }
    // --- Phase 1: mounted volume labels + USB serial names ---
    {
        int mok = 0, mfail = 0; std::wstring mdet;
        DoMountedRevert(prof, mok, mfail, mdet);
        pass += mok; fail += mfail;
        if (mok + mfail == 0) ui->OnDetail(L"Restore Mounted Volume ID: nothing to restore");
        else { size_t p = 0; while (p <= mdet.size()) { size_t e = mdet.find(L'\n', p); if (e == std::wstring::npos) e = mdet.size(); if (e > p) ui->OnDetail(mdet.substr(p, e - p)); if (e == mdet.size()) break; p = e + 1; } }
    }
    {
        int uok = 0, ufail = 0; std::wstring udet;
        DoUsbRevert(prof, uok, ufail, udet);
        pass += uok; fail += ufail;
        if (uok + ufail == 0) ui->OnDetail(L"Restore USB Serial: nothing to restore");
        else { size_t p = 0; while (p <= udet.size()) { size_t e = udet.find(L'\n', p); if (e == std::wstring::npos) e = udet.size(); if (e > p) ui->OnDetail(udet.substr(p, e - p)); if (e == udet.size()) break; p = e + 1; } }
    }
    if (!prof.gpus.empty() || !prof.targets.gpus.empty()) ui->OnDetail(L"Restore GPU Adapter ID: legacy tuple target cleared (GPU PCI identity left real)");
    prof.gpus.clear(); prof.targets.gpus.clear();
    RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kResetTaskName) + L" /F", 15000);
    ui->OnLog(L"persistent values restored: " + std::to_wstring(pass) + L"/" + std::to_wstring(pass + fail));
    if (!touched.empty()) { ui->OnLog(L"restarting network adapters"); RestartAdaptersForKeys(touched, 4000); }
    bool hadTask = BootTaskInstalled();
    if (hadTask) {
        RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kTaskName) + L" /F", 15000);
        bool still = BootTaskInstalled();
        if (still) { fail++; ui->OnDetail(L"Boot task: removal failed"); } else { pass++; ui->OnDetail(L"Boot task: removed"); ui->OnLog(L"boot task removed"); }
    } else ui->OnDetail(L"Boot task: not installed");
    prof.applied = false;
    SaveProfile(prof);
    for (int i = 0; i < L_COUNT; i++) ui->OnLayer(i, ST_NA, L"reverted");
    ui->OnLog(L"revert complete: " + std::to_wstring(pass) + L"/" + std::to_wstring(pass + fail) + L" items restored");
    ui->OnLog(L"note: memory-resident values are cleared on restart");
    ui->OnSummary(fail == 0 ? (L"Reverted \u2014 " + std::to_wstring(pass) + L"/" + std::to_wstring(pass + fail) + L" restored") : (std::to_wstring(fail) + L" revert items failed \u2014 see details"));
    return fail;
}

struct RotateResult { int failed = 0; bool rotated = false; bool appliedNew = false; bool kernelUnavailable = false; };

// v1.27: explicit identity rotation. Originals (orig*) are never touched; only the spoof target set is cleared.
static RotateResult DoRotateIdentity(UiSink* ui, bool reapply, bool interactive = true) {
    RotateResult rr;
    ui->OnLog(L"identity rotation requested");
    Prof prof;
    bool haveProf = LoadProfileFile(kProfPath, prof);
    bool wasApplied = haveProf && prof.applied;
    bool hadBoot = BootTaskInstalled();
    if (wasApplied) {
        int rf = DoRevert(ui);
        if (rf != 0) {
            ui->OnLog(L"rotation aborted \u2014 revert did not complete (identity kept)");
            if (hadBoot) InstallBootTask();
            rr.failed = rf; return rr;
        }
    }
    if (haveProf && LoadProfileFile(kProfPath, prof)) {
        prof.targets = TargetSet{};                      // clear identity; orig* untouched
        prof.chwTarget.clear();
        for (auto& t : prof.telTgts) t.target.clear();
        // keep lastSmbTable: it is the table still present in firmware/RAM this session, so the next Apply can
        // recognise and overwrite it with the new identity (after a reboot the firmware table is the original again)
        prof.version = 3;
        SaveProfile(prof);
        rr.rotated = true;
        ui->OnLog(wasApplied ? L"old identity reverted \u2014 generating a new identity" : L"identity targets cleared \u2014 the next Apply generates a new identity");
    }
    if (reapply) {
        ApplyResult ar = DoApply(ui, false, interactive);
        rr.appliedNew = true; rr.failed = ar.failed; rr.kernelUnavailable = ar.kernelUnavailable;
        if (hadBoot) { if (InstallBootTask()) ui->OnLog(L"boot task reinstalled"); else ui->OnLog(L"boot task reinstall failed"); }
    } else {
        ui->OnSummary(L"Identity rotated \u2014 click Apply Spoof");
    }
    return rr;
}

static bool InstallResetTask() {
    CreateSecureDataDir();
    wchar_t exe[MAX_PATH] = L""; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring dstExe = kHostExe;
    if (_wcsicmp(exe, dstExe.c_str()) != 0) { if (!CopyFileW(exe, dstExe.c_str(), FALSE)) return false; }
    DeleteFileW((std::wstring(kDataDir) + L"\\reset.log").c_str());
    std::wstring dstCmd = std::wstring(kDataDir) + L"\\reset.cmd";
    std::string cmd = W2U(L"@echo off\r\n\"" + dstExe + L"\" --restore-once > NUL 2>&1\r\n");
    FILE* f = _wfopen(dstCmd.c_str(), L"wb"); if (!f) return false; fwrite(cmd.data(), 1, cmd.size(), f); fclose(f);
    std::wstring create = L"schtasks.exe /Create /TN " + std::wstring(kResetTaskName) + L" /SC ONSTART /RU SYSTEM /RL HIGHEST /TR \"cmd.exe /c " + dstCmd + L"\" /F";
    return RunHidden(create, 30000) && RunHidden(L"schtasks.exe /Query /TN " + std::wstring(kResetTaskName), 15000);
}
// headless: restore all saved originals (run once at next boot by the reset task), then delete the task itself
static int RunRestoreOnce() {
    HeadlessSink hs;
    hs.Out(L"spufme automatic reset");
    DoRevert(&hs);
    RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kResetTaskName) + L" /F", 15000);
    return 0;
}
static bool InstallBootTask() {
    CreateSecureDataDir();
    Prof prof; bool created = false;
    if (!EnsureProfile(prof, created)) return false;
    wchar_t exe[MAX_PATH] = L""; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring dstExe = kHostExe;
    if (_wcsicmp(exe, dstExe.c_str()) != 0) { if (!CopyFileW(exe, dstExe.c_str(), FALSE)) return false; }
    DeleteFileW((std::wstring(kDataDir) + L"\\boot.log").c_str());
    std::wstring dstCmd = std::wstring(kDataDir) + L"\\boot.cmd";
    std::string cmd = W2U(L"@echo off\r\n\"" + dstExe + L"\" --boot > NUL 2>&1\r\n");
    FILE* f = _wfopen(dstCmd.c_str(), L"wb"); if (!f) return false; fwrite(cmd.data(), 1, cmd.size(), f); fclose(f);
    std::wstring create = L"schtasks.exe /Create /TN " + std::wstring(kTaskName) + L" /SC ONSTART /RU SYSTEM /RL HIGHEST /TR \"cmd.exe /c " + dstCmd + L"\" /F";
    bool sc = RunHidden(create, 30000);
    if (sc) RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kResetTaskName) + L" /F", 10000);
    return sc && BootTaskInstalled();
}
static bool UninstallBootTask() {
    RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kTaskName) + L" /F", 20000);
    return !BootTaskInstalled();
}
