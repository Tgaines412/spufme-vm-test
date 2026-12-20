// sp_audit.h — diagnostic consistency report across identifier paths (spufme.exe --audit).
// Pure user-mode queries; no kernel driver state is touched. Every check prints one OK/DIFF/NA line.
#pragma once
#include "sp_common.h"
#include "sp_kernel.h"
#include "sp_gpu.h"
#include "sp_wmi.h"
#include <cstdarg>
#ifdef _MSC_VER
#include <intrin.h>
#endif

// ---------------- output / formatting ----------------
struct AuditLog {
    std::wstring text;
    int nOk = 0, nDiff = 0, nNa = 0;
    void Raw(const std::wstring& s) { text += s; text += L"\r\n"; }
    void Sec(const std::wstring& s) { text += L"\r\n== " + s + L" ==\r\n"; }
    void Ok(const std::wstring& s) { nOk++; Raw(L"[OK]   " + s); }
    void Diff(const std::wstring& s) { nDiff++; Raw(L"[DIFF] " + s); }
    void Na(const std::wstring& s) { nNa++; Raw(L"[NA]   " + s); }
    void Info(const std::wstring& s) { Raw(L"       " + s); }
    void Flush() {
        std::string s = W2U(text);
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
        if (h && h != INVALID_HANDLE_VALUE && !s.empty()) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
        text.clear();
    }
};
static std::wstring AuditFmt(const wchar_t* fmt, ...) {
    wchar_t b[1024]; va_list ap; va_start(ap, fmt); vswprintf(b, 1024, fmt, ap); va_end(ap);
    b[1023] = 0; return std::wstring(b);
}
static std::wstring AuditHex32(uint32_t v) { wchar_t b[16]; swprintf(b, 16, L"%08X", v); return b; }
static std::wstring AuditTrimW(const std::wstring& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n' || s[a] == 0)) a++;
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n' || s[b - 1] == 0)) b--;
    return s.substr(a, b - a);
}
static uint16_t AuditU16(const uint8_t* p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t AuditU32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// ---------------- CPUID ----------------
// Inline asm (GCC/MinGW) or MSVC intrinsic; avoids relying on GCC's cpuid.h macro flavours.
static void AuditCpuid(uint32_t leaf, uint32_t subleaf, uint32_t out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
#if defined(_MSC_VER)
    int r[4] = { 0, 0, 0, 0 };
    __cpuidex(r, (int)leaf, (int)subleaf);
    for (int i = 0; i < 4; i++) out[i] = (uint32_t)r[i];
#elif defined(__x86_64__)
    uint32_t a = 0, b = 0, c = 0, d = 0;
    __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(leaf), "2"(subleaf));
    out[0] = a; out[1] = b; out[2] = c; out[3] = d;
#else
    (void)leaf; (void)subleaf;
#endif
}

// ======================= 1. SMBIOS UUID =======================
struct AuditSmbData {
    bool rsmbRawOk = false, rsmbOk = false; std::vector<uint8_t> rsmbRaw, rsmbTable; SmbVals rsmb;
    bool fwRawOk = false, fwOk = false; std::vector<uint8_t> fwRaw, fwTable; SmbVals fw;
    bool wmiRawOk = false, wmiTableOk = false; std::vector<uint8_t> wmiRaw, wmiTable; SmbVals wmi;
    bool regRawOk = false, regOk = false; std::vector<uint8_t> regRaw, regTable; SmbVals reg;
    bool wmiUuidOk = false; std::wstring wmiUuid;
};
// RawSMBIOSData blob (8-byte header, table length at +4) or bare SMBIOS table.
static bool AuditRawSmbTable(const std::vector<uint8_t>& raw, std::vector<uint8_t>& table) {
    if (raw.size() >= 8) {
        uint32_t len = 0; memcpy(&len, raw.data() + 4, 4);
        if (len >= 0x30 && 8 + (size_t)len <= raw.size()) {
            std::vector<uint8_t> t(raw.begin() + 8, raw.begin() + 8 + (size_t)len);
            if (WalkSmbios(t).type1 >= 0) { table.swap(t); return true; }
        }
    }
    if (WalkSmbios(raw).type1 >= 0) { table = raw; return true; }
    return false;
}
static std::string AuditUuidKey(const std::string& s) {
    std::string o;
    for (unsigned char c : TrimSp(s)) { if (c == '-' || c == ' ' || c == '\t' || c == 0) continue; o.push_back((char)toupper(c)); }
    return o;
}
static void AuditCheckSmbiosUuid(AuditLog& log, WmiSession& wmi, AuditSmbData& d) {
    log.Sec(L"1. SMBIOS UUID");
    d.rsmbRawOk = ReadRsmbRaw(d.rsmbRaw, &d.rsmbTable);
    if (d.rsmbRawOk && WalkSmbios(d.rsmbTable).type1 >= 0) { d.rsmb = ReadSmbVals(d.rsmbTable); d.rsmbOk = true; }
    // Raw buffer directly from GetSystemFirmwareTable('RSMB')
    {
        UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
        if (sz > 8) {
            d.fwRaw.resize(sz);
            UINT got = GetSystemFirmwareTable('RSMB', 0, d.fwRaw.data(), sz);
            if (got == sz) { d.fwRawOk = true; d.fwOk = AuditRawSmbTable(d.fwRaw, d.fwTable); if (d.fwOk) d.fw = ReadSmbVals(d.fwTable); }
            else d.fwRaw.clear();
        }
    }
    if (wmi.rootwmi) {
        if (WmiSession::QueryBytes(wmi.rootwmi, L"SELECT SMBiosData FROM MSSmBios_RawSMBiosTables", L"SMBiosData", d.wmiRaw)) {
            d.wmiRawOk = true;
            if (RawSmbTable(d.wmiRaw, d.wmiTable)) { d.wmi = ReadSmbVals(d.wmiTable); d.wmiTableOk = true; }
        }
    }
    if (wmi.cimv2) {
        std::wstring ws;
        if (WmiSession::QueryStr(wmi.cimv2, L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID", ws)) { d.wmiUuid = ws; d.wmiUuidOk = true; }
    }
    d.regRawOk = RegGetBin(kRegSmb, L"SMBiosData", d.regRaw);
    if (d.regRawOk && RawSmbTable(d.regRaw, d.regTable)) { d.reg = ReadSmbVals(d.regTable); d.regOk = true; }

    std::string vRsmb = d.rsmbOk ? TrimSp(d.rsmb.uuid) : std::string();
    std::string vFw = d.fwOk ? TrimSp(d.fw.uuid) : std::string();
    std::string vWmi = d.wmiTableOk ? TrimSp(d.wmi.uuid) : std::string();
    std::string vReg = d.regOk ? TrimSp(d.reg.uuid) : std::string();
    std::string vCsp = d.wmiUuidOk ? TrimSp(W2U(d.wmiUuid)) : std::string();
    struct Src { const wchar_t* name; std::string key; bool have; };
    std::vector<Src> srcs;
    srcs.push_back({ L"rsmb", AuditUuidKey(vRsmb), d.rsmbOk });
    srcs.push_back({ L"fwRaw", AuditUuidKey(vFw), d.fwOk });
    srcs.push_back({ L"wmiRaw", AuditUuidKey(vWmi), d.wmiTableOk });
    srcs.push_back({ L"wmiCSP", AuditUuidKey(vCsp), d.wmiUuidOk });
    srcs.push_back({ L"regSmb", AuditUuidKey(vReg), d.regOk });
    std::vector<Src> have;
    for (auto& s : srcs) if (s.have) have.push_back(s);
    bool rawEq = d.rsmbRawOk && d.fwRawOk && d.rsmbRaw == d.fwRaw;
    bool tableEq = d.rsmbOk && d.fwOk && d.rsmbTable == d.fwTable;
    bool equal = true; std::wstring why;
    for (size_t i = 0; i < have.size(); i++) for (size_t j = i + 1; j < have.size(); j++) {
        if (have[i].key != have[j].key) { equal = false; why += std::wstring(L" ") + have[i].name + L"!=" + have[j].name; }
    }
    if (d.rsmbRawOk && d.fwRawOk && !rawEq) { equal = false; why += L" rawBuf"; }
    std::wstring line = L"SMBIOS UUID rsmb='" + U2W(vRsmb) + L"' fwRaw='" + U2W(vFw) + L"' wmiRaw='" + U2W(vWmi) +
        L"' wmiCSP='" + U2W(vCsp) + L"' regSmb='" + U2W(vReg) + L"'";
    line += AuditFmt(L" | rawEq=%d tableEq=%d rsmbRawLen=%u wmiRawLen=%u regRawLen=%u", rawEq ? 1 : 0, tableEq ? 1 : 0,
        (unsigned)d.rsmbRaw.size(), (unsigned)d.wmiRaw.size(), (unsigned)d.regRaw.size());
    if (have.empty()) { log.Na(line + L"  (no source available)"); return; }
    if (have.size() < 2 && !(d.rsmbRawOk && d.fwRawOk)) { log.Na(line + L"  (only one source available)"); return; }
    if (equal) log.Ok(line); else log.Diff(line + L"  (mismatch:" + why + L")");
}

// ======================= 2. SMBIOS serials / CPU =======================
static std::string AuditNormText(const std::string& in) {
    std::string o; bool sp = false;
    for (unsigned char c : TrimSp(in)) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { if (!o.empty()) sp = true; continue; }
        if (sp) { o.push_back(' '); sp = false; }
        o.push_back((char)tolower(c));
    }
    return o;
}
static void AuditCheckSmbiosSerials(AuditLog& log, WmiSession& wmi, const AuditSmbData& d) {
    log.Sec(L"2. SMBIOS serials / CPU");
    bool haveR = d.rsmbOk, haveW = d.wmiTableOk;
    auto cmpStr = [&](const wchar_t* what, const std::string& a, const std::string& b, bool ha, bool hb) {
        std::wstring s = std::wstring(what) + L": rsmb='" + U2W(TrimSp(a)) + L"' wmiRaw='" + U2W(TrimSp(b)) + L"'";
        if (!ha || !hb) { log.Na(s + L"  (source missing)"); return; }
        if (TrimSp(a) == TrimSp(b)) log.Ok(s); else log.Diff(s + L"  (rsmb != wmiRaw)");
    };
    cmpStr(L"SMBIOS Type1 Serial", d.rsmb.t1ser, d.wmi.t1ser, haveR, haveW);
    cmpStr(L"SMBIOS Type1 SKU", d.rsmb.t1sku, d.wmi.t1sku, haveR, haveW);
    cmpStr(L"SMBIOS Type2 Serial", d.rsmb.t2ser, d.wmi.t2ser, haveR, haveW);
    cmpStr(L"SMBIOS Type3 Serial", d.rsmb.t3ser, d.wmi.t3ser, haveR, haveW);
    cmpStr(L"SMBIOS Type3 Asset", d.rsmb.t3asset, d.wmi.t3asset, haveR, haveW);
    cmpStr(L"SMBIOS Type4 Serial", d.rsmb.t4ser, d.wmi.t4ser, haveR, haveW);
    cmpStr(L"SMBIOS Type4 Asset", d.rsmb.t4asset, d.wmi.t4asset, haveR, haveW);
    cmpStr(L"SMBIOS Type4 Part", d.rsmb.t4part, d.wmi.t4part, haveR, haveW);
    cmpStr(L"SMBIOS Type4 Mfg", d.rsmb.t4mfg, d.wmi.t4mfg, haveR, haveW);
    cmpStr(L"SMBIOS Type4 Version", d.rsmb.t4ver, d.wmi.t4ver, haveR, haveW);

    size_t nr = d.rsmb.memSer.size(), nw = d.wmi.memSer.size();
    {
        std::wstring s = AuditFmt(L"SMBIOS Type17 memory devices: rsmb=%u wmiRaw=%u", (unsigned)nr, (unsigned)nw);
        if (!haveR || !haveW) log.Na(s + L"  (source missing)");
        else if (nr != nw) log.Diff(s + L"  (count mismatch)");
        else log.Ok(s);
    }
    size_t nm = nr < nw ? nr : nw;
    for (size_t i = 0; i < nm; i++) {
        bool eq = TrimSp(d.rsmb.memSer[i]) == TrimSp(d.wmi.memSer[i]) && TrimSp(d.rsmb.memMfg[i]) == TrimSp(d.wmi.memMfg[i]) &&
                  TrimSp(d.rsmb.memPart[i]) == TrimSp(d.wmi.memPart[i]) && TrimSp(d.rsmb.memAsset[i]) == TrimSp(d.wmi.memAsset[i]);
        std::wstring s = L"SMBIOS Type17[" + std::to_wstring(i) + L"]: serial rsmb='" + U2W(TrimSp(d.rsmb.memSer[i])) + L"' wmiRaw='" + U2W(TrimSp(d.wmi.memSer[i])) +
            L"' part rsmb='" + U2W(TrimSp(d.rsmb.memPart[i])) + L"' wmiRaw='" + U2W(TrimSp(d.wmi.memPart[i])) +
            L"' mfg rsmb='" + U2W(TrimSp(d.rsmb.memMfg[i])) + L"' wmiRaw='" + U2W(TrimSp(d.wmi.memMfg[i])) +
            L"' asset rsmb='" + U2W(TrimSp(d.rsmb.memAsset[i])) + L"' wmiRaw='" + U2W(TrimSp(d.wmi.memAsset[i])) + L"'";
        if (eq) log.Ok(s); else log.Diff(s);
    }

    // ---- CPUID ----
    uint32_t r0[4]; AuditCpuid(0, 0, r0);
    char vend[13] = {}; memcpy(vend, &r0[1], 4); memcpy(vend + 4, &r0[3], 4); memcpy(vend + 8, &r0[2], 4);
    std::string vendor = TrimSp(std::string(vend));
    uint32_t ext0[4]; AuditCpuid(0x80000000u, 0, ext0);
    std::string brand;
    if (ext0[0] >= 0x80000004u) {
        uint32_t b[12] = {};
        AuditCpuid(0x80000002u, 0, b); AuditCpuid(0x80000003u, 0, b + 4); AuditCpuid(0x80000004u, 0, b + 8);
        char bb[49] = {}; memcpy(bb, b, 48); brand = TrimSp(std::string(bb));
    }
    uint32_t l1[4]; AuditCpuid(1, 0, l1);
    log.Info(AuditFmt(L"CPUID vendor='%ls' brand='%ls' leaf1 EAX=0x%ls EDX=0x%ls", U2W(vendor).c_str(), U2W(brand).c_str(),
        AuditHex32(l1[0]).c_str(), AuditHex32(l1[3]).c_str()));

    // Prefer RSMB Type4 strings, fall back to WMI raw table if RSMB is unavailable.
    std::string t4mfg = TrimSp(d.rsmb.t4mfg), t4ver = TrimSp(d.rsmb.t4ver);
    if (t4mfg.empty()) t4mfg = TrimSp(d.wmi.t4mfg);
    if (t4ver.empty()) t4ver = TrimSp(d.wmi.t4ver);
    {
        std::wstring s = L"CPU Type4 mfg='" + U2W(t4mfg) + L"' cpuidVendor='" + U2W(vendor) + L"'";
        std::string lo = AuditNormText(t4mfg), vl = AuditNormText(vendor);
        if (lo.empty() || vl.empty()) log.Na(s + L"  (missing)");
        else {
            bool ok = true;
            if (vl.find("intel") != std::string::npos) ok = lo.find("intel") != std::string::npos;
            else if (vl.find("amd") != std::string::npos) ok = lo.find("amd") != std::string::npos || lo.find("advanced micro") != std::string::npos;
            else ok = lo == vl;
            if (ok) log.Ok(s + L"  (consistent)"); else log.Diff(s + L"  (Type4 manufacturer contradicts CPUID vendor)");
        }
    }
    {
        std::wstring s = L"CPU Type4 version='" + U2W(t4ver) + L"' cpuidBrand='" + U2W(brand) + L"'";
        std::string a = AuditNormText(t4ver), b = AuditNormText(brand);
        if (a.empty() || b.empty()) log.Na(s + L"  (missing)");
        else if (a == b || (a.size() >= 8 && b.find(a) != std::string::npos) || (b.size() >= 8 && a.find(b) != std::string::npos)) log.Ok(s + L"  (consistent)");
        else log.Diff(s + L"  (Type4 processor version contradicts CPUID brand string)");
    }
    {
        std::string pid;
        { char pb[20]; snprintf(pb, sizeof(pb), "%08X%08X", l1[3], l1[0]); pid = pb; }
        std::wstring wmiPid; bool havePid = false;
        if (wmi.cimv2) {
            std::wstring ws;
            if (WmiSession::QueryStr(wmi.cimv2, L"SELECT ProcessorId FROM Win32_Processor", L"ProcessorId", ws)) { wmiPid = AuditTrimW(ws); havePid = true; }
        }
        std::wstring s = L"ProcessorId cpuid(leaf1 EDX:EAX)='" + U2W(pid) + L"' EAX=0x" + AuditHex32(l1[0]) + L" EDX=0x" + AuditHex32(l1[3]) +
            L" wmi='" + (havePid ? wmiPid : std::wstring(L"(NA)")) + L"'";
        if (!havePid) log.Na(s);
        else if (UpperA(W2U(wmiPid)) == UpperA(pid)) log.Ok(s);
        else log.Diff(s + L"  (WMI ProcessorId != CPUID)");
    }
}

// ======================= 3. Volume serial =======================
static bool AuditReadVbrVolume(wchar_t letter, uint8_t* buf, DWORD cap, DWORD& rd, DWORD& err) {
    rd = 0; err = 0;
    wchar_t dev[16]; swprintf(dev, 16, L"\\\\.\\%c:", letter);
    HANDLE h = CreateFileW(dev, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = GetLastError(); return false; }
    const DWORD wants[2] = { 512, 4096 };
    for (int wi = 0; wi < 2; wi++) {
        if (wants[wi] > cap) continue;
        LARGE_INTEGER zero{}; SetFilePointerEx(h, zero, nullptr, FILE_BEGIN);
        DWORD got = 0; SetLastError(0);
        BOOL ok = ReadFile(h, buf, wants[wi], &got, nullptr);
        if (ok && got >= 512) { rd = got; CloseHandle(h); return true; }
        err = ok ? ERROR_READ_FAULT : GetLastError();
        if (wi == 0) memset(buf, 0, cap);
    }
    CloseHandle(h);
    return false;
}
static std::string AuditOemTrim(const uint8_t* p) {
    std::string s((const char*)p, 8);
    while (!s.empty() && (s.back() == ' ' || s.back() == 0)) s.pop_back();
    return s;
}
static void AuditCheckVolumes(AuditLog& log) {
    log.Sec(L"3. Volume serial (VPB vs on-disk VBR)");
    int fixedN = 0;
    for (wchar_t L = 'A'; L <= 'Z'; L++) {
        wchar_t root[8]; swprintf(root, 8, L"%c:\\", L);
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        fixedN++;
        std::wstring prefix = std::wstring(1, L) + L":";
        wchar_t volName[261] = L"", fsName[261] = L"";
        DWORD vpb = 0, maxComp = 0, flags = 0;
        SetLastError(0);
        BOOL vok = GetVolumeInformationW(root, volName, 261, &vpb, &maxComp, &flags, fsName, 261);
        if (!vok) { log.Na(prefix + L" vpb=NA (GetVolumeInformation err=" + std::to_wstring(GetLastError()) + L") vbr=NA"); continue; }
        uint8_t sec[4096] = {}; DWORD rd = 0, rerr = 0;
        if (!AuditReadVbrVolume(L, sec, (DWORD)sizeof(sec), rd, rerr)) {
            log.Na(prefix + AuditFmt(L" fs='%ls' vpb=0x%08X vbr=NA (raw read err=%lu)", fsName, (unsigned long)vpb, (unsigned long)rerr));
            continue;
        }
        std::string oem = AuditOemTrim(sec + 3);
        bool haveVbr = false; uint32_t vbr = 0;
        if (oem == "NTFS") { vbr = AuditU32(sec + 0x48); haveVbr = true; }
        else if (oem == "EXFAT") { vbr = AuditU32(sec + 0x64); haveVbr = true; }
        else if (oem == "FAT32") { vbr = AuditU32(sec + 0x43); haveVbr = true; }
        else {
            uint16_t bps = AuditU16(sec + 0x0B);
            if ((bps == 512 || bps == 1024 || bps == 2048 || bps == 4096) && sec[510] == 0x55 && sec[511] == 0xAA) { vbr = AuditU32(sec + 0x27); haveVbr = true; }
        }
        if (!haveVbr) {
            log.Na(prefix + AuditFmt(L" fs='%ls' vpb=0x%08X vbr=NA (unrecognized boot sector oem='%ls' sig=%02X%02X)",
                fsName, (unsigned long)vpb, U2W(oem).c_str(), (unsigned)sec[510], (unsigned)sec[511]));
            continue;
        }
        std::wstring line = prefix + AuditFmt(L" fs='%ls' oem='%ls' vpb=0x%08X vbr=0x%08X", fsName, U2W(oem).c_str(), (unsigned long)vpb, (unsigned long)vbr);
        if (vpb == vbr) log.Ok(line);
        else log.Diff(line + L"  (VPB serial != on-disk VBR serial)");
    }
    if (fixedN == 0) log.Na(L"no fixed drive found");
}

// ======================= 4. Disk serial =======================
static const DWORD kAuditIoctlScsiPassDirect = 0x0004D014u;
static const DWORD kAuditIoctlAtaPassThrough = 0x0004D024u;
static const DWORD kAuditIoctlSmartRcv = 0x0007C088u;

struct AuditScsiDirect {
    USHORT Length; UCHAR ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    ULONG DataTransferLength, TimeOutValue; PVOID DataBuffer; ULONG SenseInfoOffset; UCHAR Cdb[16];
};
static bool AuditScsiVpd80(HANDLE h, std::string& serial, DWORD& err) {
    err = 0;
    struct Buf { AuditScsiDirect h; uint8_t sense[32]; };
    Buf b{}; uint8_t data[512] = {};
    const ULONG want = 252;
    b.h.Length = (USHORT)sizeof(AuditScsiDirect);
    b.h.CdbLength = 6; b.h.SenseInfoLength = 32; b.h.DataIn = 1;
    b.h.DataTransferLength = want; b.h.TimeOutValue = 10;
    b.h.DataBuffer = data;
    b.h.SenseInfoOffset = (ULONG)((uint8_t*)&b.sense - (uint8_t*)&b);
    b.h.Cdb[0] = 0x12; b.h.Cdb[1] = 1; b.h.Cdb[2] = 0x80; b.h.Cdb[4] = (UCHAR)(want & 0xFF);
    DWORD ret = 0; SetLastError(0);
    BOOL ok = DeviceIoControl(h, kAuditIoctlScsiPassDirect, &b, (DWORD)sizeof(b), &b, (DWORD)sizeof(b), &ret, nullptr);
    if (!ok) { err = GetLastError(); return false; }
    if (b.h.ScsiStatus != 0) { err = ERROR_IO_DEVICE; return false; }
    DWORD n = b.h.DataTransferLength; if (n > want) n = want;
    if (n <= 4) { err = ERROR_NOT_FOUND; return false; }
    DWORD len = ((DWORD)data[2] << 8) | data[3];
    DWORD avail = n - 4; if (len < avail) avail = len;
    if (avail == 0) { err = ERROR_NOT_FOUND; return false; }
    std::string s((const char*)data + 4, avail);
    while (!s.empty() && (s.back() == ' ' || s.back() == 0)) s.pop_back();
    if (s.empty()) { err = ERROR_NOT_FOUND; return false; }
    for (unsigned char c : s) if (c < 0x20 || c > 0x7E) { err = ERROR_INVALID_DATA; return false; }
    serial = s; return true;
}
struct AuditAtaPt {
    USHORT Length; USHORT AtaFlags; UCHAR PathId, TargetId, Lun, ReservedAsUchar;
    ULONG DataTransferLength, TimeOutValue, ReservedAsUlong; ULONG_PTR DataBufferOffset;
    UCHAR PreviousTaskFile[8]; UCHAR CurrentTaskFile[8];
};
#pragma pack(push, 1)
struct AuditIdeRegs { uint8_t features, sectorCount, sectorNumber, cylLow, cylHigh, driveHead, command, reserved; };
struct AuditSmartIn { uint32_t cBufferSize; AuditIdeRegs ir; uint8_t driveNumber; uint8_t reserved[3]; uint32_t dwReserved[4]; uint8_t buffer[1]; };
struct AuditSmartDrvStatus { uint8_t driverError, ideError, reserved[2]; uint32_t dwReserved[2]; };
struct AuditSmartOut { uint32_t cBufferSize; AuditSmartDrvStatus status; uint8_t buffer[1]; };
#pragma pack(pop)
static bool AuditAtaSerial(const uint8_t* id, std::string& serial) {
    std::string s;
    for (int i = 0; i < 20; i++) {
        uint8_t hi = id[20 + i * 2 + 1], lo = id[20 + i * 2];
        if (hi == 0 && lo == 0) break;
        s.push_back((char)hi); s.push_back((char)lo);
    }
    s = TrimSp(s);
    if (s.empty()) return false;
    for (unsigned char c : s) if (c < 0x20 || c > 0x7E) return false;
    serial = s; return true;
}
static bool AuditAtaPtIdentify(HANDLE h, std::string& serial, DWORD& err) {
    struct Buf { AuditAtaPt apt; uint8_t data[512]; };
    static const USHORT kFlags[2] = { 0x0003, 0x0002 };   // DATA_IN|DRDY_REQUIRED, DATA_IN
    err = 0;
    for (int f = 0; f < 2; f++) {
        Buf b{}; b.apt.Length = (USHORT)sizeof(AuditAtaPt); b.apt.AtaFlags = kFlags[f];
        b.apt.DataTransferLength = 512; b.apt.TimeOutValue = 10;
        b.apt.DataBufferOffset = (ULONG_PTR)((uint8_t*)b.data - (uint8_t*)&b);
        b.apt.CurrentTaskFile[1] = 1; b.apt.CurrentTaskFile[5] = 0xA0; b.apt.CurrentTaskFile[6] = 0xEC;
        DWORD ret = 0; SetLastError(0);
        BOOL ok = DeviceIoControl(h, kAuditIoctlAtaPassThrough, &b, (DWORD)sizeof(b), &b, (DWORD)sizeof(b), &ret, nullptr);
        if (ok && AuditAtaSerial(b.data, serial)) return true;
        err = ok ? ERROR_INVALID_DATA : GetLastError();
    }
    return false;
}
static bool AuditSmartIdentify(HANDLE h, int driveIndex, std::string& serial, DWORD& err) {
    err = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        uint8_t inRaw[sizeof(AuditSmartIn) + 8] = {};
        uint8_t outRaw[16 + 512] = {};
        AuditSmartIn* in = (AuditSmartIn*)inRaw;
        in->cBufferSize = 512;
        in->ir.sectorCount = 1; in->ir.sectorNumber = 1; in->ir.driveHead = (uint8_t)(attempt == 0 ? 0xA0 : 0x00); in->ir.command = 0xEC;
        in->driveNumber = (uint8_t)(attempt == 0 ? 0 : (driveIndex & 3));
        DWORD inLen = (DWORD)((uint8_t*)in->buffer - (uint8_t*)in);
        DWORD ret = 0; SetLastError(0);
        BOOL ok = DeviceIoControl(h, kAuditIoctlSmartRcv, inRaw, inLen, outRaw, (DWORD)sizeof(outRaw), &ret, nullptr);
        if (!ok) { err = GetLastError(); continue; }
        AuditSmartOut* out = (AuditSmartOut*)outRaw;
        if (out->status.driverError != 0) { err = ERROR_IO_DEVICE; continue; }
        if (AuditAtaSerial(outRaw + 16, serial)) return true;
        err = ERROR_INVALID_DATA;
    }
    return false;
}
static bool AuditAtaIdentify(HANDLE h, int di, std::string& serial, DWORD& err) {
    DWORD e1 = 0, e2 = 0;
    if (AuditAtaPtIdentify(h, serial, e1)) return true;
    if (AuditSmartIdentify(h, di, serial, e2)) return true;
    err = e1 ? e1 : e2;
    return false;
}
static bool AuditStorageProp(HANDLE h, std::string& serial, std::string& vendor, std::string& product, DWORD& busType, DWORD& err) {
    err = 0;
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    BYTE buf[1024] = {}; DWORD ret = 0;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &ret, nullptr)) { err = GetLastError(); return false; }
    if (ret < sizeof(STORAGE_DEVICE_DESCRIPTOR)) { err = ERROR_INVALID_DATA; return false; }
    auto* d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    busType = (DWORD)d->BusType;
    auto rdStr = [&](DWORD off) -> std::string {
        if (!off || off >= ret || off >= sizeof(buf)) return std::string();
        const char* p = (const char*)buf + off;
        size_t maxN = sizeof(buf) - off;
        size_t n = 0; while (n < maxN && p[n]) n++;
        return TrimSp(std::string(p, n));
    };
    vendor = rdStr(d->VendorIdOffset); product = rdStr(d->ProductIdOffset); serial = rdStr(d->SerialNumberOffset);
    return true;
}
static const wchar_t* AuditBusName(DWORD b) {
    switch (b) {
    case 1: return L"SCSI"; case 2: return L"ATAPI"; case 3: return L"ATA"; case 7: return L"USB"; case 8: return L"RAID";
    case 9: return L"iSCSI"; case 10: return L"SAS"; case 11: return L"SATA"; case 12: return L"SD"; case 13: return L"MMC";
    case 14: return L"Virtual"; case 15: return L"FileBackedVirtual"; case 16: return L"Spaces"; case 17: return L"NVMe"; case 18: return L"SCM";
    default: return L"Unknown";
    }
}
static void AuditCheckDisks(AuditLog& log) {
    log.Sec(L"4. Disk serial (StorageDeviceProperty vs SCSI VPD 0x80 / ATA IDENTIFY)");
    int seen = 0;
    for (int di = 0; di < 16; di++) {
        wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", di);
        HANDLE h0 = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h0 == INVALID_HANDLE_VALUE) continue;
        seen++;
        std::string prop, vendor, product; DWORD bus = 0, perr = 0;
        bool propOk = AuditStorageProp(h0, prop, vendor, product, bus, perr);
        CloseHandle(h0);
        DWORD openErr = 0; HANDLE hr = INVALID_HANDLE_VALUE;
        const DWORD accs[2] = { (DWORD)(GENERIC_READ | GENERIC_WRITE), (DWORD)GENERIC_READ };
        for (int ai = 0; ai < 2 && hr == INVALID_HANDLE_VALUE; ai++) {
            hr = CreateFileW(path, accs[ai], FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hr == INVALID_HANDLE_VALUE) openErr = GetLastError();
        }
        std::string vpd, ata; DWORD verr = 0, aerr = 0; bool vpdOk = false, ataOk = false;
        if (hr != INVALID_HANDLE_VALUE) {
            vpdOk = AuditScsiVpd80(hr, vpd, verr);
            if (!vpdOk) ataOk = AuditAtaIdentify(hr, di, ata, aerr);
            CloseHandle(hr);
        } else { verr = openErr; aerr = openErr; }
        bool secOk = vpdOk || ataOk;
        std::string sec = vpdOk ? vpd : (ataOk ? ata : std::string());
        std::wstring propW = propOk ? U2W(TrimSp(prop)) : std::wstring(L"(NA)");
        std::wstring vpdW = vpdOk ? U2W(vpd) : std::wstring(L"(NA)");
        std::wstring ataW = ataOk ? U2W(ata) : std::wstring(vpdOk ? L"(not needed: VPD ok)" : L"(NA)");
        std::wstring line = L"DISK" + std::to_wstring(di) + AuditFmt(L" bus=%lu(%ls) vendor='%ls' product='%ls' prop='%ls' scsiVpd='%ls' ata='%ls'",
            (unsigned long)bus, AuditBusName(bus), U2W(vendor).c_str(), U2W(product).c_str(), propW.c_str(), vpdW.c_str(), ataW.c_str());
        if (!propOk && !secOk) {
            log.Na(line + AuditFmt(L"  (all queries failed: propErr=%lu vpdErr=%lu ataErr=%lu)", (unsigned long)perr, (unsigned long)verr, (unsigned long)aerr));
        } else if (propOk && secOk) {
            std::string np = NormSerial(prop), ns = NormSerial(sec);
            if (!np.empty() && np == ns) log.Ok(line);
            else log.Diff(line + L"  (StorageDeviceProperty serial != hardware serial)");
        } else {
            log.Na(line + AuditFmt(L"  (partial: propErr=%lu vpdErr=%lu ataErr=%lu)", (unsigned long)perr, (unsigned long)verr, (unsigned long)aerr));
        }
    }
    if (seen == 0) log.Na(L"no physical drive accessible (\\\\.\\PhysicalDrive0..15)");
}

// ======================= 5. MAC address =======================
static const DWORD kAuditIoctlNdisStats = 0x00170002u;
static const DWORD kAuditOid8023Permanent = 0x01010101u;
static const DWORD kAuditOid8023Current = 0x01010102u;
static std::wstring AuditMacStr(const uint8_t* b, size_t n) {
    wchar_t buf[8]; std::wstring s;
    for (size_t i = 0; i < n; i++) { swprintf(buf, 8, L"%02X", (unsigned)b[i]); s += buf; }
    return s;
}
static bool AuditNdisQuery(const std::wstring& guid, DWORD oid, uint8_t out[6], DWORD& err) {
    err = 0;
    std::wstring path = L"\\\\.\\" + guid;
    const DWORD accs[2] = { 0, (DWORD)GENERIC_READ };
    for (int i = 0; i < 2; i++) {
        HANDLE h = CreateFileW(path.c_str(), accs[i], FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) { err = GetLastError(); continue; }
        DWORD oidIn = oid, ret = 0; uint8_t buf[32] = {};
        SetLastError(0);
        BOOL ok = DeviceIoControl(h, kAuditIoctlNdisStats, &oidIn, sizeof(oidIn), buf, 6, &ret, nullptr);
        if (!ok) err = GetLastError();
        CloseHandle(h);
        if (ok && ret >= 6) { memcpy(out, buf, 6); return true; }
        if (ok) err = ERROR_INVALID_DATA;
    }
    return false;
}
static void AuditCheckMacs(AuditLog& log) {
    log.Sec(L"5. MAC address (GetAdaptersAddresses vs registry NetworkAddress vs NDIS permanent)");
    std::vector<LiveNic> live = EnumLiveNics();
    std::vector<NicInfo> keys = EnumNicKeys(false);
    std::vector<bool> keyUsed(keys.size(), false);
    if (live.empty()) log.Na(L"GetAdaptersAddresses returned no Ethernet/Wi-Fi adapter");
    for (auto& a : live) {
        const NicInfo* k = nullptr;
        for (size_t i = 0; i < keys.size(); i++) {
            if (!keys[i].guid.empty() && !a.guid.empty() && _wcsicmp(keys[i].guid.c_str(), a.guid.c_str()) == 0) { k = &keys[i]; keyUsed[i] = true; break; }
        }
        std::wstring desc = a.name.empty() ? (k ? k->desc : std::wstring(L"(unnamed)")) : a.name;
        std::wstring cur = NormMac(a.mac); if (cur.empty()) cur = L"(none)";
        uint8_t perm[6] = {}, curN[6] = {}; DWORD perr = 0, cerr = 0;
        bool permOk = AuditNdisQuery(a.guid, kAuditOid8023Permanent, perm, perr);
        bool ndisCurOk = AuditNdisQuery(a.guid, kAuditOid8023Current, curN, cerr);
        std::wstring permStr = permOk ? AuditMacStr(perm, 6) : AuditFmt(L"NA(err=%lu)", (unsigned long)perr);
        std::wstring ndisCurStr = ndisCurOk ? AuditMacStr(curN, 6) : AuditFmt(L"NA(err=%lu)", (unsigned long)cerr);
        bool haveReg = k && k->hadNetAddr && !k->netAddr.empty();
        std::wstring regStr = haveReg ? NormMac(k->netAddr) : std::wstring(L"(none)");
        std::wstring guidStr = a.guid.empty() ? std::wstring(L"?") : a.guid;
        bool regMismatch = haveReg && cur != regStr;
        bool ndisMismatch = ndisCurOk && cur != AuditMacStr(curN, 6);
        std::wstring lineA = L"MAC '" + desc + L"' guid=" + guidStr + L" current=" + cur + L" ndisCurrent=" + ndisCurStr + L" registryNetworkAddress=" + regStr;
        if (haveReg || ndisCurOk) {
            if (regMismatch || ndisMismatch) {
                std::wstring which = regMismatch ? L"registry NetworkAddress" : L"NDIS current address";
                log.Diff(lineA + L"  (current MAC does not match " + which + L")");
            } else log.Ok(lineA);
        } else log.Na(lineA + L"  (no registry override and NDIS current unavailable)");
        std::wstring target = haveReg ? regStr : cur;
        std::wstring lineB = L"MAC '" + desc + L"' permanent=" + permStr + L" spoofTarget=" + target + L" (from " + (haveReg ? L"registry" : L"current") + L")";
        if (!permOk) log.Na(lineB + L"  (OID_802_3_PERMANENT_ADDRESS query failed)");
        else if (AuditMacStr(perm, 6) == target) log.Ok(lineB + L"  (permanent matches spoof target)");
        else log.Diff(lineB + L"  (permanent hardware address does not match spoof target)");
    }
    for (size_t i = 0; i < keys.size(); i++) {
        if (keyUsed[i]) continue;
        if (!keys[i].hadNetAddr || keys[i].netAddr.empty()) continue;
        log.Diff(L"MAC registry '" + keys[i].desc + L"' (" + keys[i].key + L") NetworkAddress=" + NormMac(keys[i].netAddr) +
            L" guid=" + keys[i].guid + L" but adapter not present in GetAdaptersAddresses");
    }
}

// ======================= 6. GPU adapter =======================
static const wchar_t* kAuditGpuClassGuid = L"{4d36e968-e325-11ce-bfc1-08002be10318}";
static bool AuditParsePciKeyName(const std::wstring& nm, uint32_t& ven, uint32_t& dev, uint32_t& subVen, uint32_t& subSys, uint32_t& rev) {
    auto hexAfter = [&](const wchar_t* tag, uint32_t& out) -> bool {
        size_t p = nm.find(tag); if (p == std::wstring::npos) return false;
        p += wcslen(tag);
        uint32_t v = 0; int n = 0;
        while (p < nm.size() && n < 8) {
            wchar_t c = nm[p]; int d;
            if (c >= L'0' && c <= L'9') d = c - L'0';
            else if (c >= L'A' && c <= L'F') d = c - L'A' + 10;
            else if (c >= L'a' && c <= L'f') d = c - L'a' + 10;
            else break;
            v = (v << 4) | (uint32_t)d; p++; n++;
        }
        if (!n) return false;
        out = v; return true;
    };
    uint32_t v = 0, d = 0, ss = 0, r = 0;
    if (!hexAfter(L"VEN_", v) || !hexAfter(L"DEV_", d)) return false;
    ven = v; dev = d; subVen = 0; subSys = 0; rev = 0;
    if (hexAfter(L"SUBSYS_", ss)) { subSys = (ss >> 16) & 0xFFFF; subVen = ss & 0xFFFF; }
    if (hexAfter(L"REV_", r)) rev = r & 0xFF;
    return true;
}
struct AuditPciGpu {
    std::wstring keyName, instance, name, service, driver, classPath, adapterUuid;
    uint32_t ven = 0, dev = 0, subVen = 0, subSys = 0, rev = 0;
    bool parsed = false, hasUuid = false;
};
static std::vector<AuditPciGpu> AuditEnumPciGpus() {
    std::vector<AuditPciGpu> out;
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    for (DWORD i = 0; i < 2048; i++) {
        wchar_t nm[256]; DWORD nl = 256;
        if (RegEnumKeyExW(hk, i, nm, &nl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring name = nm;
        if (name.size() < 4 || _wcsnicmp(name.c_str(), L"VEN_", 4) != 0) continue;
        std::wstring kp = std::wstring(base) + L"\\" + name;
        HKEY hk2;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kp.c_str(), 0, KEY_READ, &hk2) != ERROR_SUCCESS) continue;
        std::wstring inst;
        for (DWORD j = 0; j < 64; j++) {
            wchar_t in[256]; DWORD il = 256;
            if (RegEnumKeyExW(hk2, j, in, &il, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            if (inst.empty()) inst = in;
        }
        RegCloseKey(hk2);
        if (inst.empty()) continue;
        std::wstring ip = kp + L"\\" + inst;
        std::wstring classGuid;
        if (!RegGetStr(ip.c_str(), L"ClassGUID", classGuid)) continue;
        if (_wcsicmp(AuditTrimW(classGuid).c_str(), kAuditGpuClassGuid) != 0) continue;
        AuditPciGpu g; g.keyName = name; g.instance = inst;
        g.parsed = AuditParsePciKeyName(name, g.ven, g.dev, g.subVen, g.subSys, g.rev);
        std::wstring svc; if (RegGetStr(ip.c_str(), L"Service", svc)) g.service = svc;
        std::wstring drv; if (RegGetStr(ip.c_str(), L"Driver", drv)) g.driver = AuditTrimW(drv);
        std::wstring ddesc;
        if (!g.driver.empty()) {
            g.classPath = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + g.driver;
            if (RegGetStr(g.classPath.c_str(), L"DriverDesc", ddesc)) g.name = ddesc;
            g.hasUuid = RegGetStr(g.classPath.c_str(), L"AdapterUUID", g.adapterUuid);
        }
        if (g.name.empty()) {
            if (RegGetStr(ip.c_str(), L"DeviceDesc", ddesc)) {
                size_t sc = ddesc.rfind(L';');
                g.name = sc != std::wstring::npos ? ddesc.substr(sc + 1) : ddesc;
            }
        }
        out.push_back(g);
    }
    RegCloseKey(hk);
    return out;
}
static void AuditCheckGpus(AuditLog& log) {
    log.Sec(L"6. GPU adapter (DXGI vs D3DKMT vs registry Enum\\PCI / AdapterUUID)");
    std::vector<GpuAdapter> gs;
    bool enumOk = EnumGpuAdapters(gs);
    if (!enumOk || gs.empty()) log.Na(L"EnumGpuAdapters returned no adapters");
    std::vector<AuditPciGpu> pci = AuditEnumPciGpus();
    std::vector<bool> adMatched(gs.size(), false);
    for (auto& g : gs) {
        uint32_t dxSubVen = g.subsys & 0xFFFF, dxSubSys = (g.subsys >> 16) & 0xFFFF, dxRev = g.revision & 0xFF;
        std::wstring guidStr = L"(NA)";
        if (g.guidOk) guidStr = AuditFmt(L"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
            (unsigned)g.guid[0], (unsigned)g.guid[1], (unsigned)g.guid[2], (unsigned)g.guid[3], (unsigned)g.guid[4], (unsigned)g.guid[5], (unsigned)g.guid[6], (unsigned)g.guid[7],
            (unsigned)g.guid[8], (unsigned)g.guid[9], (unsigned)g.guid[10], (unsigned)g.guid[11], (unsigned)g.guid[12], (unsigned)g.guid[13], (unsigned)g.guid[14], (unsigned)g.guid[15]);
        std::wstring line = AuditFmt(L"GPU[%d] '%ls' sw=%d dxgi={ven=%04X dev=%04X subven=%04X subsys=%04X rev=%02X} kmtOk=%d kmt={",
            g.index, g.name.c_str(), g.software ? 1 : 0, g.vendor, g.device, dxSubVen, dxSubSys, dxRev, g.kmtOk ? 1 : 0);
        if (g.kmtOk) line += AuditFmt(L"bus=%u ven=%04X dev=%04X subven=%04X subsys=%04X rev=%02X",
            g.kmt.bus, g.kmt.vendor, g.kmt.device, g.kmt.subVendor & 0xFFFF, g.kmt.subSystem & 0xFFFF, g.kmt.revision & 0xFF);
        line += L"} guid=" + guidStr;
        if (!g.kmtOk) log.Na(line + L"  (D3DKMT query failed)");
        else {
            bool eq = g.vendor == g.kmt.vendor && g.device == g.kmt.device && dxSubVen == (g.kmt.subVendor & 0xFFFF) &&
                      dxSubSys == (g.kmt.subSystem & 0xFFFF) && dxRev == (g.kmt.revision & 0xFF);
            if (eq) log.Ok(line); else log.Diff(line + L"  (DXGI IDs != D3DKMT IDs)");
        }
    }
    for (auto& p : pci) {
        if (!p.parsed) { log.Na(L"GPU reg Enum\\PCI '" + p.keyName + L"' (unparsed device key name)"); continue; }
        int match = -1;
        for (size_t i = 0; i < gs.size(); i++) if (gs[i].vendor == p.ven && gs[i].device == p.dev) { match = (int)i; break; }
        if (match < 0) for (size_t i = 0; i < gs.size(); i++) if (gs[i].kmtOk && gs[i].kmt.vendor == p.ven && gs[i].kmt.device == p.dev) { match = (int)i; break; }
        std::wstring regLine = AuditFmt(L"GPU reg Enum\\PCI '%ls' name='%ls' service='%ls' ven=%04X dev=%04X subven=%04X subsys=%04X rev=%02X",
            p.keyName.c_str(), p.name.c_str(), p.service.c_str(), p.ven, p.dev, p.subVen, p.subSys, p.rev);
        if (p.hasUuid) regLine += L" AdapterUUID=" + p.adapterUuid;
        if (match < 0) { log.Na(regLine + L"  (no DXGI adapter matches this registry entry)"); continue; }
        adMatched[match] = true;
        const GpuAdapter& g = gs[match];
        uint32_t rVen = g.vendor, rDev = g.device, rSubVen = g.subsys & 0xFFFF, rSubSys = (g.subsys >> 16) & 0xFFFF, rRev = g.revision & 0xFF;
        const wchar_t* refName = L"dxgi";
        if (g.kmtOk) { rVen = g.kmt.vendor; rDev = g.kmt.device; rSubVen = g.kmt.subVendor & 0xFFFF; rSubSys = g.kmt.subSystem & 0xFFFF; rRev = g.kmt.revision & 0xFF; refName = L"kmt"; }
        regLine += AuditFmt(L" | vs GPU[%d] (%ls,%ls)={ven=%04X dev=%04X subven=%04X subsys=%04X rev=%02X}", g.index, refName, g.name.c_str(), rVen, rDev, rSubVen, rSubSys, rRev);
        bool eq = p.ven == rVen && p.dev == rDev && p.subVen == rSubVen && p.subSys == rSubSys && p.rev == rRev;
        if (eq) log.Ok(regLine); else log.Diff(regLine + L"  (registry PCI IDs != live " + std::wstring(refName) + L" IDs)");
    }
    for (size_t i = 0; i < gs.size(); i++) {
        if (!adMatched[i]) log.Na(AuditFmt(L"GPU[%d] '%ls' has no matching registry Enum\\PCI display-class entry", gs[i].index, gs[i].name.c_str()));
    }
    std::wstring au;
    if (RegGetStr(kRegGpu, L"AdapterUUID", au)) log.Ok(L"GPU registry class 0000 AdapterUUID=" + au);
    else log.Na(L"GPU registry class 0000 AdapterUUID missing");
}

// ======================= 7. Display EDID =======================
struct AuditEdid {
    std::wstring keyRel;
    std::string mfg, name, serialStr;
    uint16_t product = 0; uint32_t serial = 0; int week = 0, year = 0;
    int extCount = 0, blocks = 0; bool checksumOk = false, baseChecksumOk = false;
};
static AuditEdid AuditParseEdid(const std::wstring& keyRel, const std::vector<uint8_t>& d) {
    AuditEdid e; e.keyRel = keyRel;
    if (d.size() < 128) return e;
    e.blocks = (int)(d.size() / 128); if (e.blocks < 1) e.blocks = 1;
    e.checksumOk = true;
    for (int bi = 0; bi < e.blocks; bi++) {
        uint8_t sum = 0;
        for (int i = 0; i < 128; i++) sum = (uint8_t)(sum + d[(size_t)bi * 128 + (size_t)i]);
        if (sum != 0) e.checksumOk = false;
        if (bi == 0) e.baseChecksumOk = (sum == 0);
    }
    uint16_t m = (uint16_t)((d[8] << 8) | d[9]);
    char mf[4] = { (char)(((m >> 10) & 0x1F) + 'A' - 1), (char)(((m >> 5) & 0x1F) + 'A' - 1), (char)((m & 0x1F) + 'A' - 1), 0 };
    for (int i = 0; i < 3; i++) if (mf[i] < 'A' || mf[i] > 'Z') mf[i] = '?';
    e.mfg = mf;
    e.product = AuditU16(d.data() + 0x0A);
    e.serial = AuditU32(d.data() + 0x0C);
    e.week = d[0x10]; e.year = 1990 + d[0x11];
    e.extCount = d[0x7E];
    const int offs[4] = { 0x36, 0x48, 0x5A, 0x6C };
    for (int oi = 0; oi < 4; oi++) {
        int off = offs[oi];
        if (off + 18 > 128) break;
        if (d[off] != 0 || d[off + 1] != 0) continue;
        uint8_t tag = d[off + 3];
        if (tag != 0xFF && tag != 0xFC && tag != 0xFE) continue;
        std::string s((const char*)d.data() + off + 5, 13);
        for (char& c : s) if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) c = ' ';
        s = TrimSp(s);
        if (tag == 0xFF && e.serialStr.empty()) e.serialStr = s;
        else if (tag == 0xFC && e.name.empty()) e.name = s;
    }
    return e;
}
struct AuditMonId {
    std::wstring instance, mfg, name, serialChars, productChars;
    std::vector<uint32_t> serialNums;
    long year = -1, week = -1;
};
static void AuditWmiReadMonId(IWbemClassObject* obj, AuditMonId& m) {
    VARIANT v; VariantInit(&v);
    auto get = [&](const wchar_t* prop) -> bool {
        VariantClear(&v); VariantInit(&v);
        return SUCCEEDED(obj->Get(prop, 0, &v, nullptr, nullptr));
    };
    if (get(L"InstanceName") && v.vt == VT_BSTR && v.bstrVal) m.instance = v.bstrVal;
    auto arrToChars = [&](const wchar_t* prop, std::wstring& out, std::vector<uint32_t>* nums) {
        if (!get(prop)) return;
        if (v.vt == VT_BSTR && v.bstrVal) { out = v.bstrVal; return; }
        if (!(v.vt & VT_ARRAY) || !v.parray) return;
        VARTYPE et = (VARTYPE)(v.vt & 0x0FFF);
        void* p = nullptr;
        if (FAILED(SafeArrayAccessData(v.parray, &p)) || !p) return;
        LONG lb = 0, ub = -1;
        SafeArrayGetLBound(v.parray, 1, &lb); SafeArrayGetUBound(v.parray, 1, &ub);
        size_t n = ub >= lb ? (size_t)(ub - lb + 1) : 0;
        std::wstring s; bool printable = true;
        for (size_t i = 0; i < n; i++) {
            uint32_t val = 0;
            if (et == VT_UI1) val = ((uint8_t*)p)[i];
            else if (et == VT_I2 || et == VT_UI2) val = ((uint16_t*)p)[i];
            else if (et == VT_I4 || et == VT_UI4) val = ((uint32_t*)p)[i];
            else if (et == VT_I1) val = (uint32_t)((int8_t*)p)[i];
            if (nums) nums->push_back(val);
            if (et == VT_I4 || et == VT_UI4) { if (!(val == 0 || (val >= 0x20 && val < 0x7F))) printable = false; }
            if (!printable) continue;
            if (val == 0) { if (et == VT_I2 || et == VT_UI2 || et == VT_UI1 || et == VT_I1) break; continue; }
            s.push_back((wchar_t)val);
        }
        SafeArrayUnaccessData(v.parray);
        if (printable) {
            while (!s.empty() && (s.back() == L' ' || s.back() == 0)) s.pop_back();
            out = s;
        }
    };
    arrToChars(L"ManufacturerName", m.mfg, nullptr);
    arrToChars(L"UserFriendlyName", m.name, nullptr);
    arrToChars(L"SerialNumberID", m.serialChars, &m.serialNums);
    arrToChars(L"ProductCode", m.productChars, nullptr);
    auto getNum = [&](const wchar_t* prop, long& out) {
        if (!get(prop)) return;
        if (v.vt == VT_I4) out = v.lVal; else if (v.vt == VT_UI4) out = (long)v.ulVal;
        else if (v.vt == VT_I2) out = v.iVal; else if (v.vt == VT_UI2) out = (long)v.uiVal;
    };
    getNum(L"YearOfManufacture", m.year);
    getNum(L"WeekOfManufacture", m.week);
    VariantClear(&v);
}
static bool AuditWmiMonitors(IWbemServices* svc, std::vector<AuditMonId>& out, HRESULT& hrOut) {
    out.clear(); hrOut = S_OK;
    if (!svc) { hrOut = E_FAIL; return false; }
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT InstanceName, ManufacturerName, ProductCode, SerialNumberID, UserFriendlyName, YearOfManufacture, WeekOfManufacture FROM WmiMonitorID");
    if (!lang || !q) { if (lang) SysFreeString(lang); if (q) SysFreeString(q); hrOut = E_OUTOFMEMORY; return false; }
    IEnumWbemClassObject* en = nullptr;
    HRESULT hr = svc->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    SysFreeString(lang); SysFreeString(q);
    hrOut = hr;
    if (FAILED(hr) || !en) return false;
    for (int guard = 0; guard < 64; guard++) {
        IWbemClassObject* obj = nullptr; ULONG ret = 0;
        HRESULT h2 = en->Next(6000, 1, &obj, &ret);
        if (FAILED(h2) || !obj || ret == 0) { if (obj) obj->Release(); if (FAILED(h2)) hrOut = h2; break; }
        AuditMonId m; AuditWmiReadMonId(obj, m); obj->Release();
        out.push_back(m);
    }
    en->Release();
    return true;
}
static void AuditCheckDisplays(AuditLog& log, WmiSession& wmi) {
    log.Sec(L"7. Display EDID (registry vs WMI WmiMonitorID)");
    std::vector<EdidOrig> edids = EnumEdids();
    std::vector<AuditEdid> parsed;
    if (edids.empty()) log.Na(L"no registry EDID found under Enum\\DISPLAY");
    for (size_t i = 0; i < edids.size(); i++) {
        AuditEdid e = AuditParseEdid(edids[i].keyRel, edids[i].orig);
        parsed.push_back(e);
        std::wstring line = AuditFmt(L"EDID[%u] mfg='%ls' product=0x%04X serial=0x%08X serialStr='%ls' name='%ls' week=%d year=%d size=%u blocks=%d ext=%d checksum=%ls",
            (unsigned)i, U2W(e.mfg).c_str(), (unsigned)e.product, (unsigned long)e.serial, U2W(e.serialStr).c_str(), U2W(e.name).c_str(),
            e.week, e.year, (unsigned)edids[i].orig.size(), e.blocks, e.extCount, e.checksumOk ? L"OK" : L"BAD");
        if (e.checksumOk) log.Ok(line + L"  key=" + e.keyRel);
        else log.Diff(line + L"  key=" + e.keyRel + L"  (EDID checksum invalid)");
    }
    std::vector<AuditMonId> mons; bool wmiOk = false; HRESULT whr = S_OK;
    if (wmi.rootwmi) wmiOk = AuditWmiMonitors(wmi.rootwmi, mons, whr);
    if (!wmiOk) log.Na(AuditFmt(L"WMI WmiMonitorID unavailable (root\\wmi hr=0x%08lX count=%u)", (unsigned long)whr, (unsigned)mons.size()));
    for (size_t i = 0; i < mons.size(); i++) {
        std::wstring serial = mons[i].serialChars;
        if (serial.empty()) {
            for (size_t k = 0; k < mons[i].serialNums.size(); k++) { if (k) serial += L","; serial += std::to_wstring(mons[i].serialNums[k]); }
        }
        if (serial.empty()) serial = L"(empty)";
        log.Ok(AuditFmt(L"WMI WmiMonitorID[%u] instance='%ls' mfg='%ls' name='%ls' serial='%ls' product='%ls' year=%ld week=%ld",
            (unsigned)i, mons[i].instance.c_str(), mons[i].mfg.c_str(), mons[i].name.c_str(), serial.c_str(), mons[i].productChars.c_str(), mons[i].year, mons[i].week));
    }
    auto norm = [](const std::wstring& s) {
        std::wstring o;
        for (auto c : s) { if (c == L' ' || c == L'-' || c == L'_' || c == L'\t' || c == 0) continue; o.push_back((wchar_t)towupper(c)); }
        return o;
    };
    std::vector<bool> monUsed(mons.size(), false);
    for (size_t i = 0; i < parsed.size(); i++) {
        if (!wmiOk || mons.empty()) continue;
        const AuditEdid& e = parsed[i];
        std::wstring keyInstance;
        {
            const wchar_t* tag = L"\\Enum\\DISPLAY\\";
            size_t p = e.keyRel.find(tag);
            if (p != std::wstring::npos) {
                std::wstring rest = e.keyRel.substr(p + wcslen(tag));
                size_t a = rest.find(L'\\');
                if (a != std::wstring::npos) {
                    std::wstring mfgprod = rest.substr(0, a);
                    size_t b = rest.find(L'\\', a + 1);
                    if (b != std::wstring::npos) keyInstance = L"DISPLAY\\" + mfgprod + L"\\" + rest.substr(a + 1, b - a - 1);
                }
            }
        }
        int mi = -1;
        if (!keyInstance.empty()) for (size_t j = 0; j < mons.size(); j++) if (_wcsicmp(mons[j].instance.c_str(), keyInstance.c_str()) == 0) { mi = (int)j; break; }
        if (mi < 0) {
            std::wstring regMfgLo = norm(U2W(e.mfg));
            for (size_t j = 0; j < mons.size(); j++) if (!monUsed[j] && !regMfgLo.empty() && norm(mons[j].mfg) == regMfgLo) { mi = (int)j; break; }
        }
        if (mi < 0) {
            log.Na(AuditFmt(L"EDID[%u] vs WMI: no matching WmiMonitorID instance (want '%ls')", (unsigned)i, keyInstance.empty() ? L"?" : keyInstance.c_str()));
            continue;
        }
        monUsed[(size_t)mi] = true;
        const AuditMonId& m = mons[(size_t)mi];
        std::wstring regMfg = U2W(e.mfg), regName = U2W(e.name), regSer = U2W(e.serialStr);
        bool mfgOk = !m.mfg.empty() && !regMfg.empty() && norm(m.mfg) == norm(regMfg);
        bool nameCmp = !m.name.empty() && !regName.empty();
        bool nameOk = !nameCmp || norm(m.name) == norm(regName);
        bool serCmp = false, serOk = true;
        if (!regSer.empty() && !m.serialChars.empty()) { serCmp = true; serOk = norm(regSer) == norm(m.serialChars); }
        else if (regSer.empty() && m.serialChars.empty() && m.serialNums.size() == 1 && e.serial != 0) {
            serCmp = true;
            std::wstring nm = norm(std::to_wstring((unsigned long)m.serialNums[0]));
            std::wstring dec = norm(std::to_wstring((unsigned long)e.serial));
            std::wstring hx = norm(AuditFmt(L"%08X", (unsigned)m.serialNums[0]));
            std::wstring ehx = norm(AuditFmt(L"%08X", (unsigned)e.serial));
            serOk = (nm == dec || hx == ehx);
        }
        std::wstring line = AuditFmt(L"EDID[%u] vs WMI[%d]: serial reg='%ls' wmi='%ls' | mfg reg='%ls' wmi='%ls' | name reg='%ls' wmi='%ls'",
            (unsigned)i, mi, regSer.c_str(), m.serialChars.c_str(), regMfg.c_str(), m.mfg.c_str(), regName.c_str(), m.name.c_str());
        if (mfgOk && nameOk && serOk) log.Ok(line + ((serCmp || nameCmp) ? L"" : L"  (no comparable serial/name)"));
        else log.Diff(line + AuditFmt(L"  (mismatch: %ls%ls%ls)", mfgOk ? L"" : L"mfg ", nameOk ? L"" : L"name ", serOk ? L"" : L"serial "));
    }
    for (size_t j = 0; j < mons.size(); j++) {
        if (!monUsed[j]) log.Na(AuditFmt(L"WMI WmiMonitorID[%u] '%ls' has no matching registry EDID", (unsigned)j, mons[j].instance.c_str()));
    }
}

// ======================= 8. TPM / Secure Boot / HVCI / VBS / TestSigning / Blocklist =======================
static void AuditCheckProtections(AuditLog& log) {
    log.Sec(L"8. Protections / boot policy (TPM, Secure Boot, HVCI, VBS, TestSigning, Blocklist)");
    DWORD v = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled", v)) {
        if (v == 1) log.Diff(L"HVCI (Memory integrity) = ON (Enabled=1)");
        else log.Ok(L"HVCI (Memory integrity) = OFF (Enabled=" + std::to_wstring(v) + L")");
    } else log.Na(L"HVCI registry value missing (DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity\\Enabled)");
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"EnableVirtualizationBasedSecurity", v)) {
        if (v == 1) log.Diff(L"VBS (EnableVirtualizationBasedSecurity) = ON (value=1)");
        else log.Ok(L"VBS (EnableVirtualizationBasedSecurity) = OFF (value=" + std::to_wstring(v) + L")");
    } else log.Na(L"VBS registry value missing (DeviceGuard\\EnableVirtualizationBasedSecurity)");
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LsaCfgFlags", v)) {
        if (v != 0) log.Diff(L"Credential Guard (LsaCfgFlags) = ON (value=" + std::to_wstring(v) + L")");
        else log.Ok(L"Credential Guard (LsaCfgFlags) = OFF");
    } else log.Na(L"Credential Guard registry value missing (Lsa\\LsaCfgFlags)");
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config", L"VulnerableDriverBlocklistEnable", v)) {
        if (v != 0) log.Diff(L"Vulnerable Driver Blocklist = ON (VulnerableDriverBlocklistEnable=" + std::to_wstring(v) + L")");
        else log.Ok(L"Vulnerable Driver Blocklist = OFF");
    } else log.Na(L"Blocklist registry value missing (CI\\Config\\VulnerableDriverBlocklistEnable)");
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", L"VerifiedAndReputablePolicyState", v)) {
        if (v == 1 || v == 2) log.Diff(L"Smart App Control = ON (VerifiedAndReputablePolicyState=" + std::to_wstring(v) + L")");
        else log.Ok(L"Smart App Control = OFF (VerifiedAndReputablePolicyState=" + std::to_wstring(v) + L")");
    } else log.Na(L"Smart App Control registry value missing (CI\\Policy\\VerifiedAndReputablePolicyState)");
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", v)) {
        log.Ok(L"Secure Boot = " + std::wstring(v == 1 ? L"ON (allowed)" : L"OFF") + L" (UEFISecureBootEnabled=" + std::to_wstring(v) + L")");
    } else log.Na(L"Secure Boot state missing (SecureBoot\\State\\UEFISecureBootEnabled)");
    std::wstring so;
    bool tsOn = false;
    if (RegGetStr(L"SYSTEM\\CurrentControlSet\\Control", L"SystemStartOptions", so)) {
        std::wstring up = so; for (auto& c : up) c = (wchar_t)towupper(c);
        tsOn = up.find(L"TESTSIGNING") != std::wstring::npos;
        if (tsOn) log.Diff(L"TestSigning = ON (SystemStartOptions='" + so + L"')");
        else log.Ok(L"TestSigning = OFF (SystemStartOptions='" + so + L"')");
        if (up.find(L"NOINTEGRITYCHECKS") != std::wstring::npos) log.Diff(L"TestSigning: nointegritychecks flag present in SystemStartOptions");
    } else log.Na(L"SystemStartOptions missing (SYSTEM\\CurrentControlSet\\Control)");
    if (RegGetDword(kRegTpm, L"Start", v)) {
        if (v == 0) log.Ok(L"TPM service Start=0 (hidden/disabled)");
        else log.Diff(L"TPM service Start=" + std::to_wstring(v) + L" (not hidden; 0 = disabled)");
    } else log.Na(L"TPM service Start value missing (SYSTEM\\CurrentControlSet\\Services\\TPM\\Start)");
    {
        const wchar_t* cip = L"C:\\Windows\\System32\\CodeIntegrity\\CIPolicies\\Reserved\\{8F9CB695-5D48-48D6-A329-7202B44607E3}.cip";
        std::wstring bak = std::wstring(cip) + L".bak";
        bool polOk = GetFileAttributesW(cip) != INVALID_FILE_ATTRIBUTES;
        bool polBak = GetFileAttributesW(bak.c_str()) != INVALID_FILE_ATTRIBUTES;
        std::wstring s = std::wstring(L"CI policy override files: .cip=") + (polOk ? L"present" : L"absent") + L" .bak=" + (polBak ? L"present" : L"absent");
        if (!polOk && polBak) log.Diff(s + L"  (policy override left in .bak)");
        else if (tsOn) log.Diff(s + L"  (TESTSIGNING active)");
        else if (polOk) log.Ok(s + L"  (default blocklist policy present)");
        else log.Na(s + L"  (policy files not readable)");
    }
}

// ======================= 9. Windows IDs =======================
static void AuditCheckWindowsIds(AuditLog& log) {
    log.Sec(L"9. Windows IDs");
    std::wstring s;
    if (RegGetStr(kRegMg, L"MachineGuid", s)) log.Ok(L"MachineGuid = " + s); else log.Na(L"MachineGuid missing (" + std::wstring(kRegMg) + L")");
    if (RegGetStr(kRegPi, L"ProductId", s)) log.Ok(L"ProductId = " + s); else log.Na(L"ProductId missing (" + std::wstring(kRegPi) + L")");
    if (RegGetStr(kRegHp, L"HwProfileGuid", s)) log.Ok(L"HwProfileGuid = " + s); else log.Na(L"HwProfileGuid missing (" + std::wstring(kRegHp) + L")");
    if (RegGetStr(kRegMi, L"MachineId", s)) log.Ok(L"MachineId = " + s); else log.Na(L"MachineId missing (" + std::wstring(kRegMi) + L")");
    if (RegGetStr(kRegWu, L"SusClientId", s)) log.Ok(L"SusClientId = " + s); else log.Na(L"SusClientId missing (" + std::wstring(kRegWu) + L")");
    if (RegGetStr(kRegGpu, L"AdapterUUID", s)) log.Ok(L"GPU AdapterUUID = " + s); else log.Na(L"GPU AdapterUUID missing (" + std::wstring(kRegGpu) + L")");
    wchar_t hostDns[256] = L"", hostNb[256] = L"", hostPlain[256] = L"";
    DWORD sz = 256; GetComputerNameExW(ComputerNamePhysicalDnsHostname, hostDns, &sz);
    sz = 256; GetComputerNameExW(ComputerNamePhysicalNetBIOS, hostNb, &sz);
    sz = 256; GetComputerNameW(hostPlain, &sz);
    log.Info(L"ComputerName (live): DNS='" + std::wstring(hostDns) + L"' NetBIOS='" + std::wstring(hostNb) + L"' GetComputerName='" + std::wstring(hostPlain) + L"'");
    for (const auto& d : kWinNameDefs) {
        std::wstring v;
        bool have = RegGetStr(d.path.c_str(), d.name.c_str(), v);
        std::wstring s2 = std::wstring(L"ComputerName reg ") + d.path + L"\\" + d.name + L" = " + (have ? v : std::wstring(L"(missing)"));
        if (!have) { log.Na(s2); continue; }
        bool eq = (hostDns[0] && _wcsicmp(v.c_str(), hostDns) == 0) || (hostNb[0] && _wcsicmp(v.c_str(), hostNb) == 0) || (hostPlain[0] && _wcsicmp(v.c_str(), hostPlain) == 0);
        if (eq) log.Ok(s2 + L"  (matches live hostname)");
        else log.Diff(s2 + L"  (differs from live hostname '" + std::wstring(hostDns[0] ? hostDns : hostPlain) + L"')");
    }
}


// ======================= 10. EAC persistence traces & raw-hardware mirrors (v1.36) =======================
static bool AuditKeyExistsHklm(const wchar_t* path) {
    HKEY hk = nullptr; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false; RegCloseKey(hk); return true;
}
static bool AuditRegValueExistsHklm(const wchar_t* path, const wchar_t* name) {
    HKEY hk = nullptr; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegQueryValueExW(hk, name, nullptr, nullptr, nullptr, nullptr);
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static void AuditDevMapCollect(HKEY parent, const std::wstring& rel, int depth, std::vector<std::wstring>& out) {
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
        AuditDevMapCollect(parent, rel.empty() ? std::wstring(sub) : rel + L"\\" + sub, depth + 1, out);
    }
    RegCloseKey(rk);
}
static void AuditCheckEacPersistence(AuditLog& log, const Prof& prof, bool haveProf) {
    log.Sec(L"10. EAC persistence traces & raw-hardware identity mirrors");
    // 10.1 product/crash telemetry key written by blob1 at DriverEntry
    for (const wchar_t* k : { kRegEacWow, kRegEacWow64 }) {
        if (AuditKeyExistsHklm(k)) log.Diff(std::wstring(L"EAC telemetry key present: HKLM\\") + k + L"  (ProductsInstalled/ErrRpt_*; Apply pre-clean removes it)");
        else log.Ok(std::wstring(L"EAC telemetry key absent: HKLM\\") + k);
    }
    // 10.2 TPM quote key / attestation blob (re-created by EAC on every launch)
    if (AuditKeyExistsHklm(kRegEacAttest)) {
        std::vector<uint8_t> blob; bool hasAtt = RegGetBin(kRegEacAttest, L"AttestationKey", blob);
        std::wstring st; bool hasSt = RegGetStr(kRegEacAttest, L"QuoteKeyStatus", st);
        log.Diff(L"EAC AttestationKey " + std::wstring(hasAtt ? L"present" : L"absent") + L" / QuoteKeyStatus " + (hasSt ? st : std::wstring(L"n/a")) +
                 L"  (re-created on launch; Apply pre-clean deletes it and evicts the handle)");
    } else log.Ok(L"EAC service Attestation key absent");
    if (AuditRegValueExistsHklm(kRegTpmQuote, L"EacQuoteKey")) log.Diff(L"TPM PlatformQuoteKeys\\EacQuoteKey present  (EAC quote key; Apply pre-clean deletes it)");
    else log.Ok(L"TPM PlatformQuoteKeys\\EacQuoteKey absent");
    // 10.3 HARDWARE\DeviceMap\Scsi\...\Identifier vs spoofed disk serial
    {
        std::vector<std::wstring> keys; AuditDevMapCollect(HKEY_LOCAL_MACHINE, kRegScsiMap, 0, keys);
        if (keys.empty()) log.Na(L"DeviceMap\\Scsi has no Identifier values");
        for (auto& k : keys) {
            std::wstring v; if (!RegGetStr(k.c_str(), L"Identifier", v)) continue;
            std::wstring line = L"DeviceMap\\Scsi Identifier '" + v + L"'";
            if (haveProf && !prof.lastDisks.empty()) {
                bool isOrig = false, isSpoof = false; std::wstring exp;
                for (auto& d : prof.lastDisks) {
                    if (NormSerial(W2U(v)) == NormSerial(W2U(d.spoof))) { isSpoof = true; exp = d.spoof; break; }
                    if (NormSerial(W2U(v)) == NormSerial(W2U(d.orig))) { isOrig = true; exp = d.spoof; break; }
                }
                if (isSpoof) log.Ok(line + L"  (matches spoofed disk serial)");
                else if (isOrig) log.Diff(line + L"  (still original; expected spoofed '" + exp + L"')");
                else log.Info(line + L"  (does not match recorded disk serials)");
            } else log.Info(line);
        }
    }
    // 10.4 NIC class PermanentAddress vs runtime MAC target (EAC reads the NIC class key in ring 0)
    {
        int shown = 0;
        for (auto& k : EnumNicKeys(true)) {
            std::wstring path = std::wstring(kNicBase) + L"\\" + k.key, perm;
            if (!RegGetStr(path.c_str(), L"PermanentAddress", perm)) continue;
            std::wstring want; bool haveWant = false;
            if (haveProf) for (size_t i = 0; i < prof.targets.macKey.size() && i < prof.targets.macVal.size(); i++)
                if (!k.guid.empty() && _wcsicmp(U2W(prof.targets.macKey[i]).c_str(), k.guid.c_str()) == 0) { want = U2W(prof.targets.macVal[i]); haveWant = true; break; }
            std::wstring line = L"NIC '" + k.desc + L"' registry PermanentAddress=" + perm;
            shown++;
            if (!haveWant) log.Info(line + L"  (no recorded MAC target)");
            else if (NormMac(perm) == want) log.Ok(line + L"  (matches spoofed MAC)");
            else log.Diff(line + L"  (expected spoofed " + want + L")");
        }
        if (!shown) log.Na(L"no NIC class PermanentAddress values found");
    }
    // 10.5 GPU display-class MatchingDeviceId vs real Enum\PCI tuple (raw PCIe ECAM is not spoofable)
    {
        auto pci = AuditEnumPciGpus();
        int shown = 0;
        for (auto& p : pci) {
            if (!p.parsed || p.classPath.empty()) continue;
            std::wstring md;
            if (!RegGetStr(p.classPath.c_str(), L"HardwareInformation.MatchingDeviceId", md)) continue;
            uint32_t ven = 0, dev = 0, sv = 0, ss = 0, rev = 0;
            std::wstring line = AuditFmt(L"GPU class %ls MatchingDeviceId='%ls'", p.classPath.c_str() + p.classPath.rfind(L'\\') + 1, md.c_str());
            shown++;
            std::wstring mdU = md; for (auto& ch : mdU) ch = (wchar_t)towupper(ch);
            if (!AuditParsePciKeyName(mdU, ven, dev, sv, ss, rev)) { log.Na(line + L"  (unparsed)"); continue; }
            bool eq = ven == p.ven && dev == p.dev && sv == p.subVen && ss == p.subSys && (rev & 0xFF) == (p.rev & 0xFF);
            std::wstring er = AuditFmt(L"VEN_%04X&DEV_%04X SUBSYS_%04X%04X&REV_%02X", p.ven, p.dev, p.subVen, p.subSys, p.rev & 0xFF);
            if (eq) log.Ok(line + L"  (matches real PCI tuple " + er + L"; ECAM-consistent)");
            else log.Diff(line + L"  (differs from real PCI tuple " + er + L" - leftover GPU spoof; Apply restores it)");
        }
        if (!shown) log.Na(L"no GPU HardwareInformation.MatchingDeviceId value found");
    }
}

// ======================= 12. Measured boot log (TCG) vs spoofed SMBIOS (v1.36) =======================
static void AuditCheckTcgLog(AuditLog& log, const Prof& prof, bool haveProf) {
    log.Sec(L"12. Measured boot log (TCG / WBCL) vs spoofed SMBIOS");
    typedef ULONG (WINAPI* pCtxCreate)(LPVOID, PVOID*);
    typedef ULONG (WINAPI* pCtxClose)(PVOID);
    typedef ULONG (WINAPI* pGetLog)(PVOID, BYTE*, UINT32*);
    HMODULE tbs = LoadLibraryW(L"tbs.dll");
    if (!tbs) { log.Na(L"tbs.dll not available"); return; }
    auto ctxCreate = (pCtxCreate)GetProcAddress(tbs, "Tbsi_Context_Create");
    auto ctxClose = (pCtxClose)GetProcAddress(tbs, "Tbsip_Context_Close");
    auto getLog = (pGetLog)GetProcAddress(tbs, "Tbsi_Get_TCG_Log");
    if (!ctxCreate || !ctxClose || !getLog) { log.Na(L"TBS TCG log API not exported"); FreeLibrary(tbs); return; }
    struct { uint32_t version, flags; } p2{ 2, 2 }; uint32_t p1 = 1; PVOID ctx = nullptr;
    ULONG r = ctxCreate(&p2, &ctx); if (r != 0 || !ctx) { ctx = nullptr; r = ctxCreate(&p1, &ctx); }
    if (r != 0 || !ctx) { log.Na(AuditFmt(L"TBS context unavailable for TCG log (hr=0x%08X)", (unsigned)r)); FreeLibrary(tbs); return; }
    std::vector<BYTE> buf(1u << 20);
    UINT32 sz = (UINT32)buf.size();
    r = getLog(ctx, buf.data(), &sz);
    if (r != 0) {
        UINT32 need = 0; getLog(ctx, nullptr, &need);
        if (need > 0 && need <= (64u << 20)) { buf.assign(need, 0); sz = need; r = getLog(ctx, buf.data(), &sz); }
        if (r != 0) { buf.assign(8u << 20, 0); sz = (UINT32)buf.size(); r = getLog(ctx, buf.data(), &sz); }
    }
    ctxClose(ctx); FreeLibrary(tbs);
    if (r != 0) { log.Na(AuditFmt(L"Tbsi_Get_TCG_Log failed (hr=0x%08X)", (unsigned)r)); return; }
    if (sz == 0 || sz > buf.size()) { log.Na(AuditFmt(L"TCG log returned %u bytes", (unsigned)sz)); return; }
    if (!haveProf) { log.Info(AuditFmt(L"TCG log size=%u bytes (no profile -> SMBIOS comparison skipped)", (unsigned)sz)); return; }
    auto countAscii = [&](const std::string& needle) -> int {
        if (needle.empty()) return 0;
        int c = 0; size_t p = 0;
        while (p + needle.size() <= (size_t)sz) {
            const void* q = memchr(buf.data() + p, needle[0], (size_t)sz - p);
            if (!q) break;
            size_t o = (const BYTE*)q - buf.data();
            if (o + needle.size() > (size_t)sz) break;
            if (memcmp(buf.data() + o, needle.data(), needle.size()) == 0) { c++; p = o + needle.size(); } else p = o + 1;
        }
        return c;
    };
    SmbVals ov = ReadSmbVals(prof.origTable);
    std::string oSer[3] = { TrimSp(ov.t1ser), TrimSp(ov.t2ser), TrimSp(ov.t4ser) };
    std::string sSer[3] = { TrimSp(prof.lastT1Ser), TrimSp(prof.lastT2Ser), TrimSp(prof.lastT4Ser) };
    int oHits = 0, sHits = 0;
    for (int i = 0; i < 3; i++) {
        if (oSer[i].size() >= 4) oHits += countAscii(oSer[i]);
        if (sSer[i].size() >= 4) sHits += countAscii(sSer[i]);
    }
    if (!ov.uuid.empty()) oHits += countAscii(UpperA(TrimSp(ov.uuid)));
    if (!prof.lastUuid.empty()) sHits += countAscii(UpperA(TrimSp(prof.lastUuid)));
    std::wstring detail = AuditFmt(L"TCG log size=%u bytes; original SMBIOS serial/UUID string hits=%d, spoofed hits=%d", (unsigned)sz, oHits, sHits);
    if (oHits > 0) log.Diff(detail + L"  (measured-boot log still carries boot-time real values -> cross-check with live SMBIOS)");
    else log.Ok(detail + L"  (no original SMBIOS serial/UUID strings present in measured log)");
}

// ======================= 11. Driver-load footprint (event 7045) =======================
static void AuditCheckDriverFootprint(AuditLog& log) {
    log.Sec(L"11. Driver-load footprint (recent System event 7045 service installs)");
    wchar_t tmp[MAX_PATH] = L""; GetTempPathW(MAX_PATH, tmp);
    std::wstring f = std::wstring(tmp) + L"spufme_evt_7045.txt";
    DeleteFileW(f.c_str());
    RunHidden(L"cmd.exe /c wevtutil qe System \"/q:*[System[(EventID=7045)]]\" /c:5 /rd:true /f:text > \"" + f + L"\" 2>&1", 20000);
    std::vector<uint8_t> raw; std::wstring txt;
    if (FileReadAll(f, raw) && !raw.empty()) txt = U2W(std::string(raw.begin(), raw.end()));
    DeleteFileW(f.c_str());
    if (txt.empty()) { log.Na(L"event 7045 query returned nothing (access or no events)"); return; }
    size_t pos = 0; int shown = 0;
    while (pos < txt.size() && shown < 5) {
        size_t e = txt.find(L"\r\n\r\n", pos); if (e == std::wstring::npos) e = txt.size();
        std::wstring rec = txt.substr(pos, e - pos); pos = (e == txt.size()) ? txt.size() : e + 2;
        std::wstring lo = rec; for (auto& ch : lo) ch = (wchar_t)towlower(ch);
        if (lo.find(L".sys") == std::wstring::npos && lo.find(L"service") == std::wstring::npos) continue;
        for (auto& ch : rec) if (ch == L'\r' || ch == L'\n' || ch == L'\t') ch = L' ';
        while (!rec.empty() && rec.back() == L' ') rec.pop_back();
        log.Info(L"7045: " + rec.substr(0, 220));
        shown++;
    }
    if (shown == 0) { log.Na(L"no service-install events matched"); return; }
    log.Ok(L"recent service-install events listed (7045 records stay in the event log; not removed)");
}

// ======================= entry point =======================
// Diagnostic mode: spufme.exe --audit
static int RunAuditCli() {
    AuditLog log;
    log.Raw(L"spufme audit (user-mode only, no kernel driver state)");
    WmiSession wmi;
    bool wmiOpen = wmi.Open();
    log.Info(wmiOpen ? L"WMI session: open (ROOT\\CIMV2 + ROOT\\WMI)" : L"WMI session: unavailable (WMI values will show NA)");
    AuditSmbData smb;
    AuditCheckSmbiosUuid(log, wmi, smb);
    AuditCheckSmbiosSerials(log, wmi, smb);
    AuditCheckVolumes(log);
    AuditCheckDisks(log);
    AuditCheckMacs(log);
    AuditCheckGpus(log);
    AuditCheckDisplays(log, wmi);
    AuditCheckProtections(log);
    AuditCheckWindowsIds(log);
    Prof prof; bool haveProf = LoadProfileFile(kProfPath, prof);
    AuditCheckEacPersistence(log, prof, haveProf);
    AuditCheckDriverFootprint(log);
    AuditCheckTcgLog(log, prof, haveProf);
    wmi.Close();
    log.Raw(L"");
    log.Raw(AuditFmt(L"SUMMARY ok=%d diff=%d na=%d", log.nOk, log.nDiff, log.nNa));
    log.Flush();
    return 0;
}
