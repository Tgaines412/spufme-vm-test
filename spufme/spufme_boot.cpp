// language: C++, file: spufme_boot.cpp, target: Windows x64 (mingw-w64 static, console, admin/SYSTEM)
// spufme_boot.exe — spufme session + boot persistence (uses GIGABYTE etdrv.sys for the kernel SMBIOS writes).
//   save          [--profile=..] [--force]              capture originals + generate spoof targets -> DPAPI profile
//   apply         [--profile=..] [--driver=..] [--no-kernel] [--restart-nics]
//   boot-run      [--profile=..] [--driver=..] [--restart-nics]    (scheduled task entry point; same as apply)
//   install-boot  [--profile=..] [--driver=..]          copy exe+driver+profile to C:\ProgramData\Spufme, create ONSTART task
//   uninstall-boot
//   status
#include "common.h"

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

static const wchar_t* kSvc = L"spufme_boot";
static const wchar_t* kStaged = L"C:\\Windows\\Temp\\spufme_boot.sys";
static bool LoadDriver(const std::wstring& src) {
    if (!CopyFileW(src.c_str(), kStaged, FALSE)) Add("driver copy err=%lu", GetLastError());
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { Add("OpenSCManager err=%lu", GetLastError()); return false; }
    SC_HANDLE h = CreateServiceW(scm, kSvc, kSvc, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, kStaged, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!h) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS) h = OpenServiceW(scm, kSvc, SERVICE_ALL_ACCESS);
        if (!h) { Add("CreateService/OpenService err=%lu", e); CloseServiceHandle(scm); return false; }
    }
    BOOL ok = StartServiceW(h, 0, nullptr); DWORD e = GetLastError();
    Add("StartService(%ls) ok=%d err=%lu", kSvc, ok ? 1 : 0, ok ? 0 : e);
    CloseServiceHandle(h); CloseServiceHandle(scm);
    return ok != 0 || e == ERROR_SERVICE_ALREADY_RUNNING;
}
static void UnloadDriver() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm) {
        SC_HANDLE h = OpenServiceW(scm, kSvc, SERVICE_ALL_ACCESS);
        if (h) { SERVICE_STATUS st{}; ControlService(h, SERVICE_CONTROL_STOP, &st); DeleteService(h); CloseServiceHandle(h); }
        CloseServiceHandle(scm);
    }
    DeleteFileW(kStaged);
}

struct ModInfo { std::wstring name; uint64_t base; uint32_t size; };
static std::vector<ModInfo> WalkModules(HANDLE dev, uint64_t kbase) {
    std::vector<ModInfo> mods; uint64_t head = kbase + 0xEF5230, flink = 0;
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
        mods.push_back({ name, dllBase, sz });
        cur = next;
    }
    return mods;
}

// Kernel SMBIOS patch: physical table (RSMB source) + mssmbios.sys in-memory tables + registry SMBiosData.
static int ApplyKernelSmbios(HANDLE dev) {
    int pass = 0, fail = 0;
    uint64_t lstar = ReadMsr(dev, 0xC0000082);
    Add("KERNEL LSTAR=0x%016llX", (unsigned long long)lstar);
    if (lstar < 0xFFFF800000000000ULL) { Add("KERNEL: LSTAR invalid -> FAIL"); return -1; }
    uint64_t kbase = lstar - 0x6B8C40ULL;
    uint8_t hdr[64] = {}; uint16_t mz = 0;
    if (!KRead(dev, kbase, hdr, sizeof(hdr))) { Add("KERNEL: cannot read base 0x%llX -> FAIL", (unsigned long long)kbase); return -1; }
    memcpy(&mz, hdr, 2);
    Add("KERNEL ntoskrnl base=0x%016llX mz=0x%04X", (unsigned long long)kbase, mz);
    if (mz != 0x5A4D) { Add("KERNEL: MZ mismatch -> FAIL"); return -1; }
    uint64_t phys = 0; uint32_t len = 0, ver = 0;
    if (!KRead64(dev, kbase + 0xFD70E8, phys) || !KRead32(dev, kbase + 0xFD7038, len) || !KRead32(dev, kbase + 0xFD7064, ver)) { Add("KERNEL: WmipSMBios globals unreadable -> FAIL"); return -1; }
    Add("KERNEL WmipSMBios phys=0x%llX len=%u ver=0x%08X", (unsigned long long)phys, len, ver);
    if (!phys || !len || len > 0x10000) return -1;
    uint32_t mapLen = (uint32_t)(((phys & 0xFFF) + len + 0xFFF) & ~0xFFFULL); if (mapLen < 0x1000) mapLen = 0x1000;
    DWORD me = 0; uint64_t va = MapPhys(dev, phys, mapLen, me);
    if (!va) { Add("KERNEL: map phys FAIL err=%lu", me); return -1; }
    std::vector<uint8_t> tbl(len); memcpy(tbl.data(), (const void*)(uintptr_t)va, len);
    std::vector<uint8_t> patched = tbl;
    if (!PatchSmbiosTableCopy(patched)) { Add("KERNEL: SMBIOS parse failed"); UnmapPhys(dev, va); return -1; }
    memcpy((void*)(uintptr_t)va, patched.data(), len);
    std::vector<uint8_t> re(len); memcpy(re.data(), (const void*)(uintptr_t)va, len);
    bool okPhys = memcmp(re.data(), patched.data(), len) == 0;
    UnmapPhys(dev, va);
    okPhys ? pass++ : fail++;
    Add("KERNEL SMBIOS physical write: re-read match=%d => %s", okPhys ? 1 : 0, okPhys ? "PASS" : "FAIL");
    std::vector<uint8_t> rr, rt;
    if (ReadRsmbRaw(rr, &rt) && rt == patched) { pass++; Add("KERNEL SMBIOS RSMB re-query matches patched => PASS (%s)", GuidStr(&rt[WalkSmbios(rt).type1 + 8]).c_str()); }
    else { fail++; Add("KERNEL SMBIOS RSMB re-query mismatch => FAIL"); }
    // mssmbios.sys in-memory tables
    auto mods = WalkModules(dev, kbase);
    uint64_t mss = 0; for (auto& m : mods) { std::string nm = S(m.name); for (auto& c : nm) c = (char)tolower((unsigned char)c); if (nm == "mssmbios.sys") { mss = m.base; break; } }
    if (!IsKernelVa(mss)) { fail++; Add("KERNEL mssmbios.sys not found => FAIL"); }
    else {
        Add("KERNEL mssmbios.sys base=0x%llX (modules=%u)", (unsigned long long)mss, (unsigned)mods.size());
        for (uint32_t off : { 0x8480u, 0x84C0u }) {
            uint8_t ob[0x40];
            if (!KRead(dev, mss + off, ob, sizeof(ob))) { fail++; Add("KERNEL mssmbios obj 0x%X unreadable => FAIL", off); continue; }
            uint32_t osz = *(uint32_t*)(ob + 0x2c); uint64_t buf = *(uint64_t*)(ob + 0x38);
            uint32_t rd = osz > 0x4000 ? 0x4000 : osz;
            if (!IsKernelVa(buf) || rd < 0x30) { fail++; Add("KERNEL mssmbios obj 0x%X empty/invalid => FAIL", off); continue; }
            std::vector<uint8_t> vb(rd); KRead(dev, buf, vb.data(), rd);
            uint32_t hdrLen = *(uint32_t*)(vb.data() + 4);
            if (hdrLen < 0x30 || hdrLen + 8 > rd) { fail++; Add("KERNEL mssmbios obj 0x%X no table header (len=%u) => FAIL", off, hdrLen); continue; }
            std::vector<uint8_t> tb(vb.begin() + 8, vb.begin() + 8 + hdrLen);
            bool okP = PatchSmbiosTableCopy(tb);
            bool w = okP && KWrite(dev, buf + 8, tb.data(), hdrLen);
            std::vector<uint8_t> rb(hdrLen); KRead(dev, buf + 8, rb.data(), hdrLen);
            bool good = w && memcmp(rb.data(), tb.data(), hdrLen) == 0;
            good ? pass++ : fail++;
            Add("KERNEL mssmbios obj 0x%X buf=0x%llX table=%u write=%d kread_match=%d => %s", off, (unsigned long long)buf, hdrLen, w ? 1 : 0, (memcmp(rb.data(), tb.data(), hdrLen) == 0) ? 1 : 0, good ? "PASS" : "FAIL");
        }
    }
    // registry SMBiosData (WMI path)
    std::vector<uint8_t> regv;
    if (RegGetBin(kRegSmb, L"SMBiosData", regv) && regv.size() >= 8 + len && *(uint32_t*)(regv.data() + 4) + 8 <= regv.size()) {
        uint32_t rgl = *(uint32_t*)(regv.data() + 4);
        if (rgl == len) {
            memcpy(&regv[8], patched.data(), len);
            bool ok = RegSetBin(kRegSmb, L"SMBiosData", regv);
            std::vector<uint8_t> back; bool rb = RegGetBin(kRegSmb, L"SMBiosData", back);
            bool good = ok && rb && back == regv; good ? pass++ : fail++;
            Add("KERNEL registry SMBiosData patch (%u bytes) write=%d readback=%d => %s", (unsigned)regv.size(), ok ? 1 : 0, (rb && back == regv) ? 1 : 0, good ? "PASS" : "FAIL");
        } else { fail++; Add("KERNEL registry SMBiosData length %u != table %u => FAIL", rgl, len); }
    } else { fail++; Add("KERNEL registry SMBiosData missing/short => FAIL"); }
    Add("KERNEL SMBIOS SUMMARY: pass=%d fail=%d", pass, fail);
    return fail;
}

static int ApplyUser(Profile& pr, bool restartNics) {
    int pass = 0, fail = 0;
    auto chk = [&](const char* label, const wchar_t* path, const wchar_t* name, const std::wstring& val) {
        bool ok = RegSetStr(path, name, val); std::wstring got; RegGetStr(path, name, got);
        bool good = ok && got == val; good ? pass++ : fail++;
        Add("APPLY %s -> '%s' : write=%d readback='%s' => %s", label, S(val).c_str(), ok ? 1 : 0, S(got).c_str(), good ? "PASS" : "FAIL");
    };
    chk("MachineGuid", kRegMg, L"MachineGuid", kSpoofMg);
    chk("ProductId", kRegPi, L"ProductId", kSpoofPi);
    chk("HwProfileGuid", kRegHp, L"HwProfileGuid", kSpoofHp);
    chk("MachineId", kRegMi, L"MachineId", kSpoofMi);
    chk("GPU.AdapterUUID", kRegGpu, L"AdapterUUID", kSpoofGpu);
    DWORD tpm = 0;
    if (RegGetDword(kRegTpm, L"Start", tpm)) {
        bool ok = RegSetDword(kRegTpm, L"Start", 0); DWORD got = 1; RegGetDword(kRegTpm, L"Start", got);
        bool good = ok && got == 0; good ? pass++ : fail++;
        Add("APPLY TPM.Start=0 : write=%d readback=%lu => %s", ok ? 1 : 0, (unsigned long)got, good ? "PASS" : "FAIL");
    } else Add("APPLY TPM.Start : value absent - skipped");
    std::vector<std::wstring> touched;
    for (auto& n : pr.nics) {
        if (n.spoofMac.empty()) continue;
        std::wstring path = std::wstring(kNicBase) + L"\\" + n.key;
        bool ok = RegSetStr(path.c_str(), L"NetworkAddress", n.spoofMac);
        std::wstring got; RegGetStr(path.c_str(), L"NetworkAddress", got);
        bool good = ok && got == n.spoofMac; good ? pass++ : fail++;
        Add("APPLY NIC key=%s desc='%s' NetworkAddress=%ls : write=%d readback=%ls => %s", S(n.key).c_str(), S(n.desc).c_str(), n.spoofMac.c_str(), ok ? 1 : 0, got.c_str(), good ? "PASS" : "FAIL");
        touched.push_back(n.key);
    }
    if (restartNics) {
        Add("restarting adapters matched to %u NIC keys ...", (unsigned)touched.size());
        RestartAdaptersForKeys(touched, 6000);
        auto live = EnumLiveNics();
        for (auto& a : live) Add("LIVE adapter='%s' mac=%s up=%d", S(a.name).c_str(), a.mac.c_str(), a.up ? 1 : 0);
    }
    Add("USER APPLY SUMMARY: pass=%d fail=%d", pass, fail);
    return fail;
}

static void DoSave(const std::wstring& profPath, bool force) {
    Profile old;
    if (!force && LoadProfile(profPath, old)) { Add("SAVE: profile already exists (use --force to overwrite) - keeping originals"); return; }
    Profile pr;
    RegGetStr(kRegMg, L"MachineGuid", pr.origMachineGuid);
    RegGetStr(kRegPi, L"ProductId", pr.origProductId);
    RegGetStr(kRegHp, L"HwProfileGuid", pr.origHwProfileGuid);
    RegGetStr(kRegMi, L"MachineId", pr.origMachineId);
    pr.origTpmPresent = RegGetDword(kRegTpm, L"Start", pr.origTpmStart);
    pr.origAdapterUuidPresent = RegGetStr(kRegGpu, L"AdapterUUID", pr.origAdapterUuid);
    RegGetBin(kRegSmb, L"SMBiosData", pr.origSmbiosReg);
    std::vector<uint8_t> table;
    if (ReadRsmbRaw(pr.origRsmb, &table)) pr.origTable = table;
    auto nics = EnumNicKeys(true);
    int idx = 0;
    for (auto& n : nics) {
        wchar_t m[16]; swprintf(m, 16, L"02A1B2C3%04X", (unsigned)(idx++ & 0xFFFF));
        n.spoofMac = m; pr.nics.push_back(n);
    }
    CreateDirectoryW(kDataDir, nullptr);
    bool ok = SaveProfile(profPath, pr);
    Profile chk;
    bool rb = LoadProfile(profPath, chk);
    Add("SAVE profile=%s bytes(origSmbReg=%u origRsmb=%u table=%u nics=%u) write=%d decrypt_readback=%d", S(profPath).c_str(),
        (unsigned)pr.origSmbiosReg.size(), (unsigned)pr.origRsmb.size(), (unsigned)pr.origTable.size(), (unsigned)pr.nics.size(), ok ? 1 : 0, rb ? 1 : 0);
    Add("SAVE originals: MachineGuid=%s ProductId=%s TPM.Start present=%d AdapterUUID present=%d", S(pr.origMachineGuid).c_str(), S(pr.origProductId).c_str(), pr.origTpmPresent ? 1 : 0, pr.origAdapterUuidPresent ? 1 : 0);
    for (auto& n : pr.nics) Add("SAVE NIC key=%s desc='%s' origNetAddr='%s' targetMac=%ls", S(n.key).c_str(), S(n.desc).c_str(), n.hadNetAddr ? S(n.netAddr).c_str() : "(absent)", n.spoofMac.c_str());
    if (!pr.origTable.empty()) SmbSummary("SAVE SMBIOS orig-table", pr.origTable, WalkSmbios(pr.origTable));
    Add("SAVE: patch plan = registry mirrors -> fixed spoof; NIC NetworkAddress -> targetMac; SMBIOS (phys table + mssmbios buffers + registry SMBiosData) -> fixed UUID 11223344-5566-7788-99AA-BBCCDDEEFF01 + SpoofSameLen strings");
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { printf("usage: spufme_boot.exe save|apply|boot-run|install-boot|uninstall-boot|status [...]\n"); return 1; }
    std::wstring cmd = argv[1];
    std::wstring profPath = kDefaultProfile, drvPath; bool noKernel = false, restartNics = false, force = false;
    for (int i = 2; i < argc; i++) {
        std::wstring a = argv[i];
        auto val = [&](const wchar_t* key) -> std::wstring { std::wstring k = key; if (a.rfind(k, 0) == 0) return a.substr(k.size()); return L""; };
        std::wstring v;
        if (!(v = val(L"--profile=")).empty()) profPath = v;
        else if (!(v = val(L"--driver=")).empty()) drvPath = v;
        else if (a == L"--no-kernel") noKernel = true;
        else if (a == L"--restart-nics") restartNics = true;
        else if (a == L"--force") force = true;
    }
    wchar_t exePath[1024] = L""; GetModuleFileNameW(nullptr, exePath, 1024);
    std::wstring exeDir(exePath); { auto p = exeDir.find_last_of(L"\\/"); if (p != std::wstring::npos) exeDir.resize(p); }
    if (drvPath.empty()) drvPath = exeDir + L"\\etdrv.sys";

    if (cmd == L"save") { DoSave(profPath, force); Emit(); return 0; }
    if (cmd == L"status") {
        std::vector<uint8_t> rr, rt;
        if (ReadRsmbRaw(rr, &rt)) SmbSummary("STATUS RSMB", rt, WalkSmbios(rt));
        std::wstring v;
        RegGetStr(kRegMg, L"MachineGuid", v); Add("STATUS MachineGuid=%s", S(v).c_str());
        RegGetStr(kRegPi, L"ProductId", v); Add("STATUS ProductId=%s", S(v).c_str());
        RegGetStr(kRegGpu, L"AdapterUUID", v); Add("STATUS GPU.AdapterUUID='%s'", S(v).c_str());
        for (auto& n : EnumNicKeys(true)) Add("STATUS NIC key=%s desc='%s' NetworkAddress='%s'", S(n.key).c_str(), S(n.desc).c_str(), n.hadNetAddr ? S(n.netAddr).c_str() : "");
        for (auto& a : EnumLiveNics()) Add("STATUS LIVE adapter='%s' mac=%s up=%d", S(a.name).c_str(), a.mac.c_str(), a.up ? 1 : 0);
        Emit(); return 0;
    }
    if (cmd == L"apply" || cmd == L"boot-run") {
        Add("== spufme_boot %ls ==  profile=%s driver=%s", cmd.c_str(), S(profPath).c_str(), S(drvPath).c_str());
        Profile pr;
        if (!LoadProfile(profPath, pr)) { Add("APPLY: cannot load profile -> FAIL"); Emit(); return 1; }
        int uf = ApplyUser(pr, restartNics);
        int kf = 0;
        if (!noKernel) {
            if (!LoadDriver(drvPath)) { Add("APPLY: driver load failed"); Add("DUMMY"); }
            else {
                HANDLE dev = CreateFileW(L"\\\\.\\ETIO", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (dev == INVALID_HANDLE_VALUE) { Add("APPLY: open ETIO err=%lu => kernel FAIL", GetLastError()); kf = 1; }
                else { kf = ApplyKernelSmbios(dev); CloseHandle(dev); }
                UnloadDriver();
                Add("APPLY: driver unloaded");
            }
            if (kf < 0) kf = 1;
        } else Add("APPLY: --no-kernel (registry/MAC only)");
        int total = uf + kf;
        Add("APPLY SUMMARY: user_fail=%d kernel_fail=%d => %s", uf, kf, total == 0 ? "PASS" : "FAIL");
        Emit(); return total == 0 ? 0 : 2;
    }
    if (cmd == L"install-boot") {
        CreateDirectoryW(kDataDir, nullptr);
        std::wstring dstExe = std::wstring(kDataDir) + L"\\spufme_boot.exe";
        std::wstring dstDrv = std::wstring(kDataDir) + L"\\etdrv.sys";
        std::wstring dstProf = std::wstring(kDataDir) + L"\\profile.bin";
        std::wstring dstCmd = std::wstring(kDataDir) + L"\\boot.cmd";
        bool c1 = CopyFileW(exePath, dstExe.c_str(), FALSE);
        bool c2 = CopyFileW(drvPath.c_str(), dstDrv.c_str(), FALSE);
        bool c3 = (profPath == dstProf) ? true : CopyFileW(profPath.c_str(), dstProf.c_str(), FALSE);
        Add("INSTALL copy exe=%d driver=%d profile=%d", c1 ? 1 : 0, c2 ? 1 : 0, c3 ? 1 : 0);
        std::wstring cmdlineW = L"@echo off\r\n\"" + dstExe + L"\" boot-run --profile=\"" + dstProf + L"\" --driver=\"" + dstDrv + L"\" " + (restartNics ? L"--restart-nics " : L"") + L"> \"" + std::wstring(kDataDir) + L"\\boot.log\" 2>&1\r\n";
        std::string cmdline = S(cmdlineW); // boot.cmd must be ANSI/OEM text - cmd.exe cannot parse UTF-16 batch files
        FILE* f = _wfopen(dstCmd.c_str(), L"wb"); if (f) { fwrite(cmdline.data(), 1, cmdline.size(), f); fclose(f); }
        std::wstring create = L"schtasks.exe /Create /TN SpufmeBoot /SC ONSTART /RU SYSTEM /RL HIGHEST /TR \"cmd.exe /c " + dstCmd + L"\" /F";
        bool sc = RunHidden(create, 30000);
        bool query = RunHidden(L"schtasks.exe /Query /TN SpufmeBoot", 20000);
        Add("INSTALL scheduled task SpufmeBoot (ONSTART, SYSTEM, highest): create=%d query=%d => %s", sc ? 1 : 0, query ? 1 : 0, (c1 && c2 && c3 && sc && query) ? "PASS" : "FAIL");
        Emit(); return (c1 && c2 && c3 && sc && query) ? 0 : 2;
    }
    if (cmd == L"uninstall-boot") {
        bool d = RunHidden(L"schtasks.exe /Delete /TN SpufmeBoot /F", 20000);
        Add("UNINSTALL task delete=%d", d ? 1 : 0);
        Emit(); return 0;
    }
    printf("unknown command\n"); return 1;
}
