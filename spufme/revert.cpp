// language: C++, file: revert.cpp, target: Windows x64 (mingw-w64 static, console, admin)
// revert.exe — user-mode, no driver needed. Reads the DPAPI-protected spufme profile (written at spoof time),
// restores every persistent value the spoofer changed, restarts matched NICs, removes the boot task, and
// prints a readback PASS/FAIL line per value.
//   revert.exe [--profile=C:\ProgramData\Spufme\profile.bin] [--no-restart] [--keep-boot]
#include "common.h"

int wmain(int argc, wchar_t** argv) {
    std::wstring profPath = kDefaultProfile; bool restart = true, keepBoot = false;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        auto val = [&](const wchar_t* key) -> std::wstring { std::wstring k = key; if (a.rfind(k, 0) == 0) return a.substr(k.size()); return L""; };
        std::wstring v;
        if (!(v = val(L"--profile=")).empty()) profPath = v;
        else if (a == L"--no-restart") restart = false;
        else if (a == L"--keep-boot") keepBoot = true;
    }
    Add("== revert.exe ==  profile=%s", S(profPath).c_str());
    Profile pr;
    if (!LoadProfile(profPath, pr)) { Add("REVERT: cannot load/decrypt profile -> FAIL"); Emit(); return 1; }
    Add("profile loaded: version=%u nics=%u origSMBiosReg=%u origRsmb=%u", pr.version, (unsigned)pr.nics.size(), (unsigned)pr.origSmbiosReg.size(), (unsigned)pr.origRsmb.size());
    int pass = 0, fail = 0;
    auto checkStr = [&](const char* label, const wchar_t* path, const wchar_t* name, const std::wstring& exp) {
        bool ok = RegSetStr(path, name, exp);
        std::wstring got; RegGetStr(path, name, got);
        bool good = ok && got == exp; good ? pass++ : fail++;
        Add("RESTORE %s -> '%s' : write=%d readback='%s' => %s", label, S(exp).c_str(), ok ? 1 : 0, S(got).c_str(), good ? "PASS" : "FAIL");
    };
    // --- registry mirrors ---
    if (!pr.origMachineGuid.empty()) checkStr("MachineGuid", kRegMg, L"MachineGuid", pr.origMachineGuid);
    if (!pr.origProductId.empty()) checkStr("ProductId", kRegPi, L"ProductId", pr.origProductId);
    if (!pr.origHwProfileGuid.empty()) checkStr("HwProfileGuid", kRegHp, L"HwProfileGuid", pr.origHwProfileGuid);
    if (!pr.origMachineId.empty()) checkStr("MachineId", kRegMi, L"MachineId", pr.origMachineId);
    if (pr.origTpmPresent) {
        bool ok = RegSetDword(kRegTpm, L"Start", pr.origTpmStart);
        DWORD got = 0; bool gotOk = RegGetDword(kRegTpm, L"Start", got);
        bool good = ok && gotOk && got == pr.origTpmStart; good ? pass++ : fail++;
        Add("RESTORE TPM.Start -> %lu : write=%d readback=%lu => %s", (unsigned long)pr.origTpmStart, ok ? 1 : 0, (unsigned long)got, good ? "PASS" : "FAIL");
    } else Add("RESTORE TPM.Start : original absent - skipped");
    if (pr.origAdapterUuidPresent) checkStr("GPU.AdapterUUID", kRegGpu, L"AdapterUUID", pr.origAdapterUuid);
    else {
        bool ok = RegDelVal(kRegGpu, L"AdapterUUID");
        std::wstring got; bool present = RegGetStr(kRegGpu, L"AdapterUUID", got);
        bool good = ok && !present; good ? pass++ : fail++;
        Add("RESTORE GPU.AdapterUUID -> (value absent originally) : delete=%d still_present=%d => %s", ok ? 1 : 0, present ? 1 : 0, good ? "PASS" : "FAIL");
    }
    // --- NIC NetworkAddress ---
    std::vector<std::wstring> touched;
    for (auto& n : pr.nics) {
        std::wstring path = std::wstring(kNicBase) + L"\\" + n.key;
        bool ok; bool good;
        if (n.hadNetAddr) {
            ok = RegSetStr(path.c_str(), L"NetworkAddress", n.netAddr);
            std::wstring got; bool present = RegGetStr(path.c_str(), L"NetworkAddress", got);
            good = ok && present && got == n.netAddr;
            Add("RESTORE NIC key=%s NetworkAddress -> '%s' : write=%d readback='%s' => %s", S(n.key).c_str(), S(n.netAddr).c_str(), ok ? 1 : 0, S(got).c_str(), good ? "PASS" : "FAIL");
        } else {
            ok = RegDelVal(path.c_str(), L"NetworkAddress");
            std::wstring got; bool present = RegGetStr(path.c_str(), L"NetworkAddress", got);
            good = ok && !present;
            Add("RESTORE NIC key=%s NetworkAddress -> (absent originally) : delete=%d still_present=%d => %s", S(n.key).c_str(), ok ? 1 : 0, present ? 1 : 0, good ? "PASS" : "FAIL");
        }
        good ? pass++ : fail++;
        touched.push_back(n.key);
    }
    if (restart) {
        Add("restarting adapters matched to %u registry keys ...", (unsigned)touched.size());
        RestartAdaptersForKeys(touched, 6000);
        auto live = EnumLiveNics();
        for (auto& a : live) Add("LIVE adapter='%s' mac=%s up=%d", S(a.name).c_str(), a.mac.c_str(), a.up ? 1 : 0);
    } else Add("NIC restart skipped (--no-restart)");
    // --- SMBIOS registry value ---
    if (!pr.origSmbiosReg.empty()) {
        bool ok = RegSetBin(kRegSmb, L"SMBiosData", pr.origSmbiosReg);
        std::vector<uint8_t> got;
        bool gotOk = RegGetBin(kRegSmb, L"SMBiosData", got);
        bool good = ok && gotOk && got == pr.origSmbiosReg; good ? pass++ : fail++;
        Add("RESTORE SMBiosData registry (%u bytes) : write=%d readback_match=%d => %s", (unsigned)pr.origSmbiosReg.size(), ok ? 1 : 0, (gotOk && got == pr.origSmbiosReg) ? 1 : 0, good ? "PASS" : "FAIL");
    } else Add("RESTORE SMBiosData registry : no original saved - skipped");
    // --- boot task ---
    if (!keepBoot) {
        bool ok = RunHidden(L"schtasks.exe /Delete /TN SpufmeBoot /F", 20000);
        Add("REMOVE scheduled task SpufmeBoot : %s", ok ? "done" : "not_present_or_failed");
    } else Add("boot task kept (--keep-boot)");
    Add("REVERT SUMMARY: pass=%d fail=%d => %s", pass, fail, fail == 0 ? "PASS" : "FAIL");
    Add("NOTE: kernel-held copies (physical SMBIOS table, mssmbios.sys buffers) stay spoofed until reboot; persistent state is restored.");
    Emit();
    return fail == 0 ? 0 : 2;
}
