// sp_drvtest.h — diagnostic: try loading a candidate driver image as a temporary service and probe it.
#pragma once
#include "sp_kernel.h"
#include "sp_probe.h"

static int RunDrvTestCli(const std::wstring& path, const std::wstring& devName) {
    ProbePost(L"DRVTEST start path=" + path + L" dev=" + devName);
    if (path.empty()) { ProbePost(L"DRVTEST no path"); return 1; }
    EnableLoadDriverPriv();
    std::wstring svcName = L"Tst" + RandNameSuffix(8);
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { ProbePost(L"DRVTEST OpenSCManager failed err=" + std::to_wstring(GetLastError())); return 1; }
    SC_HANDLE h = CreateServiceW(scm, svcName.c_str(), svcName.c_str(), SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                 SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, path.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!h) {
        DWORD e = GetLastError();
        ProbePost(L"DRVTEST CreateService failed err=" + std::to_wstring(e));
        CloseServiceHandle(scm);
        return 1;
    }
    BOOL sok = StartServiceW(h, 0, nullptr);
    DWORD se = sok ? 0 : GetLastError();
    SERVICE_STATUS_PROCESS ssp{}; DWORD need = 0;
    QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &need);
    ProbePost(L"DRVTEST StartService ok=" + std::to_wstring(sok ? 1 : 0) + L" err=" + std::to_wstring(se) +
              L" state=" + std::to_wstring(ssp.dwCurrentState) + L" win32=" + std::to_wstring(ssp.dwWin32ExitCode) + L" spec=" + std::to_wstring(ssp.dwServiceSpecificExitCode));
    if (sok || se == ERROR_SERVICE_ALREADY_RUNNING) {
        Sleep(200);
        // try device paths: given name plus common candidates
        static const wchar_t* extra[] = { L"GIOV3", L"GIOV3X64", L"SIVDRIVER" };
        std::vector<std::wstring> paths;
        if (!devName.empty()) paths.push_back(std::wstring(L"\\\\.\\") + devName);
        for (auto e : extra) paths.push_back(std::wstring(L"\\\\.\\") + e);
        for (auto& p : paths) {
            SetLastError(0);
            HANDLE dv = CreateFileW(p.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (dv == INVALID_HANDLE_VALUE) {
                ProbePost(L"DRVTEST open " + p + L" failed err=" + std::to_wstring(GetLastError()));
                continue;
            }
            ProbePost(L"DRVTEST open " + p + L" ok");
            // benign probe: MSR read packet (gdrv3 layout: 52 bytes; try plain 0xC3502580). Report status only.
            uint8_t in[84] = {}, out[84] = {};
            *(uint32_t*)(in + 0) = 1; *(uint32_t*)(in + 4) = 0xC0000082u;
            DWORD ret = 0; SetLastError(0);
            BOOL io = DeviceIoControl(dv, 0xC3502580, in, 52, out, 32, &ret, nullptr);
            uint64_t v = 0; memcpy(&v, out + 8, 8);
            ProbePost(L"DRVTEST ioctl 0xC3502580 ok=" + std::to_wstring(io ? 1 : 0) + L" err=" + std::to_wstring(GetLastError()) + L" ret=" + std::to_wstring(ret) + L" msr=" + HexW(v));
            // 0xC3502000 unprotected phys read? skip (needs layout); try LSTAR-derived read via 0xC3502580 only
            CloseHandle(dv);
        }
    }
    SERVICE_STATUS st{};
    ControlService(h, SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 100; i++) {
        SERVICE_STATUS_PROCESS p{}; DWORD n = 0;
        if (!QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&p, sizeof(p), &n)) break;
        if (p.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(20);
    }
    DeleteService(h);
    CloseServiceHandle(h);
    CloseServiceHandle(scm);
    ProbePost(L"DRVTEST cleanup done");
    return 0;
}
