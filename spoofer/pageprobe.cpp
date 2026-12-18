// language: C++, file: pageprobe.cpp, target: Windows x64 (mingw)
// Self-loads MyIoX64, then reads one 4 KB page at every <step> in [start,end).
// Beacon line is posted AFTER each successful read, so the last line pins the killer page to the next address.
#include <windows.h>
#include <winioctl.h>
#include <winhttp.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct MyioHdr { uint32_t phys; uint32_t width; uint32_t count; };
#pragma pack(pop)

static std::string g_beacon;
static HINTERNET g_s = nullptr, g_c = nullptr;
static void Beacon(const char* body) {
    if (g_beacon.empty()) return;
    std::wstring w(g_beacon.begin(), g_beacon.end());
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = L"", path[1024] = L"";
    uc.lpszHostName = host; uc.dwHostNameLength = 255; uc.lpszUrlPath = path; uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(w.c_str(), (DWORD)w.size(), 0, &uc)) return;
    std::wstring req = path; if (uc.lpszExtraInfo && uc.dwExtraInfoLength) req.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (req.empty()) req = L"/";
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!g_s) { g_s = WinHttpOpen(L"probe/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0); if (g_s) WinHttpSetTimeouts(g_s, 3000, 3000, 3000, 5000); }
        if (g_s && !g_c) g_c = WinHttpConnect(g_s, host, uc.nPort, 0);
        if (!g_s || !g_c) return;
        HINTERNET hR = WinHttpOpenRequest(g_c, L"POST", req.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        bool ok = false;
        if (hR) {
            DWORD len = (DWORD)strlen(body);
            if (WinHttpSendRequest(hR, L"Content-Type: text/plain\r\n", (DWORD)-1L, (LPVOID)body, len, len, 0) && WinHttpReceiveResponse(hR, nullptr)) ok = true;
            WinHttpCloseHandle(hR);
        }
        if (ok) return;
        WinHttpCloseHandle(g_c); g_c = nullptr; WinHttpCloseHandle(g_s); g_s = nullptr;
    }
}
static void Log(const char* fmt, ...) {
    char buf[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fputs(buf, stdout); fflush(stdout);
    Beacon(buf);
}

static const wchar_t* SVC = L"spufme_probe";
static bool LoadDrv(const wchar_t* src) {
    const wchar_t* dst = L"C:\\Windows\\Temp\\spufme_probe.sys";
    if (!CopyFileW(src, dst, FALSE)) { Log("CopyFile err=%lu", GetLastError()); return false; }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { Log("OpenSCManager err=%lu", GetLastError()); return false; }
    SC_HANDLE h = CreateServiceW(scm, SVC, SVC, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, dst, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!h) { DWORD e = GetLastError(); if (e == ERROR_SERVICE_EXISTS) h = OpenServiceW(scm, SVC, SERVICE_ALL_ACCESS); else { Log("CreateService err=%lu", e); CloseServiceHandle(scm); return false; } }
    BOOL ok = StartServiceW(h, 0, nullptr);
    DWORD e = GetLastError();
    Log("StartService ok=%d err=%lu", ok, ok ? 0 : e);
    CloseServiceHandle(h); CloseServiceHandle(scm);
    return ok != 0 || e == ERROR_SERVICE_ALREADY_RUNNING;
}
static void UnloadDrv() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return;
    SC_HANDLE h = OpenServiceW(scm, SVC, SERVICE_ALL_ACCESS);
    if (h) { SERVICE_STATUS st{}; ControlService(h, SERVICE_CONTROL_STOP, &st); DeleteService(h); CloseServiceHandle(h); }
    CloseServiceHandle(scm);
    DeleteFileW(L"C:\\Windows\\Temp\\spufme_probe.sys");
}

int wmain(int argc, wchar_t** argv) {
    uint64_t start = 0x100000, end = 0x500000, step = 0x10000;
    std::wstring drv;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        auto val = [&](const wchar_t* key) -> std::wstring { std::wstring k = key; if (a.rfind(k, 0) == 0) return a.substr(k.size()); return L""; };
        std::wstring v;
        if (!(v = val(L"--start=")).empty()) start = wcstoull(v.c_str(), nullptr, 0);
        else if (!(v = val(L"--end=")).empty()) end = wcstoull(v.c_str(), nullptr, 0);
        else if (!(v = val(L"--step=")).empty()) step = wcstoull(v.c_str(), nullptr, 0);
        else if (!(v = val(L"--driver=")).empty()) drv = v;
        else if (!(v = val(L"--beacon=")).empty()) { g_beacon.assign(v.begin(), v.end()); }
    }
    if (drv.empty()) { Log("usage: pageprobe --driver=<path> --start=0x.. --end=0x.. --step=0x.."); return 2; }
    if (!LoadDrv(drv.c_str())) return 1;
    HANDLE h = CreateFileW(L"\\\\.\\MyIo", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Log("open \\\\.\\MyIo err=%lu", GetLastError()); UnloadDrv(); return 1; }
    Log("probe start=0x%llX end=0x%llX step=0x%llX (reading 4KB pages)", (unsigned long long)start, (unsigned long long)end, (unsigned long long)step);
    uint8_t page[0x1000];
    uint64_t tested = 0;
    for (uint64_t addr = start; addr < end; addr += step) {
        MyioHdr hdr{ (uint32_t)addr, 1u, 0x1000u };
        DWORD ret = 0;
        SetLastError(0);
        BOOL ok = DeviceIoControl(h, 0x80102040, &hdr, sizeof(hdr), page, 0x1000, &ret, nullptr);
        DWORD e = GetLastError();
        tested++;
        if (ok) Log("ok 0x%08llX  b0=%02x %02x %02x %02x", (unsigned long long)addr, page[0], page[1], page[2], page[3]);
        else Log("ERR 0x%08llX err=%lu", (unsigned long long)addr, e);
    }
    Log("probe done tested=%llu", (unsigned long long)tested);
    CloseHandle(h);
    UnloadDrv();
    return 0;
}
