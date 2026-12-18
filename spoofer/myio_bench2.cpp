// language: C++, file: myio_bench2.cpp, target: Windows x64 (mingw)
// Loads MyIoX64 itself (same SCM path as SPUFME_1fdb9b.exe) and times 0x80102040 phys reads per chunk size.
#include <windows.h>
#include <winioctl.h>
#include <winhttp.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <string>
#include <vector>

#pragma pack(push, 1)
struct MyioHdr { uint32_t phys; uint32_t width; uint32_t count; };
#pragma pack(pop)

static std::string g_beacon;
static void Log(const char* fmt, ...) {
    char buf[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    fputs(buf, stdout); fflush(stdout);
    if (g_beacon.empty()) return;
    std::wstring w(g_beacon.begin(), g_beacon.end());
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = L"", path[1024] = L"";
    uc.lpszHostName = host; uc.dwHostNameLength = 255; uc.lpszUrlPath = path; uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(w.c_str(), (DWORD)w.size(), 0, &uc)) return;
    std::wstring req = path; if (uc.lpszExtraInfo && uc.dwExtraInfoLength) req.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (req.empty()) req = L"/";
    HINTERNET hS = WinHttpOpen(L"bench/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hS) return;
    WinHttpSetTimeouts(hS, 2000, 2000, 2000, 4000);
    HINTERNET hC = WinHttpConnect(hS, host, uc.nPort, 0);
    if (hC) {
        HINTERNET hR = WinHttpOpenRequest(hC, L"POST", req.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        if (hR) { WinHttpSendRequest(hR, L"Content-Type: text/plain\r\n", (DWORD)-1L, buf, (DWORD)strlen(buf), (DWORD)strlen(buf), 0); WinHttpReceiveResponse(hR, nullptr); WinHttpCloseHandle(hR); }
        WinHttpCloseHandle(hC);
    }
    WinHttpCloseHandle(hS);
}

static const wchar_t* SVC = L"spufme_bench";
static bool LoadDrv(const wchar_t* src) {
    wchar_t dst[MAX_PATH] = L"C:\\Windows\\Temp\\spufme_bench.sys";
    if (!CopyFileW(src, dst, FALSE)) { Log("CopyFile failed err=%lu\n", GetLastError()); return false; }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { Log("OpenSCManager err=%lu\n", GetLastError()); return false; }
    SC_HANDLE h = CreateServiceW(scm, SVC, SVC, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, dst, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!h) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS) h = OpenServiceW(scm, SVC, SERVICE_ALL_ACCESS);
        else { Log("CreateService err=%lu\n", e); CloseServiceHandle(scm); return false; }
    }
    BOOL ok = StartServiceW(h, 0, nullptr);
    DWORD e = GetLastError();
    Log("StartService ok=%d err=%lu\n", ok, ok ? 0 : e);
    CloseServiceHandle(h); CloseServiceHandle(scm);
    return ok != 0 || e == ERROR_SERVICE_ALREADY_RUNNING;
}
static void UnloadDrv() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return;
    SC_HANDLE h = OpenServiceW(scm, SVC, SERVICE_ALL_ACCESS);
    if (h) { SERVICE_STATUS st{}; ControlService(h, SERVICE_CONTROL_STOP, &st); DeleteService(h); CloseServiceHandle(h); }
    CloseServiceHandle(scm);
    DeleteFileW(L"C:\\Windows\\Temp\\spufme_bench.sys");
}

int wmain(int argc, wchar_t** argv) {
    const wchar_t* drv = (argc > 1) ? argv[1] : nullptr;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a.rfind(L"--beacon=", 0) == 0) { std::wstring w = a.substr(9); g_beacon.assign(w.begin(), w.end()); }
        else if (a.rfind(L"--driver=", 0) == 0) { static std::wstring d = a.substr(9); drv = d.c_str(); }
    }
    if (!drv) { Log("usage: myio_bench2 --driver=<path> [--beacon=url]\n"); return 2; }
    if (!LoadDrv(drv)) return 1;
    HANDLE h = CreateFileW(L"\\\\.\\MyIo", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Log("open \\\\.\\MyIo failed err=%lu\n", GetLastError()); UnloadDrv(); return 1; }
    Log("opened \\\\.\\MyIo\n");
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    const uint32_t sizes[] = { 4096, 16384, 65536, 262144, 1048576, 2097152, 4194304 };
    const uint32_t physList[] = { 0x100000, 0x20000000 };
    for (uint32_t phys : physList) {
        for (uint32_t sz : sizes) {
            std::vector<uint8_t> out(sz, 0);
            DWORD ret = 0;
            MyioHdr hd{ phys, 1, sz };
            BOOL ok = DeviceIoControl(h, 0x80102040, &hd, sizeof(hd), out.data(), sz, &ret, nullptr);
            DWORD e = GetLastError();
            if (!ok) { Log("phys=0x%X size=%u FAILED err=%lu\n", phys, sz, e); continue; }
            LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
            const int N = 3;
            for (int i = 0; i < N; i++) {
                MyioHdr h2{ phys, 1, sz };
                ok = DeviceIoControl(h, 0x80102040, &h2, sizeof(h2), out.data(), sz, &ret, nullptr);
                if (!ok) break;
            }
            QueryPerformanceCounter(&t1);
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)f.QuadPart / N;
            Log("phys=0x%X size=%7u ok=%d avg_ms=%7.2f  b0=%02x %02x %02x %02x\n", phys, sz, ok, ms, out[0], out[1], out[2], out[3]);
        }
    }
    CloseHandle(h);
    UnloadDrv();
    Log("done\n");
    return 0;
}
