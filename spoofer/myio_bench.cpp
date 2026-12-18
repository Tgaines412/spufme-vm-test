// language: C++, file: myio_bench.cpp, target: Windows x64 (mingw), MyIoX64 phys-read timing
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cstdint>
#include <vector>

#pragma pack(push, 1)
struct MyioHdr { uint32_t phys; uint32_t width; uint32_t count; };
#pragma pack(pop)

int wmain() {
    HANDLE h = CreateFileW(L"\\\\.\\MyIo", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { printf("open \\\\.\\MyIo failed err=%lu\n", GetLastError()); return 1; }
    printf("opened \\\\.\\MyIo\n"); fflush(stdout);
    const uint32_t phys = 0x100000;
    const uint32_t sizes[] = { 4096, 16384, 65536, 262144, 524288, 1048576, 2097152, 4194304 };
    for (uint32_t sz : sizes) {
        std::vector<uint8_t> out(sz, 0);
        MyioHdr hd{ phys, 1, sz };
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, 0x80102040, &hd, sizeof(hd), out.data(), sz, &ret, nullptr);
        DWORD e = GetLastError();
        if (!ok) { printf("size=%u FAILED err=%lu\n", sz, e); fflush(stdout); continue; }
        LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
        const int N = 5;
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N; i++) {
            MyioHdr h2{ phys, 1, sz };
            ok = DeviceIoControl(h, 0x80102040, &h2, sizeof(h2), out.data(), sz, &ret, nullptr);
            e = GetLastError();
            if (!ok) break;
        }
        QueryPerformanceCounter(&t1);
        double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)f.QuadPart / N;
        uint32_t nz = 0; for (uint32_t k = 0; k < sz; k += 4096) if (out[k]) nz++;
        printf("size=%7u ok=%d err=%lu info=%lu avg_ms=%7.1f  pages_nonzero=%u/%u  b0=%02x %02x %02x %02x\n",
               sz, ok, e, ret, ms, nz, sz / 4096, out[0], out[1], out[2], out[3]);
        fflush(stdout);
    }
    CloseHandle(h);
    return 0;
}
