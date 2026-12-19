// sp_probe.h — diagnostic CLI: exercises the physical kernel layer step by step and reports progress.
#pragma once
#include "sp_kernel.h"
#include <winsock2.h>
#include <ws2tcpip.h>

static void ProbePost(const std::wstring& line) {
    std::string body = W2U(line) + "\n";
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s != INVALID_SOCKET) {
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(8077); a.sin_addr.s_addr = htonl(0x5F55EE12u);
        if (connect(s, (sockaddr*)&a, sizeof(a)) == 0) {
            char hdr[256];
            int n = snprintf(hdr, sizeof(hdr), "POST /job=sivprobe HTTP/1.1\r\nHost: x\r\nContent-Length: %u\r\nConnection: close\r\n\r\n", (unsigned)body.size());
            if (n > 0) send(s, hdr, n, 0);
            send(s, body.data(), (int)body.size(), 0);
            char rb[512]; recv(s, rb, sizeof(rb), 0);
        }
        closesocket(s);
    }
    WSACleanup();
}

static int RunSivProbeCli() {
    ProbePost(L"probe start");
    KernelCompat kc = CheckKernelCompat();
    ProbePost(L"compat ok=" + std::to_wstring(kc.ok ? 1 : 0) + L" nt=" + kc.ntVer + L" mss=" + kc.mssVer);
    if (!kc.ok) { ProbePost(L"probe end: unsupported build"); return 1; }
    KernelLayer kl;
    bool up = kl.Load();
    ProbePost(L"load ok=" + std::to_wstring(up ? 1 : 0) + L" code=" + std::to_wstring(kl.lastCode) + L" diag:" + kl.diag);
    if (!up) { ProbePost(L"probe end: load failed"); return 1; }
    uint64_t lstar = kl.ReadMsr(0xC0000082);
    bool rb = kl.ResolveBase(kc.prof);
    ProbePost(L"resolve ok=" + std::to_wstring(rb ? 1 : 0) + L" base=" + HexW(kl.ntBase) + L" lstar=" + HexW(lstar));
    kl.EnsureRanges();

    LARGE_INTEGER fq; QueryPerformanceFrequency(&fq);
    auto bench = [&](const wchar_t* name, uint32_t chunk, uint64_t pa, uint32_t len) {
        kl.readTopChunk = chunk; kl.ioCalls = 0; kl.ioFails = 0;
        std::vector<uint8_t> b(len);
        LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
        kl.PhysRead(pa, b.data(), len);
        QueryPerformanceCounter(&t1);
        double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)fq.QuadPart;
        wchar_t s[300];
        swprintf(s, 300, L"bench %ls chunk=%uMB len=%uMB ms=%.0f calls=%u fails=%u rate=%.1fMB/s head=%02X%02X%02X%02X",
            name, chunk >> 20, len >> 20, ms, kl.ioCalls, kl.ioFails, ms > 0 ? (double)(len >> 20) * 1000.0 / ms : 0.0, b[0], b[1], b[2], b[3]);
        ProbePost(s);
    };
    const uint64_t base = 0x100000; const uint32_t len = 256u << 20;
    bench(L"a", 0x400000, base, len);
    bench(L"b", 0x100000, base, len);
    bench(L"c", 0x40000, base, len);
    bench(L"d", 0x10000, base, len);
    bench(L"e", 0x4000, base, len);
    bench(L"f", 0x400000, 0x100000000ULL, len);
    bench(L"g", 0x40000, 0x100000000ULL, len);

    {
        ProbePost(L"scan24 begin");
        uint8_t* buf = (uint8_t*)VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (buf) {
            std::vector<uint8_t> pat(24), npat(24); RandFill(pat.data(), 24); npat = pat; npat[0] ^= 0x5A; npat[8] ^= 0xA5; npat[16] ^= 0x3C;
            memcpy(buf + 0x800, pat.data(), 24);
            kl.readTopChunk = 0x400000; kl.ioCalls = 0; kl.ioFails = 0;
            LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
            std::vector<uint64_t> hits; std::wstring why;
            bool sc = kl.ScanPhys(pat, hits, 24, why);
            QueryPerformanceCounter(&t1);
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)fq.QuadPart;
            wchar_t s[300]; swprintf(s, 300, L"scan24 ok=%d hits=%u why=%ls ms=%.0f calls=%u fails=%u", sc ? 1 : 0, (unsigned)hits.size(), why.c_str(), ms, kl.ioCalls, kl.ioFails);
            ProbePost(s);
            if (sc) {
                bool w = true; for (uint64_t h : hits) if (!kl.PhysWriteVerify(h, npat.data(), 24)) { w = false; break; }
                bool ch = memcmp(buf + 0x800, npat.data(), 24) == 0;
                for (uint64_t h : hits) kl.PhysWrite(h, pat.data(), 24);
                bool rs2 = memcmp(buf + 0x800, pat.data(), 24) == 0;
                swprintf(s, 300, L"write24 w=%d changed=%d restored=%d", w ? 1 : 0, ch ? 1 : 0, rs2 ? 1 : 0);
                ProbePost(s);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }
    {
        ProbePost(L"volume test begin");
        uint32_t vOrig = 0, vSpoof = 0; std::wstring vWhy;
        LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
        bool ok = kl.PatchVolumeSerial('C', vOrig, vSpoof, vWhy);
        QueryPerformanceCounter(&t1);
        double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)fq.QuadPart;
        wchar_t s[300]; swprintf(s, 300, L"volume C: ok=%d orig=%08X spoof=%08X why=%ls ms=%.0f", ok ? 1 : 0, vOrig, vSpoof, vWhy.c_str(), ms);
        ProbePost(s);
    }
    {
        ProbePost(L"restart test begin");
        LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
        bool rr = kl.RestartDriver();
        QueryPerformanceCounter(&t1);
        double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)fq.QuadPart;
        wchar_t s[200]; swprintf(s, 200, L"restart ok=%d err=%lu ms=%.0f msr=%llX", rr ? 1 : 0, (unsigned long)GetLastError(), ms, (unsigned long long)kl.ReadMsr(0xC0000082));
        ProbePost(s);
    }
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
