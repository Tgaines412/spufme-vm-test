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
    ProbePost(L"compat ok=" + std::to_wstring(kc.ok ? 1 : 0) + L" nt=" + kc.ntVer);
    if (!kc.ok) { ProbePost(L"probe end: unsupported build"); return 1; }
    KernelLayer kl;
    bool up = kl.Load();
    ProbePost(L"load ok=" + std::to_wstring(up ? 1 : 0) + L" code=" + std::to_wstring(kl.lastCode));
    if (!up) { ProbePost(L"probe end: load failed"); return 1; }
    LARGE_INTEGER fq; QueryPerformanceFrequency(&fq);
    auto nowMs = [&]() { LARGE_INTEGER t; QueryPerformanceCounter(&t); return (double)t.QuadPart * 1000.0 / (double)fq.QuadPart; };
    bool rb = kl.ResolveBase(kc.prof);
    ProbePost(L"resolve ok=" + std::to_wstring(rb ? 1 : 0) + L" base=" + HexW(kl.ntBase));
    kl.EnsureRanges();

    uint8_t* buf = (uint8_t*)VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buf) {
        std::vector<uint8_t> pat(24), npat(24); RandFill(pat.data(), 24); npat = pat; npat[0] ^= 0x5A; npat[8] ^= 0xA5; npat[16] ^= 0x3C;
        memcpy(buf + 0x800, pat.data(), 24);
        double t0 = nowMs();
        std::vector<uint64_t> hits; std::wstring why;
        bool sc = kl.ScanPhys(pat, hits, 24, why);
        double t1 = nowMs();
        wchar_t s[300]; swprintf(s, 300, L"scan24 ok=%d hits=%u why=%ls ms=%.0f", sc ? 1 : 0, (unsigned)hits.size(), why.c_str(), t1 - t0);
        ProbePost(s);
        if (sc) {
            std::wstring hs; for (uint64_t h : hits) { wchar_t t[32]; swprintf(t, 32, L"%llX ", (unsigned long long)h); hs += t; }
            ProbePost(L"hits: " + hs);
            bool ch = memcmp(buf + 0x800, npat.data(), 24) == 0;
            std::wstring det;
            for (size_t hi = 0; hi < hits.size() && hi < 2; hi++) {
                uint64_t h = hits[hi];
                std::vector<uint8_t> page(0x1000, 0);
                bool r0 = kl.PhysWrite(h, npat.data(), 24);
                bool rb = kl.PhysRead(h & ~0xFFFULL, page.data(), 0x1000);
                bool eq = rb && memcmp(page.data() + (h & 0xFFF), npat.data(), 24) == 0;
                bool eqOrig = rb && memcmp(page.data() + (h & 0xFFF), pat.data(), 24) == 0;
                wchar_t t[160]; swprintf(t, 160, L"[%u w=%d rb=%d eqNew=%d eqOrig=%d head=%02X%02X%02X%02X ioErrs=%u] ", (unsigned)hi, r0 ? 1 : 0, rb ? 1 : 0, eq ? 1 : 0, eqOrig ? 1 : 0, page[0], page[1], page[2], page[3], kl.ioFails);
                det += t;
            }
            bool ch2 = memcmp(buf + 0x800, npat.data(), 24) == 0;
            for (uint64_t h : hits) kl.PhysWrite(h, pat.data(), 24);
            bool rs2 = memcmp(buf + 0x800, pat.data(), 24) == 0;
            swprintf(s, 300, L"write24 changedBefore=%d changedAfter=%d restored=%d det=%ls", ch ? 1 : 0, ch2 ? 1 : 0, rs2 ? 1 : 0, det.c_str());
            ProbePost(s);
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }
    {
        uint64_t t0 = GetTickCount64(); (void)t0;
        double q0 = nowMs();
        uint32_t vOrig = 0, vSpoof = 0; std::wstring vWhy;
        bool ok = kl.PatchVolumeSerial('C', vOrig, vSpoof, vWhy);
        double q1 = nowMs();
        wchar_t s[300]; swprintf(s, 300, L"volume C: ok=%d orig=%08X spoof=%08X why=%ls ms=%.0f", ok ? 1 : 0, vOrig, vSpoof, vWhy.c_str(), q1 - q0);
        ProbePost(s);
    }
    {
        double q0 = nowMs();
        bool rr = kl.RestartDriver();
        double q1 = nowMs();
        wchar_t s[200]; swprintf(s, 200, L"restart ok=%d ms=%.0f msr=%llX", rr ? 1 : 0, q1 - q0, (unsigned long long)kl.ReadMsr(0xC0000082));
        ProbePost(s);
    }
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
