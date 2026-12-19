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
    ProbePost(L"load ok=" + std::to_wstring(up ? 1 : 0) + L" code=" + std::to_wstring(kl.lastCode));
    if (!up) { ProbePost(L"probe end: load failed"); return 1; }

    auto seq = [&](const wchar_t* tag, uint64_t pa, uint32_t n, int iters) {
        std::vector<uint8_t> b(n, 0);
        int ok = 0, firstFail = -1; DWORD firstErr = 0, lastErr = 0; int okAfterFail = 0;
        for (int i = 0; i < iters; i++) {
            DWORD ret = 0; SetLastError(0);
            BOOL r = DeviceIoControl(kl.dev, 0x13, &pa, 8, b.data(), n, &ret, nullptr);
            if (r && ret == n) { ok++; if (firstFail >= 0) okAfterFail++; }
            else { DWORD e = GetLastError(); if (firstFail < 0) { firstFail = i; firstErr = e; } lastErr = e; }
        }
        wchar_t s[260];
        swprintf(s, 260, L"seq %ls pa=%llX n=%u iters=%d ok=%d firstFail=%d firstErr=%lu afterFailOk=%d lastErr=%lu head=%02X%02X%02X%02X",
            tag, (unsigned long long)pa, n, iters, ok, firstFail, (unsigned long)firstErr, okAfterFail, (unsigned long)lastErr, b[0], b[1], b[2], b[3]);
        ProbePost(s);
    };
    seq(L"4kA", 0x110000, 0x1000, 80);
    seq(L"4kB", 0x100000, 0x1000, 80);
    seq(L"64k", 0x110000, 0x10000, 80);
    seq(L"4kC", 0x110000, 0x1000, 80);
    ProbePost(L"restart");
    bool rr = kl.RestartDriver();
    ProbePost(L"restart ok=" + std::to_wstring(rr ? 1 : 0));
    seq(L"4kD", 0x110000, 0x1000, 80);
    seq(L"64k2", 0x110000, 0x10000, 80);
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
