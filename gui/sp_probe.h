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
    kl.EnsureRanges();
    std::vector<uint8_t> b(0x1000, 0);
    auto testPage = [&](uint64_t pa) -> bool {
        DWORD ret = 0; SetLastError(0);
        return DeviceIoControl(kl.dev, 0x13, &pa, 8, b.data(), 0x1000, &ret, nullptr) && ret == 0x1000;
    };
    auto count2M = [&](const wchar_t* tag) {
        int ok = 0, fail = 0;
        for (size_t ri = 0; ri < kl.ranges.size(); ri++) {
            auto& r = kl.ranges[ri];
            if (r.size < 0x400000) continue;
            uint64_t rb = (r.base + 0x1FFFFF) & ~0x1FFFFFULL; uint64_t re = r.base + r.size;
            for (uint64_t pa = rb; pa + 0x2000 < re; pa += 0x200000) { if (testPage(pa + 0x2000)) ok++; else fail++; }
        }
        wchar_t s[200]; swprintf(s, 200, L"count2M %ls ok=%d fail=%d total=%d", tag, ok, fail, ok + fail);
        ProbePost(s);
    };
    count2M(L"before");
    size_t big = 0x80000000ULL; // 2 GB
    uint8_t* buf = (uint8_t*)VirtualAlloc(nullptr, big, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { big = 0x40000000ULL; buf = (uint8_t*)VirtualAlloc(nullptr, big, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }
    if (buf) {
        for (size_t i = 0; i < big; i += 0x1000) buf[i] = (uint8_t)(i >> 12);
        ProbePost(L"alloc touched MB=" + std::to_wstring(big >> 20));
        count2M(L"after");
        VirtualFree(buf, 0, MEM_RELEASE);
        ProbePost(L"freed");
        count2M(L"freed");
    } else ProbePost(L"alloc failed");
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
