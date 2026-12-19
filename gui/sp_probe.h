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
    for (size_t ri = 0; ri < kl.ranges.size(); ri++) {
        auto& r = kl.ranges[ri];
        uint64_t rb = (r.base + 0x1FFFFF) & ~0x1FFFFFULL; // first 2MB-aligned boundary inside the range
        uint64_t re = r.base + r.size;
        int ok = 0, fail = 0, total = 0;
        std::string bits;
        for (uint64_t pa = rb; pa + 0x2000 < re; pa += 0x200000) {
            bool o = testPage(pa + 0x2000);
            if (o) ok++; else fail++;
            total++;
            if (total <= 64) bits.push_back(o ? '1' : '0');
        }
        std::string show; for (size_t i = 0; i < bits.size(); i++) { if (i && (i % 8) == 0) show.push_back(' '); show.push_back(bits[i]); }
        wchar_t s[400]; swprintf(s, 400, L"reg2M[%u] base=%llX sizeMB=%llu regions=%d ok=%d fail=%d bits64=%hs", (unsigned)ri, (unsigned long long)r.base, (unsigned long long)(r.size >> 20), total, ok, fail, show.c_str());
        ProbePost(s);
    }
    // inner test: 512 pages of one OK region and one mostly-OK region
    auto inner = [&](const wchar_t* tag, uint64_t base) {
        int ok = 0; std::string zeros;
        for (int i = 0; i < 512; i++) {
            bool o = testPage(base + (uint64_t)i * 0x1000);
            if (o) ok++; else { if (zeros.size() < 200) { char t[16]; snprintf(t, 16, "%d,", i); zeros += t; } }
        }
        ProbePost(std::wstring(L"inner ") + tag + L" base=0x100000000+ ok=" + std::to_wstring(ok) + L"/512 failpages=" + U2W(zeros));
    };
    inner(L"A", 0x100000000ULL);
    inner(L"B", 0x100200000ULL);
    inner(L"C", 0x100400000ULL);
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
