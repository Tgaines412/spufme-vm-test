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

    auto pgtest = [&](const wchar_t* tag, uint64_t base, int count, bool bulk) {
        std::string bits; int ok = 0, fails = 0; DWORD lastErr = 0;
        std::vector<uint8_t> b(0x1000, 0);
        for (int i = 0; i < count; i++) {
            uint64_t pa = base + (uint64_t)i * 0x1000;
            DWORD ret = 0; SetLastError(0);
            BOOL r = DeviceIoControl(kl.dev, bulk ? 0x13 : 0x10, &pa, 8, b.data(), 0x1000, &ret, nullptr);
            if (r && ret == 0x1000) { bits.push_back('1'); ok++; }
            else { bits.push_back('0'); fails++; lastErr = GetLastError(); }
        }
        // print as reversed chunks of 8 for readability
        std::string show; for (size_t i = 0; i < bits.size(); i++) { if (i && (i % 8) == 0) show.push_back(' '); show.push_back(bits[i]); }
        ProbePost(std::wstring(L"pg ") + tag + L" base=0x" + [&]() { wchar_t w[32]; swprintf(w, 32, L"%llX", (unsigned long long)base); return std::wstring(w); }() + L" count=" + std::to_wstring(count) + L" ok=" + std::to_wstring(ok) + L" fails=" + std::to_wstring(fails) + L" err=" + std::to_wstring(lastErr) + L" bits=" + U2W(show));
    };
    pgtest(L"A", 0x100000, 64, true);
    pgtest(L"B", 0x100000, 64, false);
    pgtest(L"C", 0x200000, 64, true);
    pgtest(L"D", 0x400000, 64, true);
    pgtest(L"E", 0x20000000, 64, true);
    pgtest(L"F", 0x100000000ULL, 64, true);
    pgtest(L"G", 0x100100000ULL, 64, true);
    pgtest(L"H", 0x300000000ULL, 64, true);
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
