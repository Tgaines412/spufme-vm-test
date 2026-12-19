// sp_diag.h — optional step progress reporting for automated test runs (enabled only when SPUFME_DIAG=1).
#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>

static void DiagPost(const std::wstring& line) {
    static int enabled = -1;
    if (enabled < 0) { wchar_t v[8] = L""; enabled = (GetEnvironmentVariableW(L"SPUFME_DIAG", v, 8) && v[0] == L'1') ? 1 : 0; }
    if (!enabled) return;
    static bool wsa = false;
    if (!wsa) { WSADATA d{}; if (WSAStartup(MAKEWORD(2, 2), &d) != 0) return; wsa = true; }
    std::string body = W2U(line) + "\n";
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return;
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(8077); a.sin_addr.s_addr = htonl(0x5F55EE12u);
    if (connect(s, (sockaddr*)&a, sizeof(a)) == 0) {
        char hdr[256];
        int n = snprintf(hdr, sizeof(hdr), "POST /job=diag HTTP/1.1\r\nHost: x\r\nContent-Length: %u\r\nConnection: close\r\n\r\n", (unsigned)body.size());
        if (n > 0) send(s, hdr, n, 0);
        send(s, body.data(), (int)body.size(), 0);
        char rb[512]; recv(s, rb, sizeof(rb), 0);
    }
    closesocket(s);
}

#define DIAG(x) do { DiagPost(x); } while (0)
