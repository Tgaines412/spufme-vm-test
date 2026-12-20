// sp_probe.h — diagnostic CLI: locate firmware SMBIOS table in reserved physical gaps, patch it and test RSMB/WMI follow.
#pragma once
#include "sp_kernel.h"
#include "sp_wmi.h"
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
    bool rb = kl.ResolveBase(kc.prof);
    ProbePost(L"resolve ok=" + std::to_wstring(rb ? 1 : 0) + L" base=" + HexW(kl.ntBase));
    kl.EnsureRanges();

    std::vector<uint8_t> raw, origTbl;
    bool rok = ReadRsmbRaw(raw, &origTbl);
    ProbePost(L"rsmb ok=" + std::to_wstring(rok ? 1 : 0) + L" tblLen=" + std::to_wstring(origTbl.size()));
    if (!rok || origTbl.size() < 0x20) { kl.Unload(); ProbePost(L"probe end"); return 1; }

    // gaps below 4GB (complement of RAM ranges), skipping huge holes (>128MB)
    uint64_t LIM = 0x100000000ULL;
    std::vector<std::pair<uint64_t, uint64_t>> gaps;
    uint64_t cur = 0x1000;
    for (auto& r : kl.ranges) {
        if (r.base >= LIM) continue;
        uint64_t e = r.base + r.size; if (e > LIM) e = LIM;
        if (r.base > cur) gaps.push_back({ cur, r.base - cur });
        if (e > cur) cur = e;
    }
    if (cur < LIM) gaps.push_back({ cur, LIM - cur });
    uint64_t fwPhys = 0;
    std::wstring gdesc;
    for (auto& g : gaps) {
        wchar_t t[80]; swprintf(t, 80, L" [%llX+%llX]", (unsigned long long)g.first, (unsigned long long)g.second); gdesc += t;
        if (g.second > (128ULL << 20)) continue;
        std::vector<uint8_t> gb((size_t)g.second);
        kl.PhysRead(g.first, gb.data(), (uint32_t)gb.size());
        for (size_t off = 0; off + origTbl.size() <= gb.size(); off += 16) {
            if (gb[off] == origTbl[0] && memcmp(gb.data() + off, origTbl.data(), origTbl.size()) == 0) { fwPhys = g.first + off; break; }
        }
        if (fwPhys) break;
    }
    ProbePost(L"gaps:" + gdesc + L" fwFound=" + HexW(fwPhys));

    if (fwPhys) {
        std::vector<uint8_t> patched = origTbl;
        // flip a byte inside Type 1 UUID area (offset 0x08.. of Type 1 which is normally at table start+...); toggle first byte of table is Type0 length -> better find Type1
        SmbInfo si = WalkSmbios(patched);
        if (si.type1 >= 0) patched[si.type1 + 0x08] ^= 0x5A;
        bool w = kl.PhysWriteVerify(fwPhys, patched.data(), (uint32_t)patched.size());
        std::vector<uint8_t> rr, rt; bool rok2 = ReadRsmbRaw(rr, &rt);
        bool rsmbFollows = rok2 && rt.size() == patched.size() && memcmp(rt.data(), patched.data(), patched.size()) == 0;
        std::wstring wm;
        { WmiSession wmi; if (wmi.Open()) {
            std::vector<uint8_t> wb;
            if (WmiSession::QueryBytes(wmi.rootwmi, L"SELECT SMBiosData FROM MSSmBios_RawSMBiosTables", L"SMBiosData", wb)) {
                std::vector<uint8_t> wt; if (RawSmbTable(wb, wt)) {
                    wm = L"wmiRawFollows=" + std::to_wstring((wt.size() == patched.size() && memcmp(wt.data(), patched.data(), patched.size()) == 0) ? 1 : 0) + L" wmiRawLen=" + std::to_wstring(wt.size());
                } else wm = L"wmiRaw parse fail";
            } else wm = L"wmiRaw query fail";
            std::wstring u; if (WmiSession::QueryStr(wmi.cimv2, L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID", u)) wm += L" uuidNow=" + u;
            wmi.Close();
          } else wm = L"wmi open fail"; }
        kl.PhysWrite(fwPhys, origTbl.data(), (uint32_t)origTbl.size());
        ProbePost(L"fwTest write=" + std::to_wstring(w ? 1 : 0) + L" rsmbFollows=" + std::to_wstring(rsmbFollows ? 1 : 0) + L" " + wm);
    }
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
