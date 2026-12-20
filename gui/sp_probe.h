// sp_probe.h — diagnostic CLI: page-table page mappability + VA translation test via EPROCESS CR3.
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

static uint64_t PTranslate(KernelLayer& kl, uint64_t cr3, uint64_t va, std::wstring& why) {
    uint64_t table = cr3;
    for (int lvl = 0; lvl < 4; lvl++) {
        uint32_t idx = (uint32_t)((va >> (39 - lvl * 9)) & 0x1FF);
        uint64_t e = 0;
        if (!kl.PhysRead(table + idx * 8, &e, 8)) { why = L"readfail"; return 0; }
        if (!(e & 1)) { why = L"notpresent" + std::to_wstring(lvl); return 0; }
        if (lvl == 1 && (e & 0x80)) return (e & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
        if (lvl == 2 && (e & 0x80)) return (e & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
        table = e & 0x000FFFFFFFFFF000ULL;
    }
    return 0;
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
    uint64_t kbase = kl.ntBase;
    ProbePost(L"resolve ok=" + std::to_wstring(rb ? 1 : 0) + L" base=" + HexW(kbase));
    kl.EnsureRanges();

    // 1) firmware SMBIOS table via loaded-kernel PE variable
    {
        uint64_t fp = 0; std::wstring fw;
        bool ok = kl.FindKernelFirmwareTablePhys(kc.prof->rvaWmipPhys, fp, fw);
        ProbePost(L"fwvar ok=" + std::to_wstring(ok ? 1 : 0) + L" phys=" + HexW(fp) + L" why=" + fw);
        if (ok) {
            std::vector<uint8_t> rr, rt; bool rok = ReadRsmbRaw(rr, &rt);
            std::vector<uint8_t> tbl(rt.size() ? rt.size() : 0x800);
            kl.PhysRead(fp, tbl.data(), (uint32_t)tbl.size());
            ProbePost(L"fwvar table type1=" + std::to_wstring(WalkSmbios(tbl).type1) + L" sameAsRsmb=" + std::to_wstring((rok && rt.size() == tbl.size() && memcmp(rt.data(), tbl.data(), rt.size()) == 0) ? 1 : 0));
        }
    }
    // 2) EPROCESS scan for System -> CR3 page mappability + VA translation
    int cands = 0, named = 0, sysFound = 0;
    uint64_t sysCr3 = 0; std::string sysName;
    kl.ForEachUsedRegion(0x700, [&](uint64_t blockPos, uint64_t blockLen, const uint8_t* data, uint32_t rd) {
        if (sysFound) return;
        if (rd < 0x700) return;
        for (uint64_t off = 0; off < blockLen && off + 0x700 <= rd; off++) {
            if (data[off] != 'P' || data[off + 1] != 'r' || data[off + 2] != 'o' || data[off + 3] != 'c') continue;
            cands++;
            const uint8_t* w = data + off + 0x10;   // EPROCESS base assumed at tag+0x10
            char nm[16] = {}; memcpy(nm, w + 0x5A8, 15);
            bool printable = true; for (int k = 0; k < 15 && nm[k]; k++) if ((unsigned char)nm[k] < 0x20 || (unsigned char)nm[k] > 0x7E) { printable = false; break; }
            if (!printable) continue;
            named++;
            if (strncmp(nm, "System", 6) == 0) {
                uint64_t cr3 = 0; memcpy(&cr3, w + 0x28, 8); cr3 &= 0x000FFFFFFFFFF000ULL;
                if (cr3) { sysFound = 1; sysCr3 = cr3; sysName = nm; return; }
            }
        }
    });
    ProbePost(L"eproc cands=" + std::to_wstring(cands) + L" named=" + std::to_wstring(named) + L" sysFound=" + std::to_wstring(sysFound) + L" cr3=" + HexW(sysCr3));
    if (sysCr3) {
        std::vector<uint8_t> pg(0x1000, 0);
        DWORD ret = 0; SetLastError(0);
        BOOL ok13 = DeviceIoControl(kl.dev, 0x13, &sysCr3, 8, pg.data(), 0x1000, &ret, nullptr);
        DWORD e13 = ok13 ? 0 : GetLastError();
        uint64_t e0 = 0; memcpy(&e0, pg.data(), 8);
        DWORD ret10 = 0; SetLastError(0); std::vector<uint8_t> pg10(0x1000, 0);
        BOOL ok10 = DeviceIoControl(kl.dev, 0x10, &sysCr3, 8, pg10.data(), 0x1000, &ret10, nullptr);
        DWORD e10 = ok10 ? 0 : GetLastError();
        uint64_t e0b = 0; memcpy(&e0b, pg10.data(), 8);
        ProbePost(L"cr3page 13ok=" + std::to_wstring(ok13 ? 1 : 0) + L" e13=" + std::to_wstring(e13) + L" e0=" + HexW(e0) + L" 10ok=" + std::to_wstring(ok10 ? 1 : 0) + L" e10=" + std::to_wstring(e10) + L" e0b=" + HexW(e0b));
        std::wstring w2;
        uint64_t kpa = PTranslate(kl, sysCr3, kbase, w2);
        uint16_t mz = 0; kl.PhysRead(kpa, &mz, 2);
        uint64_t vpa = PTranslate(kl, sysCr3, kbase + kc.prof->rvaWmipPhys, w2);
        uint64_t var = 0; kl.PhysRead(vpa, &var, 8);
        ProbePost(L"translate kpa=" + HexW(kpa) + L" mz=" + HexW(mz) + L" wmipVar=" + HexW(var) + L" why=" + w2);
    }
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
