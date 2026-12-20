// sp_probe.h — diagnostic CLI: fast kernel PML4 page finder + VA translation test.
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
    uint32_t idx = (uint32_t)((va >> 12) & 0x1FF); uint64_t e = 0;
    if (!kl.PhysRead(table + idx * 8, &e, 8) || !(e & 1)) { why = L"leaf"; return 0; }
    return (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFF);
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
    uint64_t kbIdx = (kbase >> 39) & 0x1FF;
    int tried = 0, found = 0; uint64_t foundCr3 = 0, wmipVal = 0, slab = 0, modHead = 0;
    LARGE_INTEGER fq, t0, t1; QueryPerformanceFrequency(&fq); QueryPerformanceCounter(&t0);
    kl.ForEachUsedRegion(0, [&](uint64_t blockPos, uint64_t blockLen, const uint8_t* data, uint32_t rd) {
        if (found) return;
        for (uint32_t p = 0; p + 0x1000 <= rd; p += 0x1000) {
            const uint64_t* ent = (const uint64_t*)(data + p);
            uint64_t e = ent[kbIdx];
            if (!(e & 1) || (e & 0x80)) continue;
            uint64_t nxt = e & 0x000FFFFFFFFFF000ULL;
            if ((nxt & 0xFFF) || nxt >= 0x8000000000ULL) continue;
            bool userHalfZero = true;
            for (int i = 0; i < 256; i++) if (ent[i]) { userHalfZero = false; break; }
            if (!userHalfZero) continue;
            int present = 0; for (int i = 256; i < 512; i++) if (ent[i] & 1) present++;
            if (present < 16) continue;
            tried++;
            uint64_t cr3 = blockPos + p;
            std::wstring w;
            uint64_t kpa = PTranslate(kl, cr3, kbase, w);
            uint16_t mz = 0; kl.PhysRead(kpa, &mz, 2);
            if (mz != 0x5A4D) continue;
            uint64_t vpa = PTranslate(kl, cr3, kbase + kc.prof->rvaWmipPhys, w);
            uint64_t var = 0; kl.PhysRead(vpa, &var, 8);
            uint64_t lpa = PTranslate(kl, cr3, kbase + kc.prof->rvaWmipLen, w);
            uint32_t len = 0; kl.PhysRead(lpa, &len, 4);
            uint64_t mpa = PTranslate(kl, cr3, kbase + kc.prof->rvaPsLoadedModuleList, w);
            uint64_t flink = 0; kl.PhysRead(mpa, &flink, 8);
            if (var && var < 0x8000000000ULL && len >= 0x30 && len <= 0x10000) { found = 1; foundCr3 = cr3; wmipVal = var; slab = len; modHead = flink; return; }
        }
    });
    QueryPerformanceCounter(&t1);
    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)fq.QuadPart;
    ProbePost(L"pml4 tried=" + std::to_wstring(tried) + L" found=" + std::to_wstring(found) + L" cr3=" + HexW(foundCr3) + L" wmipVar=" + HexW(wmipVal) + L" len=" + std::to_wstring(slab) + L" modHead=" + HexW(modHead) + L" ms=" + std::to_wstring((long long)ms));
    if (found) {
        std::vector<uint8_t> pg(0x1000, 0);
        DWORD ret = 0; SetLastError(0);
        BOOL ok = DeviceIoControl(kl.dev, 0x13, &foundCr3, 8, pg.data(), 0x1000, &ret, nullptr);
        ProbePost(L"cr3page read ok=" + std::to_wstring(ok ? 1 : 0) + L" err=" + std::to_wstring(GetLastError()) + L" e0=" + HexW(*(uint64_t*)pg.data()));
        std::vector<uint8_t> tbl(slab);
        kl.PhysRead(wmipVal, tbl.data(), (uint32_t)slab);
        std::vector<uint8_t> rr, rt; bool rok = ReadRsmbRaw(rr, &rt);
        ProbePost(L"fwtable type1=" + std::to_wstring(WalkSmbios(tbl).type1) + L" sameAsRsmb=" + std::to_wstring((rok && rt.size() == tbl.size() && memcmp(rt.data(), tbl.data(), tbl.size()) == 0) ? 1 : 0));
        // test writing the firmware table + check RSMB follows
        if (rok && rt.size() == tbl.size()) {
            std::vector<uint8_t> mod = tbl;
            if (mod.size() > 0x30) { mod[0x08] ^= 0xFF; }
            bool w = kl.PhysWriteVerify(wmipVal, mod.data(), (uint32_t)mod.size());
            std::vector<uint8_t> rr2, rt2; bool rok2 = ReadRsmbRaw(rr2, &rt2);
            bool same = rok2 && rt2.size() == mod.size() && memcmp(rt2.data(), mod.data(), mod.size()) == 0;
            kl.PhysWrite(wmipVal, tbl.data(), (uint32_t)tbl.size());
            ProbePost(L"fwtable write=" + std::to_wstring(w ? 1 : 0) + L" rsmbFollows=" + std::to_wstring(same ? 1 : 0));
        }
    }
    kl.Unload();
    ProbePost(L"probe end ok");
    return 0;
}
