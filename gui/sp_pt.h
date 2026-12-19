// sp_pt.h — storage pass-through (SCSI / ATA / NVMe) IDENTIFY layer: inline detours in storport.
#pragma once
#include "sp_common.h"
#include "sp_hook.h"

struct PtScsiHdr {
    USHORT Length; UCHAR ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    ULONG DataTransferLength, TimeOutValue; ULONG_PTR DataBufferOffset; ULONG SenseInfoOffset; UCHAR Cdb[16];
};
static DWORD g_ptLastErr = 0; static int g_ptScsiStatus = -1; static DWORD g_ptRet = 0; static DWORD g_ptHdrSize = 0; static int g_ptOpened = 0;
// Sends a SCSI INQUIRY (non-direct IOCTL_SCSI_PASS_THROUGH) to the given physical drive. Returns bytes read.
static bool PtScsiInquiry(int drive, bool evpd, uint8_t page, uint8_t* out, int outCap, int& got, const uint8_t* customCdb = nullptr, int cdbLen = 0) {
    got = 0; g_ptLastErr = 0; g_ptScsiStatus = -1; g_ptRet = 0; g_ptHdrSize = sizeof(PtScsiHdr); g_ptOpened = 0;
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", drive);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { g_ptLastErr = GetLastError(); return false; }
    g_ptOpened = 1;
    struct Buf { PtScsiHdr h; uint8_t sense[32]; uint8_t data[512]; } b{};
    int want = outCap > 252 ? 252 : outCap;
    b.h.Length = sizeof(PtScsiHdr); b.h.CdbLength = 6; b.h.SenseInfoLength = 32; b.h.DataIn = 1;
    b.h.DataTransferLength = want; b.h.TimeOutValue = 10;
    b.h.DataBufferOffset = (ULONG_PTR)((uint8_t*)&b.data - (uint8_t*)&b);
    b.h.SenseInfoOffset = (ULONG)((uint8_t*)&b.sense - (uint8_t*)&b);
    b.h.Cdb[0] = 0x12; if (customCdb) { for (int i = 0; i < cdbLen && i < 16; i++) b.h.Cdb[i] = customCdb[i]; }
    else { b.h.Cdb[1] = evpd ? 1 : 0; b.h.Cdb[2] = page; b.h.Cdb[4] = (UCHAR)(want & 0xFF); }
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, 0x0004D004, &b, sizeof(b), &b, sizeof(b), &ret, nullptr);
    g_ptLastErr = ok ? 0 : GetLastError(); g_ptScsiStatus = b.h.ScsiStatus; g_ptRet = ret;
    CloseHandle(h);
    if (!ok || b.h.ScsiStatus != 0) return false;
    int n = (int)b.h.DataTransferLength; if (n > want) n = want; if (n > outCap) n = outCap;
    if (n <= 0) return false;
    memcpy(out, b.data, n); got = n; return true;
}

struct PtScsiDirect {
    USHORT Length; UCHAR ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    ULONG DataTransferLength, TimeOutValue; PVOID DataBuffer; ULONG SenseInfoOffset; UCHAR Cdb[16];
};
// Sends a SCSI INQUIRY with IOCTL_SCSI_PASS_THROUGH_DIRECT (0x4D014) -> storport RaUnitScsiPassThroughIoctl.
static bool PtScsiInquiryDirect(int drive, bool evpd, uint8_t page, uint8_t* out, int outCap, int& got) {
    got = 0;
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", drive);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    struct Buf { PtScsiDirect h; uint8_t sense[32]; } b{};
    uint8_t data[512] = {};
    int want = outCap > 252 ? 252 : outCap;
    b.h.Length = sizeof(PtScsiDirect); b.h.CdbLength = 6; b.h.SenseInfoLength = 32; b.h.DataIn = 1;
    b.h.DataTransferLength = want; b.h.TimeOutValue = 10; b.h.DataBuffer = data;
    b.h.SenseInfoOffset = sizeof(PtScsiDirect);
    b.h.Cdb[0] = 0x12; b.h.Cdb[1] = evpd ? 1 : 0; b.h.Cdb[2] = page; b.h.Cdb[4] = (UCHAR)(want & 0xFF);
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, 0x0004D014, &b, sizeof(b), &b, sizeof(b), &ret, nullptr);
    CloseHandle(h);
    if (!ok || b.h.ScsiStatus != 0) return false;
    int n = (int)b.h.DataTransferLength; if (n > want) n = want; if (n > outCap) n = outCap;
    if (n <= 0) return false;
    memcpy(out, data, n); got = n; return true;
}

// Diagnostic: kernel profile check (also warms the PDB resolver cache for later invocations).
static int RunKCheckCli() {
    KernelCompat kc = CheckKernelCompat();
    std::wstring o = L"KCHECK ok=" + std::to_wstring(kc.ok ? 1 : 0) + L" diskOk=" + std::to_wstring(kc.diskOk ? 1 : 0) +
        L" nt=" + kc.ntVer + L" mss=" + kc.mssVer + L" storport=" + kc.storportVer + L" classpnp=" + kc.classpnpVer;
    if (kc.prof) {
        wchar_t b[400]; swprintf(b, 400, L" rvas={ata=0x%llX ataM=0x%llX scsi=0x%llX scsiM=0x%llX scsiCl=0x%llX nvmeU=0x%llX nvmeA=0x%llX}",
            (unsigned long long)kc.prof->rvaSpAtaPt, (unsigned long long)kc.prof->rvaSpAtaMarshal, (unsigned long long)kc.prof->rvaSpScsiPt,
            (unsigned long long)kc.prof->rvaSpScsiMarshal, (unsigned long long)kc.prof->rvaSpScsiMarshalCl,
            (unsigned long long)kc.prof->rvaSpNvmeUnitComp, (unsigned long long)kc.prof->rvaSpNvmeAdpComp);
        o += b;
    }
    std::string s = W2U(o + L"\r\n"); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
    return kc.ok ? 0 : 1;
}

// Diagnostic: installs the SCSI/ATA/NVMe hooks with the shared blob, verifies INQUIRY VPD 0x80 is rewritten, then unhooks.
static int RunHookTestCli() {
    std::wstring o;
    auto emit = [&]() { if (g_hookDbg) WriteThroughFile(L"C:\\Windows\\Temp\\spufme_hooktest.txt", W2U(o + L"\r\n"), false); std::string s = W2U(o + L"\r\n"); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0; if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr); };
    auto pageText = [](const uint8_t* d, int n) { std::wstring s; for (int i = 4; i < 4 + n && i < 28; i++) { wchar_t c = (wchar_t)d[i]; s += (c >= 32 && c < 127) ? c : L'.'; } return s; };
    auto dbg = [](const std::wstring& t) { WriteThroughFile(L"C:\\Windows\\Temp\\spufme_hooktest.txt", W2U(t + L"\r\n"), false); Sleep(900); };
    WriteThroughFile(L"C:\\Windows\\Temp\\spufme_hooktest.txt", "start\r\n", true);
    uint8_t inq0[512] = {}; int got0 = 0;
    bool inqOk0 = PtScsiInquiry(0, true, 0x80, inq0, 512, got0);
    uint8_t std0[512] = {}; int gotStd0 = 0; bool stdOk0 = PtScsiInquiry(0, false, 0, std0, 512, gotStd0);
    uint8_t dstd0[512] = {}; int dgot0 = 0; bool dstdOk0 = PtScsiInquiryDirect(0, false, 0, dstd0, 512, dgot0);
    { std::wstring l = L"HOOKTEST before inquiry_vpd80=" + std::to_wstring(inqOk0 ? 1 : 0) + L" len=" + std::to_wstring(got0) + L" page='" + pageText(inq0, got0 > 4 ? got0 - 4 : 0) + L"' std=" + std::to_wstring(stdOk0 ? 1 : 0) + L" stdlen=" + std::to_wstring(gotStd0) + L" err=" + std::to_wstring(g_ptLastErr) + L" scsi=" + std::to_wstring(g_ptScsiStatus); o += l + L"\n"; dbg(l); }

    dbg(L"loading kernel layer...");
    KernelCompat kc = CheckKernelCompat(); KernelLayer kl; bool up = kc.ok && kl.Load();
    if (!up) { dbg(L"load_failed ok=" + std::to_wstring(kc.ok ? 1 : 0) + L" code=" + std::to_wstring(kl.lastCode)); o += L"HOOKTEST load_failed"; emit(); return 1; }
    dbg(L"loaded; resolving base...");
    bool resolved = kl.ResolveBase(kc.prof);
    dbg(L"base resolved=" + std::to_wstring(resolved ? 1 : 0) + L"; walking modules...");
    std::vector<ModInfo> mods = resolved ? WalkModules(kl.dev, kl.ntBase, kc.prof->rvaPsLoadedModuleList) : std::vector<ModInfo>{};
    dbg(L"modules=" + std::to_wstring(mods.size()));
    ModInfo sp, cp; for (auto& m : mods) { if (_wcsicmp(m.name.c_str(), L"storport.sys") == 0) sp = m; if (_wcsicmp(m.name.c_str(), L"classpnp.sys") == 0) cp = m; }
    o += L"HOOKTEST kernel=" + std::to_wstring(resolved ? 1 : 0) + L" storport=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)sp.base); return std::wstring(b); }() + L" classpnp=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)cp.base); return std::wstring(b); }() + L" rvas={ata=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)kc.prof->rvaSpAtaPt); return std::wstring(b); }() + L",cl=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)kc.prof->rvaSpScsiMarshalCl); return std::wstring(b); }() + L",ex=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)kc.prof->rvaSpScsiMarshal); return std::wstring(b); }() + L"}\n";
    if (!resolved || !sp.base || !kc.prof->rvaSpScsiMarshalCl) { kl.Unload(); o += L"HOOKTEST skipped (no kernel/rva)"; emit(); return 0; }

    g_hookDbg = true;
    dbg(L"allocating ctx...");
    uint64_t ctxBase = 0; bool allocOk = KAllocContig(kl.dev, 0x2000, ctxBase);
    dbg(L"alloc=" + std::to_wstring(allocOk ? 1 : 0) + L" va=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)ctxBase); return std::wstring(b); }());
    std::vector<uint8_t> cbuf(0x2000, 0); HookCtxBlob proto{}; proto.magic = kHookCtxMagic; proto.slotCount = 1;
    static const char* kSerial = "SPFHMZ0123456789ABCD"; static const char* kFw = "FW1.22A"; static const char* kModel = "SPUFME VIRTUAL NVME CONTROLLER 1.0";
    memcpy(proto.slots[0].serial, kSerial, 20); memcpy(proto.slots[0].fw, kFw, 8); memcpy(proto.slots[0].model, kModel, 40);
    struct Plan { const wchar_t* mod; uint64_t rva; int kind; uint32_t ctxOff; bool pre; const char* name; };
    Plan plans[] = {
        { L"classpnp.sys", kc.prof->rvaCpScsiPt, HK_SCSI_CP, 0x0000, false, "scsi_cp" },
        { L"storport.sys", kc.prof->rvaSpScsiMarshalCl, HK_SCSI, 0x0400, false, "scsi_cl" },
        { L"storport.sys", kc.prof->rvaSpScsiMarshal, HK_SCSI_EX, 0x0800, false, "scsi_ex" },
        { L"storport.sys", kc.prof->rvaSpAtaPt, HK_ATA, 0x0C00, false, "ata" },
        { L"storport.sys", kc.prof->rvaSpNvmeUnitComp, HK_NVME, 0x1000, true, "nvme_unit" },
        { L"storport.sys", kc.prof->rvaSpNvmeAdpComp, HK_NVME, 0x1400, true, "nvme_adp" },
    };
    int nPlans = 6; { wchar_t ev[24] = L""; if (GetEnvironmentVariableW(L"SPUFME_HOOKTEST", ev, 24)) { if (_wcsicmp(ev, L"cp") == 0 || _wcsicmp(ev, L"cl") == 0) nPlans = 1; else if (_wcsicmp(ev, L"scsi") == 0) nPlans = 3; else if (_wcsicmp(ev, L"ata") == 0) nPlans = 4; else if (_wcsicmp(ev, L"nvme") == 0) nPlans = 6; } }
    o += L"HOOKTEST mode_plans=" + std::to_wstring(nPlans) + L"\n";
    for (auto& pl : plans) { HookCtxBlob c = proto; c.kind = (uint32_t)pl.kind; memcpy(cbuf.data() + pl.ctxOff, &c, sizeof(c)); }
    bool ctxOk = allocOk && KWrite(kl.dev, ctxBase, cbuf.data(), (uint32_t)cbuf.size());
    dbg(L"ctx written=" + std::to_wstring(ctxOk ? 1 : 0));
    dbg(L"kernel resolved; alloc/ctx done; area init...");
    std::wstring why; bool areaOk = ctxOk && HookAreaInit(kl.dev, mods, why);
    dbg(L"area ok=" + std::to_wstring(areaOk ? 1 : 0) + L" why=" + why + L" cave=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)g_hookArea.va); return std::wstring(b); }());
    o += L"HOOKTEST alloc=" + std::to_wstring(allocOk ? 1 : 0) + L" ctx=" + std::to_wstring(ctxOk ? 1 : 0) + L" area=" + std::to_wstring(areaOk ? 1 : 0) + L" cave_mod=" + g_hookArea.module + L" cave_va=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)g_hookArea.va); return std::wstring(b); }() + L" cave_total=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%X", g_hookArea.total); return std::wstring(b); }() + L" blob=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%X", (unsigned)sizeof(kHookBlob)); return std::wstring(b); }() + L" why=" + why + L"\n";
    HookInst hooks[6]; bool inst[6] = { false, false, false, false, false, false };
    if (areaOk) {
        for (int i = 0; i < nPlans; i++) {
            auto& pl = plans[i]; uint64_t base = (_wcsicmp(pl.mod, L"storport.sys") == 0) ? sp.base : cp.base;
            if (!pl.rva) { why = L"rva 0"; continue; }
            std::wstring w;
            inst[i] = pl.pre ? InstallPreHook(kl.dev, pl.mod, base, 0, pl.rva, pl.kind, ctxBase + pl.ctxOff, hooks[i], w)
                             : InstallPostHook(kl.dev, pl.mod, base, 0, pl.rva, pl.kind, ctxBase + pl.ctxOff, hooks[i], w);
            o += L"  hook " + std::wstring(U2W(pl.name)) + L": " + std::to_wstring(inst[i] ? 1 : 0) + L" why=" + w + L"\n";
            dbg(L"hook " + std::wstring(U2W(pl.name)) + L" ok=" + std::to_wstring(inst[i] ? 1 : 0) + L" why=" + w);
        }
        dbg(L"issuing SCSI INQUIRY VPD 0x80...");
        uint8_t inq1[512] = {}; int got1 = 0; bool inqOk1 = PtScsiInquiry(0, true, 0x80, inq1, 512, got1);
        dbg(L"INQUIRY returned ok=" + std::to_wstring(inqOk1 ? 1 : 0) + L" len=" + std::to_wstring(got1));
        uint8_t std1[512] = {}; int gotStd1 = 0; bool stdOk1 = PtScsiInquiry(0, false, 0, std1, 512, gotStd1);
        uint8_t dstd1[512] = {}; int dgot1 = 0; bool dstdOk1 = PtScsiInquiryDirect(0, false, 0, dstd1, 512, dgot1);
        dbg(L"direct STD returned ok=" + std::to_wstring(dstdOk1 ? 1 : 0) + L" len=" + std::to_wstring(dgot1));
        bool vpdSpoofed = !inqOk1 || (got1 >= 24 && memcmp(inq1 + 4, kSerial, 20) == 0);
        bool stdSpoofed = stdOk1 && gotStd1 >= 36 && memcmp(std1 + 8, "SPUFME  ", 8) == 0;
        bool dstdSpoofed = dstdOk1 && dgot1 >= 36 && memcmp(dstd1 + 8, "SPUFME  ", 8) == 0 && memcmp(dstd1 + 16, kModel, 16) == 0;
        HookCtxBlob c1{}; KRead(kl.dev, ctxBase + 0x0000, &c1, sizeof(c1));
        HookCtxBlob csc{}; KRead(kl.dev, ctxBase + 0x0400, &csc, sizeof(csc));
        HookCtxBlob cex{}; KRead(kl.dev, ctxBase + 0x0800, &cex, sizeof(cex));
        std::wstring s1; for (int i = 8; i < 36 && i < dgot1; i++) { wchar_t c = (wchar_t)dstd1[i]; s1 += (c >= 32 && c < 127) ? c : L'.'; }
        o += L"HOOKTEST after class_vpd_ok=" + std::to_wstring(inqOk1 ? 1 : 0) + L" class_std_spoof=" + std::to_wstring(stdSpoofed ? 1 : 0) + L" direct_std_ok=" + std::to_wstring(dstdOk1 ? 1 : 0) + L" direct_std_spoof=" + std::to_wstring(dstdSpoofed ? 1 : 0) + L" direct_text='" + s1 + L"' cp_calls=" + std::to_wstring(c1.calls) + L" cp_patched=" + std::to_wstring(c1.patched) + L" sc_calls=" + std::to_wstring(csc.calls) + L" sc_patched=" + std::to_wstring(csc.patched) + L" ex_calls=" + std::to_wstring(cex.calls) + L"\n";
        bool allRem = true; for (int i = 0; i < nPlans; i++) if (inst[i]) allRem = RemovePostHook(kl.dev, hooks[i]) && allRem;
        bool areaRestored = HookAreaRestore(kl.dev);
        uint8_t inq2[512] = {}; int got2 = 0; bool inqOk2 = PtScsiInquiry(0, true, 0x80, inq2, 512, got2);
        uint8_t std2[512] = {}; int gotStd2 = 0; bool stdOk2 = PtScsiInquiry(0, false, 0, std2, 512, gotStd2);
        uint8_t dstd2[512] = {}; int dgot2 = 0; bool dstdOk2 = PtScsiInquiryDirect(0, false, 0, dstd2, 512, dgot2);
        bool back = (inqOk2 == inqOk0) && (stdOk2 == stdOk0) && stdOk2 && gotStd2 == gotStd0 && memcmp(std2, std0, gotStd0) == 0 && (!inqOk0 || (got2 == got0 && memcmp(inq2, inq0, got0) == 0))
                    && (dstdOk2 == dstdOk0) && (!dstdOk0 || (dgot2 == dgot0 && memcmp(dstd2, dstd0, dgot0) == 0));
        o += L"HOOKTEST removed=" + std::to_wstring(allRem ? 1 : 0) + L" area_restored=" + std::to_wstring(areaRestored ? 1 : 0) + L" inquiry_restored=" + std::to_wstring(back ? 1 : 0) + L" calls=" + std::to_wstring(c1.calls + csc.calls + cex.calls) + L"\n";
        o += L"HOOKTEST RESULT " + std::wstring(((dstdSpoofed || stdSpoofed) && back && allRem && areaRestored) ? L"PASS" : L"FAIL") + L"\n";
    } else {
        o += L"HOOKTEST RESULT FAIL (area init)\n";
    }
    if (ctxOk) KFreeContig(kl.dev, ctxBase);
    kl.Unload(); emit(); return 0;
}
