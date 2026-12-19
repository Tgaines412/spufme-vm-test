// sp_pt.h — storage pass-through (SCSI / ATA / NVMe) IDENTIFY layer: inline detours in storport.
#pragma once
#include "sp_common.h"
#include "sp_hook.h"

struct PtScsiHdr {
    USHORT Length; UCHAR ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    ULONG DataTransferLength, TimeOutValue, ReservedAsUlong; ULONG_PTR DataBufferOffset; ULONG SenseInfoOffset; UCHAR Cdb[16];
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
    int want = outCap > 512 ? 512 : outCap;
    b.h.Length = sizeof(PtScsiHdr); b.h.CdbLength = 6; b.h.SenseInfoLength = 32; b.h.DataIn = 1;
    b.h.DataTransferLength = want; b.h.TimeOutValue = 10;
    b.h.DataBufferOffset = (ULONG_PTR)((uint8_t*)&b.data - (uint8_t*)&b);
    b.h.SenseInfoOffset = (ULONG)((uint8_t*)&b.sense - (uint8_t*)&b);
    b.h.Cdb[0] = 0x12; if (customCdb) { for (int i = 0; i < cdbLen && i < 16; i++) b.h.Cdb[i] = customCdb[i]; }
    else { b.h.Cdb[1] = evpd ? 1 : 0; b.h.Cdb[2] = page; b.h.Cdb[4] = (UCHAR)want; }
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, 0x0004D004, &b, sizeof(b), &b, sizeof(b), &ret, nullptr);
    g_ptLastErr = ok ? 0 : GetLastError(); g_ptScsiStatus = b.h.ScsiStatus; g_ptRet = ret;
    CloseHandle(h);
    if (!ok || b.h.ScsiStatus != 0) return false;
    int n = (int)b.h.DataTransferLength; if (n > want) n = want; if (n > outCap) n = outCap;
    if (n <= 0) return false;
    memcpy(out, b.data, n); got = n; return true;
}

// Diagnostic: hook storport!RaUnitScsiPassThroughIoctl with a counter-only blob, issue SCSI INQUIRY, verify call count, unhook.
static int RunHookTestCli() {
    std::wstring o;
    auto emit = [&]() { std::string s = W2U(o + L"\r\n"); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0; if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr); };
    uint8_t inq0[512] = {}; int got0 = 0;
    bool inqOk0 = PtScsiInquiry(0, true, 0x80, inq0, 512, got0);
    uint8_t inqStd[512] = {}; int gotStd0 = 0; bool stdOk0 = PtScsiInquiry(0, false, 0, inqStd, 512, gotStd0);
    o += L"HOOKTEST inquiry_vpd80_before=" + std::to_wstring(inqOk0 ? 1 : 0) + L" len=" + std::to_wstring(got0) + L" std=" + std::to_wstring(stdOk0 ? 1 : 0) + L" stdlen=" + std::to_wstring(gotStd0) + L" err=" + std::to_wstring(g_ptLastErr) + L" scsi=" + std::to_wstring(g_ptScsiStatus) + L" ret=" + std::to_wstring(g_ptRet) + L" open=" + std::to_wstring(g_ptOpened) + L" hdrsz=" + std::to_wstring(g_ptHdrSize) + L"\n";
    KernelCompat kc = CheckKernelCompat(); KernelLayer kl; bool up = kc.ok && kl.Load();
    if (!up) { o += L"HOOKTEST load_failed"; emit(); return 1; }
    bool resolved = kl.ResolveBase(kc.prof);
    std::vector<ModInfo> mods = resolved ? WalkModules(kl.dev, kl.ntBase, kc.prof->rvaPsLoadedModuleList) : std::vector<ModInfo>{};
    ModInfo sp; for (auto& m : mods) if (_wcsicmp(m.name.c_str(), L"storport.sys") == 0) sp = m;
    o += L"HOOKTEST kernel=" + std::to_wstring(resolved ? 1 : 0) + L" storport_base=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)sp.base); return std::wstring(b); }() + L" size=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%X", sp.size); return std::wstring(b); }() + L" rva=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)kc.prof->rvaSpScsiPt); return std::wstring(b); }() + L"\n";
    if (!resolved || !sp.base || !kc.prof->rvaSpScsiPt) { kl.Unload(); o += L"HOOKTEST skipped no_rva"; emit(); return 0; }
    uint64_t ctxVa = 0; bool allocOk = KAllocContig(kl.dev, 0x1000, ctxVa);
    HookInst hi; std::wstring why;
    HookCtxBlob ctx{}; ctx.magic = kHookCtxMagic; ctx.kind = HK_SCSI; ctx.slotCount = 1; ctx.mode = 0;
    for (int i = 0; i < 20; i++) ctx.slots[0].serial[i] = (char)('A' + (i * 7) % 26);
    bool ctxOk = allocOk && KWrite(kl.dev, ctxVa, &ctx, sizeof(ctx));
    bool instOk = ctxOk && InstallPostHook(kl.dev, L"storport.sys", sp.base, sp.size, kc.prof->rvaSpScsiPt, HK_SCSI, ctxVa, hi, why);
    o += L"HOOKTEST alloc=" + std::to_wstring(allocOk ? 1 : 0) + L" ctx=" + std::to_wstring(ctxOk ? 1 : 0) + L" install=" + std::to_wstring(instOk ? 1 : 0) + L" why=" + why;
    if (instOk) {
        o += L" cave=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)hi.caveVa); return std::wstring(b); }() + L" stolen=" + std::to_wstring(hi.stolen) + L"\n";
        uint8_t inq1[512] = {}; int got1 = 0; bool inqOk1 = PtScsiInquiry(0, true, 0x80, inq1, 512, got1);
        uint8_t std1[512] = {}; int gotStd1 = 0; bool stdOk1 = PtScsiInquiry(0, false, 0, std1, 512, gotStd1);
        HookCtxBlob rb{}; KRead(kl.dev, ctxVa, &rb, sizeof(rb));
        bool origCalled = stdOk1 && gotStd1 == gotStd0 && memcmp(std1, inqStd, gotStd0) == 0;
        o += L"HOOKTEST after_hook inquiry=" + std::to_wstring(inqOk1 ? 1 : 0) + L" len=" + std::to_wstring(got1) + L" calls=" + std::to_wstring(rb.calls) + L" patched=" + std::to_wstring(rb.patched) + L" orig_equivalent=" + std::to_wstring(origCalled ? 1 : 0) + L"\n";
        if (inqOk1 && got1 >= 4) { std::wstring s; for (int i = 4; i < got1 && i < 28; i++) { wchar_t c = (wchar_t)inq1[i]; s += (c >= 32 && c < 127) ? c : L'.'; } o += L"HOOKTEST vpd80_after='" + s + L"'\n"; }
        bool remOk = RemovePostHook(kl.dev, hi);
        uint8_t inq2[512] = {}; int got2 = 0; bool inqOk2 = PtScsiInquiry(0, true, 0x80, inq2, 512, got2);
        HookCtxBlob rb2{}; KRead(kl.dev, ctxVa, &rb2, sizeof(rb2));
        o += L"HOOKTEST removed=" + std::to_wstring(remOk ? 1 : 0) + L" calls_after_unhook=" + std::to_wstring(rb2.calls) + L" inquiry_after_unhook=" + std::to_wstring(inqOk2 ? 1 : 0) + L" len=" + std::to_wstring(got2) + L"\n";
    } else o += L"\n";
    if (ctxOk) KFreeContig(kl.dev, ctxVa);
    kl.Unload(); emit(); return 0;
}
