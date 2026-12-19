// sp_hook.h — minimal kernel detour engine for non-KPP storage drivers (storport / classpnp).
// One shared code cave holds the compiled post/pre blob; each hook gets a small stub + trampoline.
#pragma once
#include "sp_kernel.h"
#include "sp_hookblob.h"

struct PtSlotBlob { char serial[24]; char fw[10]; char model[44]; char pad[2]; };   // 80 bytes, matches hookblob.c
struct HookCtxBlob {
    uint32_t magic; uint32_t kind; volatile uint32_t calls; volatile uint32_t patched;
    uint32_t slotCount; uint32_t mode; PtSlotBlob slots[8];
    uint32_t lastLen; uint32_t lastCmd; uint32_t lastOff; uint32_t lastStatus;
};
static const uint32_t kHookCtxMagic = 0x4B484350u;   // 'PCHK'
enum { HK_ATA = 0, HK_SCSI = 1, HK_NVME = 2, HK_SCSI_EX = 3, HK_SCSI_CP = 4 };

static bool KAllocContig(HANDLE dev, uint32_t size, uint64_t& vaOut) {
    struct { uint32_t size; uint32_t pad; } in{ size, 0 }; uint8_t out[16] = {}; DWORD ret = 0;
    if (!DeviceIoControl(dev, 0xC3502800, &in, sizeof(in), out, sizeof(out), &ret, nullptr)) return false;
    uint64_t va = 0; memcpy(&va, out, 8); if (!IsKernelVa(va)) return false; vaOut = va; return true;
}
static bool KFreeContig(HANDLE dev, uint64_t va) {
    uint8_t out[8]; DWORD ret = 0;
    return DeviceIoControl(dev, 0xC3502804, &va, 8, out, 8, &ret, nullptr) != 0;
}

struct KPeSec { uint32_t va = 0, vsize = 0, chars = 0; };
struct KPeInfo { bool ok = false; uint32_t sizeOfImage = 0; KPeSec secs[16]; int nsec = 0; };
static bool ReadKernelPe(HANDLE dev, uint64_t base, KPeInfo& pe) {
    pe = KPeInfo{};
    uint8_t dos[0x40]; if (!KRead(dev, base, dos, sizeof(dos)) || *(uint16_t*)dos != 0x5A4D) return false;
    uint32_t lfanew = *(uint32_t*)(dos + 0x3C); if (lfanew < 0x40 || lfanew > 0x1000) return false;
    uint8_t nt[0x108]; if (!KRead(dev, base + lfanew, nt, sizeof(nt)) || *(uint32_t*)nt != 0x4550) return false;
    uint16_t nsec = *(uint16_t*)(nt + 6), optSize = *(uint16_t*)(nt + 20);
    pe.sizeOfImage = *(uint32_t*)(nt + 24 + 56);
    pe.nsec = 0;
    for (int i = 0; i < nsec && i < 16; i++) {
        uint8_t sh[40]; if (!KRead(dev, base + lfanew + 24 + optSize + (uint32_t)i * 40, sh, 40)) break;
        KPeSec s; s.vsize = *(uint32_t*)(sh + 8); s.va = *(uint32_t*)(sh + 12); s.chars = *(uint32_t*)(sh + 36);
        pe.secs[pe.nsec++] = s;
    }
    pe.ok = pe.nsec > 0; return pe.ok;
}

// Minimal x64 length decoder covering typical MSVC function prologues (no RIP-relative instructions).
static int HookInstrLen(const uint8_t* p, int maxLen) {
    int i = 0; bool rexW = false;
    if (i < maxLen && (p[i] & 0xF0) == 0x40) { rexW = (p[i] & 0x08) != 0; i++; }
    if (i + 3 < maxLen && p[i] == 0xF3 && p[i + 1] == 0x0F && p[i + 2] == 0x1E && p[i + 3] == 0xFA) return i + 4; // endbr64
    if (i >= maxLen) return 0;
    uint8_t op = p[i++];
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90) return i;
    if (op == 0x6A) return i + 1 <= maxLen ? i + 1 : 0;
    if (op == 0x68) return i + 4 <= maxLen ? i + 4 : 0;
    if (op >= 0xB8 && op <= 0xBF) { int imm = rexW ? 8 : 4; return i + imm <= maxLen ? i + imm : 0; }
    if (op == 0x83) { if (i + 1 > maxLen) return 0; uint8_t m = p[i] >> 6; if (m != 3) return 0; return i + 2 <= maxLen ? i + 2 : 0; }
    if (op == 0x81) { if (i + 1 > maxLen) return 0; uint8_t m = p[i] >> 6; if (m != 3) return 0; return i + 5 <= maxLen ? i + 5 : 0; }
    if (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x85 || op == 0x33 || op == 0x31 || op == 0x3B || op == 0x39 || op == 0x03 || op == 0x2B || op == 0x29) {
        if (i + 1 > maxLen) return 0; uint8_t modrm = p[i++]; int m = modrm >> 6, rm = modrm & 7;
        if (m == 3) return i;
        int disp = 0;
        if (rm == 4) {
            if (i + 1 > maxLen) return 0; uint8_t sib = p[i++];
            if (m == 0 && (sib & 7) == 5) disp = 4;
        } else if (m == 0 && rm == 5) return 0;   // RIP-relative: not relocatable
        if (m == 1) disp = 1; else if (m == 2) disp = 4;
        return i + disp <= maxLen ? i + disp : 0;
    }
    return 0;
}
static int HookStealLen(const uint8_t* code, int maxBytes) {
    int off = 0;
    while (off < 12) {
        if (off >= maxBytes) return 0;
        int l = HookInstrLen(code + off, maxBytes - off);
        if (l <= 0) return 0;
        off += l;
    }
    return off <= maxBytes ? off : 0;
}
// Relocates stolen prologue instructions that write to [rsp+disp8] by delta (trampoline runs 0x50 below the original frame).
static bool HookRelocateStolen(std::vector<uint8_t>& code, int len, int delta) {
    int off = 0;
    while (off < len) {
        int il = HookInstrLen(code.data() + off, len - off); if (il <= 0) return false;
        int i = off; if ((code[i] & 0xF0) == 0x40) i++;
        uint8_t op = code[i];
        if (op == 0x89 || op == 0x8B || op == 0x8D) {
            uint8_t modrm = code[i + 1]; int m = modrm >> 6;
            if (m == 1 && (modrm & 7) == 4) {
                uint8_t sib = code[i + 2];
                if ((sib & 0x3F) != 0x24) return false;
                int dispOff = i + 3; int nd = (int)(int8_t)code[dispOff] + delta;
                if (nd > 127 || nd < -128) return false;
                code[dispOff] = (uint8_t)nd;
            } else if (m != 3) return false;
        } else if (op == 0x83 || op == 0x81 || (op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0xF3 || op == 0x6A || op == 0x68 ||
                   (op >= 0xB8 && op <= 0xBF) || op == 0x85 || op == 0x33 || op == 0x31 || op == 0x3B || op == 0x39 || op == 0x03 || op == 0x2B || op == 0x29) {
        } else return false;
        off += il;
    }
    return true;
}
static bool g_hookDbg = false;
static void HDbg(const std::wstring& t) { if (g_hookDbg) { WriteThroughFile(L"C:\\Windows\\Temp\\spufme_hooktest.txt", W2U(L"  [hook] " + t + L"\r\n"), false); Sleep(600); } }
static void HookPut64(std::vector<uint8_t>& b, uint64_t v) { for (int i = 0; i < 8; i++) b.push_back((uint8_t)(v >> (8 * i))); }
static void HookEmit(std::vector<uint8_t>& b, std::initializer_list<uint8_t> v) { for (uint8_t x : v) b.push_back(x); }

// ---------------- shared cave area ----------------
struct HookArea {
    bool ok = false; std::wstring module; uint64_t va = 0; uint32_t total = 0, used = 0, off = 0;
    uint64_t pa = 0; std::vector<uint8_t> orig;
};
static HookArea g_hookArea;
static uint64_t g_hookBlobVa = 0;

// tail cave = unused bytes between VirtualSize and the next page boundary of an executable section, filled with 0x00 or 0xCC
static bool FindTailCave(HANDLE dev, uint64_t base, uint32_t moduleSize, uint64_t& va, uint32_t& off, uint32_t& len) {
    KPeInfo pe; if (!ReadKernelPe(dev, base, pe)) return false;
    uint32_t bestLen = 0; uint32_t bestOff = 0; uint32_t bestEnd = 0;
    for (int i = 0; i < pe.nsec; i++) {
        auto& s = pe.secs[i];
        // executable, initialized, and NOT discardable: INIT sections are freed after boot, never place code there
        if (!(s.chars & 0x20000000u) || (s.chars & 0x02000000u) || !(s.chars & 0x00000060u) || !s.vsize) continue;
        uint32_t end = (s.va + s.vsize + 0xFFF) & ~0xFFFu;
        if (end <= s.va + s.vsize) continue;
        uint32_t tailStart = s.va + s.vsize, span = end - tailStart;
        if (moduleSize && end > moduleSize) continue;
        std::vector<uint8_t> b(span); if (!KRead(dev, base + tailStart, b.data(), span)) continue;
        uint8_t v = b[0]; if (v != 0x00 && v != 0xCC) continue;
        bool all = true; for (uint32_t k = 1; k < span; k++) if (b[k] != v) { all = false; break; }
        if (!all) continue;
        if (span > bestLen) { bestLen = span; bestOff = tailStart; bestEnd = i; }
    }
    (void)bestEnd;
    if (bestLen < 64) return false;
    off = bestOff; len = bestLen; va = base + bestOff; return true;
}
// Picks the largest tail cave among candidate modules and stores the shared blob at its start.
static bool HookAreaInit(HANDLE dev, const std::vector<ModInfo>& mods, std::wstring& why) {
    g_hookArea = HookArea{}; g_hookBlobVa = 0;
    uint32_t bestLen = 0; uint64_t bestVa = 0; uint32_t bestOff = 0; std::wstring bestMod;
    for (auto& m : mods) {
        std::wstring n = m.name; for (auto& c : n) c = (wchar_t)towlower(c);
        if (n != L"storport.sys" && n != L"classpnp.sys") continue;
        uint64_t va = 0; uint32_t off = 0, len = 0;
        if (FindTailCave(dev, m.base, m.size, va, off, len) && len > bestLen) { bestLen = len; bestVa = va; bestOff = off; bestMod = n; }
    }
    if (!bestLen) { why = L"no code cave found"; return false; }
    uint32_t blobLen = (uint32_t)sizeof(kHookBlob); uint32_t needBlob = ((blobLen + kHookBlobEntryOff) + 15u) & ~15u;
    if (bestLen < needBlob + 0x100) { why = L"code cave too small"; return false; }
    uint64_t pa = 0; if (!KVirtToPhys(dev, bestVa, pa)) { why = L"cave PA unresolved"; return false; }
    g_hookArea.orig.resize(bestLen);
    if (!KRead(dev, bestVa, g_hookArea.orig.data(), bestLen)) { why = L"cave unreadable"; return false; }
    HDbg(L"area init mod=" + bestMod + L" va=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)bestVa); return std::wstring(b); }() + L" pa=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)pa); return std::wstring(b); }() + L" total=" + std::to_wstring(bestLen) + L" blob=" + std::to_wstring(needBlob));
    std::vector<uint8_t> img(needBlob, 0xCC);
    memcpy(img.data() + kHookBlobEntryOff, kHookBlob, blobLen);
    HDbg(L"writing blob...");
    if (!KPhysWriteVerify(dev, pa, img.data(), needBlob)) { why = L"blob write failed"; return false; }
    HDbg(L"blob written ok");
    g_hookArea.ok = true; g_hookArea.module = bestMod; g_hookArea.va = bestVa; g_hookArea.total = bestLen; g_hookArea.used = needBlob;
    g_hookArea.off = bestOff; g_hookArea.pa = pa;
    g_hookBlobVa = bestVa + kHookBlobEntryOff;
    return true;
}
static bool HookAreaAlloc(uint32_t bytes, uint64_t& vaOut, uint64_t& paOut, uint64_t& offOut) {
    if (!g_hookArea.ok) return false;
    uint32_t used = (g_hookArea.used + 15u) & ~15u;
    if (used + bytes > g_hookArea.total) return false;
    offOut = g_hookArea.off + used; vaOut = g_hookArea.va + used; paOut = g_hookArea.pa + used;
    g_hookArea.used = used + bytes; return true;
}
static bool HookAreaRestore(HANDLE dev) {
    if (!g_hookArea.ok) return true;
    bool ok = KPhysWriteVerify(dev, g_hookArea.pa, g_hookArea.orig.data(), g_hookArea.total);
    g_hookArea.ok = false; g_hookBlobVa = 0; return ok;
}

struct HookInst {
    bool ok = false; int kind = -1; std::wstring module; uint64_t targetVa = 0, caveVa = 0, ctxVa = 0;
    uint32_t stolen = 0, targetRva = 0, caveOff = 0, caveLen = 0;
    std::vector<uint8_t> origEntry, origCave;
    uint64_t targetPa = 0, cavePa = 0;
};

static bool HookPatchEntry(HANDLE dev, HookInst& hi, uint64_t stubVa, std::wstring& why) {
    uint8_t check[16] = {};
    std::vector<uint8_t> patch(hi.origEntry.size());
    patch[0] = 0x48; patch[1] = 0xB8; for (int i = 0; i < 8; i++) patch[2 + i] = (uint8_t)(stubVa >> (8 * i));
    patch[10] = 0xFF; patch[11] = 0xE0; for (size_t i = 12; i < patch.size(); i++) patch[i] = 0x90;
    HDbg(L"entry: write " + std::to_wstring(patch.size()) + L" bytes at pa=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)hi.targetPa); return std::wstring(b); }() + L" stub=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)stubVa); return std::wstring(b); }());
    if (!KPhysWriteVerify(dev, hi.targetPa, patch.data(), (uint32_t)patch.size())) { why = L"entry patch failed"; return false; }
    HDbg(L"entry: write+readback ok");
    bool vok = KRead(dev, hi.targetVa, check, 12) && memcmp(check, patch.data(), 12) == 0;
    HDbg(L"entry: kread verify ok=" + std::to_wstring(vok ? 1 : 0));
    if (!vok) {
        KPhysWrite(dev, hi.targetPa, hi.origEntry.data(), (uint32_t)hi.origEntry.size());
        why = L"entry readback mismatch"; return false;
    }
    return true;
}
static bool HookWriteCave(HANDLE dev, HookInst& hi, const std::vector<uint8_t>& img, uint32_t allocLen, uint64_t& caveVaOut, std::wstring& why) {
    uint64_t va = 0, pa = 0, off = 0;
    if (!HookAreaAlloc(allocLen, va, pa, off)) { why = L"code cave full"; return false; }
    HDbg(L"alloc cave va=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)va); return std::wstring(b); }() + L" pa=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)pa); return std::wstring(b); }());
    hi.caveVa = va; hi.cavePa = pa; hi.caveOff = (uint32_t)off; hi.caveLen = allocLen;
    hi.origCave.assign(allocLen, 0);
    if (!KRead(dev, va, hi.origCave.data(), allocLen)) { why = L"cave unreadable"; return false; }
    std::vector<uint8_t> full(allocLen, 0xCC); memcpy(full.data(), img.data(), img.size() > allocLen ? allocLen : img.size());
    HDbg(L"phys writing...");
    if (!KPhysWriteVerify(dev, hi.cavePa, full.data(), allocLen)) { why = L"cave write failed"; return false; }
    HDbg(L"phys write ok");
    caveVaOut = va; return true;
}

// Builds [stub][trampoline] in the shared cave; the stub calls the shared blob after the original function returns.
static bool InstallPostHook(HANDLE dev, const std::wstring& module, uint64_t modBase, uint32_t modSize, uint64_t targetRva,
                            int kind, uint64_t ctxVa, HookInst& hi, std::wstring& why) {
    (void)modSize;
    hi = HookInst{}; hi.kind = kind; hi.module = module; hi.targetRva = (uint32_t)targetRva; hi.ctxVa = ctxVa;
    if (!targetRva) { why = L"hook rva unavailable"; return false; }
    if (!g_hookArea.ok || !g_hookBlobVa) { why = L"cave area not ready"; return false; }
    uint64_t targetVa = modBase + targetRva;
    uint8_t entry[32] = {}; if (!KRead(dev, targetVa, entry, sizeof(entry))) { why = L"target unreadable"; return false; }
    int stolen = HookStealLen(entry, 24);
    if (stolen < 12) { why = L"prologue not eligible for detour"; return false; }
    const uint32_t STUB_LEN = 0x80, trampLen = ((uint32_t)stolen + 12 + 15) & ~15u, allocLen = STUB_LEN + trampLen;
    HDbg(L"post " + module + L" rva=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%X", (unsigned)targetRva); return std::wstring(b); }() + L" stolen=" + std::to_wstring(stolen) + L" allocLen=" + std::to_wstring(allocLen));
    // reserve space first so the stub can embed the exact trampoline address
    uint64_t va = 0, pa = 0, off = 0;
    if (!HookAreaAlloc(allocLen, va, pa, off)) { why = L"code cave full"; return false; }
    g_hookArea.used -= allocLen;   // HookWriteCave re-allocates the same block
    HDbg(L"reserved cave va=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)va); return std::wstring(b); }());
    std::vector<uint8_t> stub;
    HookEmit(stub, { 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x28 });
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, va + STUB_LEN);
    HookEmit(stub, { 0xFF, 0xD0 });
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x30 });
    HookEmit(stub, { 0x48, 0x89, 0x44, 0x24, 0x28 });
    HookEmit(stub, { 0x48, 0x8B, 0x44, 0x24, 0x58 });
    HookEmit(stub, { 0x48, 0x89, 0x44, 0x24, 0x20 });
    HookEmit(stub, { 0x48, 0xB9 }); HookPut64(stub, ctxVa);
    HookEmit(stub, { 0x48, 0x8B, 0x54, 0x24, 0x70 });
    HookEmit(stub, { 0x4C, 0x8B, 0x44, 0x24, 0x68 });
    HookEmit(stub, { 0x4C, 0x8B, 0x4C, 0x24, 0x60 });
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, g_hookBlobVa);
    HookEmit(stub, { 0xFF, 0xD0 });
    HookEmit(stub, { 0x48, 0x8B, 0x44, 0x24, 0x28 });
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x30 });
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x28 });
    HookEmit(stub, { 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0xC3 });
    if (stub.size() > STUB_LEN) { why = L"stub too large"; return false; }
    // NOTE: stolen prologue is executed verbatim at the shifted frame; its [rsp+disp] home stores pair with the
    // function's own epilogue reads at the same shifted offsets, so they must NOT be relocated.
    std::vector<uint8_t> tramp(entry, entry + stolen);
    HookEmit(tramp, { 0x48, 0xB8 }); HookPut64(tramp, targetVa + stolen);
    HookEmit(tramp, { 0xFF, 0xE0 });
    if (tramp.size() > trampLen) { why = L"trampoline too large"; return false; }
    std::vector<uint8_t> img(allocLen, 0xCC);
    memcpy(img.data(), stub.data(), stub.size());
    memcpy(img.data() + STUB_LEN, tramp.data(), tramp.size());
    uint64_t caveVa = 0;
    HDbg(L"writing cave...");
    if (!HookWriteCave(dev, hi, img, allocLen, caveVa, why)) return false;
    HDbg(L"cave written; resolving target PA...");
    if (!KVirtToPhys(dev, targetVa, hi.targetPa)) { why = L"target PA unresolved"; return false; }
    HDbg(L"target pa=0x" + [&]() { wchar_t b[32]; swprintf(b, 32, L"%llX", (unsigned long long)hi.targetPa); return std::wstring(b); }() + L"; patching entry...");
    hi.targetVa = targetVa; hi.origEntry.assign(entry, entry + stolen);
    if (!HookPatchEntry(dev, hi, caveVa, why)) return false;
    HDbg(L"entry patched");
    hi.targetVa = targetVa; hi.stolen = (uint32_t)stolen; hi.ok = true; why = L"ok"; return true;
}

// Pre-work detour: runs the blob before the original function, then the stolen prologue verbatim and jumps back.
static bool InstallPreHook(HANDLE dev, const std::wstring& module, uint64_t modBase, uint32_t modSize, uint64_t targetRva,
                           int kind, uint64_t ctxVa, HookInst& hi, std::wstring& why) {
    (void)modSize;
    hi = HookInst{}; hi.kind = kind; hi.module = module; hi.targetRva = (uint32_t)targetRva; hi.ctxVa = ctxVa;
    if (!targetRva) { why = L"hook rva unavailable"; return false; }
    if (!g_hookArea.ok || !g_hookBlobVa) { why = L"cave area not ready"; return false; }
    uint64_t targetVa = modBase + targetRva;
    uint8_t entry[32] = {}; if (!KRead(dev, targetVa, entry, sizeof(entry))) { why = L"target unreadable"; return false; }
    int stolen = HookStealLen(entry, 24);
    if (stolen < 12) { why = L"prologue not eligible for detour"; return false; }
    const uint32_t STUB_LEN = 0x90, allocLen = STUB_LEN;
    std::vector<uint8_t> stub;
    HookEmit(stub, { 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x28 });
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x30 });
    HookEmit(stub, { 0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0 });
    HookEmit(stub, { 0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0 });
    HookEmit(stub, { 0x48, 0xB9 }); HookPut64(stub, ctxVa);
    HookEmit(stub, { 0x48, 0x8B, 0x54, 0x24, 0x70 });
    HookEmit(stub, { 0x4C, 0x8B, 0x44, 0x24, 0x68 });
    HookEmit(stub, { 0x4C, 0x8B, 0x4C, 0x24, 0x60 });
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, g_hookBlobVa);
    HookEmit(stub, { 0xFF, 0xD0 });
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x30 });
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x28 });
    HookEmit(stub, { 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59 });
    for (int i = 0; i < stolen; i++) stub.push_back(entry[i]);
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, targetVa + stolen);
    HookEmit(stub, { 0xFF, 0xE0 });
    if (stub.size() > STUB_LEN) { why = L"pre-stub too large"; return false; }
    uint64_t caveVa = 0;
    if (!HookWriteCave(dev, hi, stub, allocLen, caveVa, why)) return false;
    if (!KVirtToPhys(dev, targetVa, hi.targetPa)) { why = L"target PA unresolved"; return false; }
    hi.targetVa = targetVa; hi.origEntry.assign(entry, entry + stolen);
    if (!HookPatchEntry(dev, hi, caveVa, why)) return false;
    hi.targetVa = targetVa; hi.stolen = (uint32_t)stolen; hi.ok = true; why = L"ok"; return true;
}
static bool RemovePostHook(HANDLE dev, HookInst& hi) {
    if (!hi.ok) return true;
    bool ok = KPhysWriteVerify(dev, hi.targetPa, hi.origEntry.data(), (uint32_t)hi.origEntry.size());
    KPhysWrite(dev, hi.cavePa, hi.origCave.data(), (uint32_t)hi.origCave.size());
    uint8_t check[16] = {}; if (KRead(dev, hi.targetVa, check, 16) && memcmp(check, hi.origEntry.data(), hi.origEntry.size() < 16 ? hi.origEntry.size() : 16) == 0 && ok) { hi.ok = false; return true; }
    return false;
}
