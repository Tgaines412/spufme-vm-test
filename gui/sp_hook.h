// sp_hook.h — minimal kernel detour engine for non-KPP storage drivers (storport).
// Physical-alias trampoline in a driver .text code cave + post-call blob (compiled C, embedded).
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
enum { HK_ATA = 0, HK_SCSI = 1, HK_NVME = 2 };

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
// Finds a run of 0xCC (int3 padding) >= need bytes inside an executable section, 16-byte aligned.
static bool FindCodeCave(HANDLE dev, uint64_t base, uint32_t moduleSize, uint32_t need, uint64_t& caveVa, uint32_t& caveRva, uint32_t& caveRun) {
    KPeInfo pe; if (!ReadKernelPe(dev, base, pe)) return false;
    need = (need + 15) & ~15u;
    const uint32_t BLK = 0x10000;
    std::vector<uint8_t> buf(BLK + need);
    for (int si = pe.nsec - 1; si >= 0; si--) {
        auto& s = pe.secs[si];
        if (!(s.chars & 0x20000000u) || s.vsize < need) continue;
        uint32_t vs = s.vsize; if (moduleSize && s.va + vs > moduleSize) vs = (moduleSize > s.va) ? moduleSize - s.va : 0;
        if (vs < need) continue;
        for (uint32_t pos = 0; pos < vs; pos += BLK) {
            uint32_t span = vs - pos; if (span > BLK + need) span = BLK + need;
            if (!KRead(dev, base + s.va + pos, buf.data(), span)) break;
            for (uint32_t i = 0; i + need <= span; i += 16) {
                bool all = true;
                for (uint32_t k = 0; k < need; k++) if (buf[i + k] != 0xCC) { all = false; break; }
                if (all) {
                    uint64_t rva = (uint64_t)s.va + pos + i;
                    caveRva = (uint32_t)rva; caveVa = base + rva; caveRun = need;
                    return true;
                }
            }
            if (BLK > vs) break;
            if (pos + BLK >= vs) break;
            pos -= (need - 1) & ~15u;   // overlap for runs crossing the block boundary
        }
    }
    return false;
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

static void HookPut64(std::vector<uint8_t>& b, uint64_t v) { for (int i = 0; i < 8; i++) b.push_back((uint8_t)(v >> (8 * i))); }
static void HookEmit(std::vector<uint8_t>& b, std::initializer_list<uint8_t> v) { for (uint8_t x : v) b.push_back(x); }

// Relocates stolen prologue instructions that write to [rsp+disp8] by delta (the trampoline runs 0x50 below the original frame).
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
                if ((sib & 0xC7) != 0x24) return false;                 // only [rsp+disp8]
                int dispOff = i + 3; int nd = (int)(int8_t)code[dispOff] + delta;
                if (nd > 127 || nd < -128) return false;
                code[dispOff] = (uint8_t)nd;
            } else if (m != 3) return false;                             // other memory forms not relocatable
        } else if (op == 0x83 || op == 0x81 || (op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0xF3 || op == 0x6A || op == 0x68 ||
                   (op >= 0xB8 && op <= 0xBF) || op == 0x85 || op == 0x33 || op == 0x31 || op == 0x3B || op == 0x39 || op == 0x03 || op == 0x2B || op == 0x29) {
            // no stack-relative memory operand
        } else return false;
        off += il;
    }
    return true;
}

struct HookInst {
    bool ok = false; int kind = -1; std::wstring module; uint64_t targetVa = 0, caveVa = 0, ctxVa = 0;
    uint32_t caveSize = 0, stolen = 0, targetRva = 0;
    std::vector<uint8_t> origEntry, origCave;
    uint64_t targetPa = 0, cavePa = 0;
};

// Builds [stub][trampoline][blob] at caveVa and patches targetVa's prologue with a 12-byte jump to the stub.
static bool InstallPostHook(HANDLE dev, const std::wstring& module, uint64_t modBase, uint32_t modSize, uint64_t targetRva,
                            int kind, uint64_t ctxVa, HookInst& hi, std::wstring& why) {
    hi = HookInst{}; hi.kind = kind; hi.module = module; hi.targetRva = (uint32_t)targetRva; hi.ctxVa = ctxVa;
    if (!targetRva) { why = L"hook rva unavailable"; return false; }
    uint64_t targetVa = modBase + targetRva;
    uint8_t entry[32] = {}; if (!KRead(dev, targetVa, entry, sizeof(entry))) { why = L"target unreadable"; return false; }
    int stolen = HookStealLen(entry, 24);
    if (stolen < 12) { why = L"prologue not eligible for detour"; return false; }
    // cave layout: stub (16-aligned), trampoline (16-aligned), blob (16-aligned)
    const uint32_t STUB_LEN = 0x80;   // reserved, code shorter
    const uint32_t blobLen = (uint32_t)sizeof(kHookBlob);
    // build stub once caveVa is known; temporary size calc
    uint32_t trampOff = STUB_LEN, trampLen = ((uint32_t)stolen + 12 + 15) & ~15u, blobOff = trampOff + trampLen;
    uint32_t need = blobOff + ((blobLen + 15) & ~15u) + 16;
    uint64_t caveVa = 0; uint32_t caveRva = 0, caveRun = 0;
    if (!FindCodeCave(dev, modBase, modSize, need, caveVa, caveRva, caveRun)) { why = L"no code cave in " + module; return false; }
    hi.caveVa = caveVa; hi.caveSize = caveRun; hi.stolen = (uint32_t)stolen;
    uint64_t blobVa = caveVa + blobOff + kHookBlobEntryOff;
    // stub
    std::vector<uint8_t> stub;
    HookEmit(stub, { 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });          // push rcx; push rdx; push r8; push r9
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x28 });                       // sub rsp, 0x28
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, caveVa + trampOff); // mov rax, tramp
    HookEmit(stub, { 0xFF, 0xD0 });                                   // call rax
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x30 });                       // sub rsp, 0x30
    HookEmit(stub, { 0x48, 0x89, 0x44, 0x24, 0x28 });                 // mov [rsp+0x28], rax   (6th arg = retVal)
    HookEmit(stub, { 0x48, 0x8B, 0x44, 0x24, 0x58 });                 // mov rax, [rsp+0x58]   (orig r9)
    HookEmit(stub, { 0x48, 0x89, 0x44, 0x24, 0x20 });                 // mov [rsp+0x20], rax   (5th arg)
    HookEmit(stub, { 0x48, 0xB9 }); HookPut64(stub, ctxVa);           // mov rcx, ctx
    HookEmit(stub, { 0x48, 0x8B, 0x54, 0x24, 0x70 });                 // mov rdx, [rsp+0x70]   (orig rcx)
    HookEmit(stub, { 0x4C, 0x8B, 0x44, 0x24, 0x68 });                 // mov r8,  [rsp+0x68]   (orig rdx)
    HookEmit(stub, { 0x4C, 0x8B, 0x4C, 0x24, 0x60 });                 // mov r9,  [rsp+0x60]   (orig r8)
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, blobVa);          // mov rax, blob
    HookEmit(stub, { 0xFF, 0xD0 });                                   // call rax
    HookEmit(stub, { 0x48, 0x8B, 0x44, 0x24, 0x28 });                 // mov rax, [rsp+0x28]
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x30 });                       // add rsp, 0x30
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x28 });                       // add rsp, 0x28
    HookEmit(stub, { 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0xC3 });     // pop r9; pop r8; pop rdx; pop rcx; ret
    if (stub.size() > STUB_LEN) { why = L"stub too large"; return false; }
    // trampoline
    std::vector<uint8_t> tramp(entry, entry + stolen);
    if (!HookRelocateStolen(tramp, stolen, 0x50)) { why = L"stolen prologue relocation unsupported"; return false; }
    HookEmit(tramp, { 0x48, 0xB8 }); HookPut64(tramp, targetVa + stolen);
    HookEmit(tramp, { 0xFF, 0xE0 });                                  // jmp rax
    if (tramp.size() > trampLen) { why = L"trampoline too large"; return false; }
    // assemble cave image
    std::vector<uint8_t> img(need, 0xCC);
    memcpy(img.data(), stub.data(), stub.size());
    memcpy(img.data() + trampOff, tramp.data(), tramp.size());
    memcpy(img.data() + blobOff, kHookBlob, blobLen);
    hi.origCave.assign(img.size(), 0);
    if (!KRead(dev, caveVa, hi.origCave.data(), (uint32_t)img.size())) { why = L"cave unreadable"; return false; }
    if (!KVirtToPhys(dev, caveVa, hi.cavePa)) { why = L"cave PA unresolved"; return false; }
    if (!KVirtToPhys(dev, targetVa, hi.targetPa)) { why = L"target PA unresolved"; return false; }
    // 1) write cave body (first bytes of cave remain 0xCC until the stub entry is final)
    if (!KPhysWriteVerify(dev, hi.cavePa, img.data(), (uint32_t)img.size())) { why = L"cave write failed"; return false; }
    // 2) patch target entry: mov rax, stub; jmp rax; nops to stolen length
    std::vector<uint8_t> patch(entry, entry + stolen);
    patch[0] = 0x48; patch[1] = 0xB8; for (int i = 0; i < 8; i++) patch[2 + i] = (uint8_t)(caveVa >> (8 * i));
    patch[10] = 0xFF; patch[11] = 0xE0; for (int i = 12; i < stolen; i++) patch[i] = 0x90;
    hi.origEntry.assign(entry, entry + stolen);
    if (!KPhysWriteVerify(dev, hi.targetPa, patch.data(), (uint32_t)patch.size())) { why = L"entry patch failed"; return false; }
    uint8_t check[16] = {}; if (!KRead(dev, targetVa, check, 12) || memcmp(check, patch.data(), 12) != 0) {
        KPhysWrite(dev, hi.targetPa, hi.origEntry.data(), (uint32_t)hi.origEntry.size());
        why = L"entry readback mismatch"; return false;
    }
    hi.targetVa = targetVa; hi.ok = true; why = L"ok"; return true;
}
static bool RemovePostHook(HANDLE dev, HookInst& hi) {
    if (!hi.ok) return true;
    bool ok = KPhysWriteVerify(dev, hi.targetPa, hi.origEntry.data(), (uint32_t)hi.origEntry.size());
    KPhysWrite(dev, hi.cavePa, hi.origCave.data(), (uint32_t)hi.origCave.size());
    uint8_t check[16] = {}; if (KRead(dev, hi.targetVa, check, 12) && memcmp(check, hi.origEntry.data(), 12) == 0 && ok) { hi.ok = false; return true; }
    return false;
}

// Pre-work detour: runs the blob before the original function, then executes the stolen prologue verbatim and jumps back.
static bool InstallPreHook(HANDLE dev, const std::wstring& module, uint64_t modBase, uint32_t modSize, uint64_t targetRva,
                           int kind, uint64_t ctxVa, HookInst& hi, std::wstring& why) {
    hi = HookInst{}; hi.kind = kind; hi.module = module; hi.targetRva = (uint32_t)targetRva; hi.ctxVa = ctxVa;
    if (!targetRva) { why = L"hook rva unavailable"; return false; }
    uint64_t targetVa = modBase + targetRva;
    uint8_t entry[32] = {}; if (!KRead(dev, targetVa, entry, sizeof(entry))) { why = L"target unreadable"; return false; }
    int stolen = HookStealLen(entry, 24);
    if (stolen < 12) { why = L"prologue not eligible for detour"; return false; }
    const uint32_t STUB_LEN = 0x80;
    const uint32_t blobLen = (uint32_t)sizeof(kHookBlob);
    uint32_t blobOff = STUB_LEN, blobEntryOff = blobOff + kHookBlobEntryOff;
    uint32_t need = blobOff + ((blobLen + 15) & ~15u) + 32;
    uint64_t caveVa = 0; uint32_t caveRva = 0, caveRun = 0;
    if (!FindCodeCave(dev, modBase, modSize, need, caveVa, caveRva, caveRun)) { why = L"no code cave in " + module; return false; }
    hi.caveVa = caveVa; hi.caveSize = caveRun; hi.stolen = (uint32_t)stolen;
    std::vector<uint8_t> stub;
    HookEmit(stub, { 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });          // push rcx,rdx,r8,r9
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x28 });                       // sub rsp,0x28  (aligned for call)
    HookEmit(stub, { 0x48, 0x83, 0xEC, 0x30 });                       // sub rsp,0x30  (shadow + 2 stack args)
    HookEmit(stub, { 0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0 });     // mov qword [rsp+0x28], 0   (retVal arg)
    HookEmit(stub, { 0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0 });     // mov qword [rsp+0x20], 0   (a4 arg)
    HookEmit(stub, { 0x48, 0xB9 }); HookPut64(stub, ctxVa);           // mov rcx, ctx
    HookEmit(stub, { 0x48, 0x8B, 0x54, 0x24, 0x70 });                 // mov rdx, [rsp+0x70]  (orig rcx)
    HookEmit(stub, { 0x4C, 0x8B, 0x44, 0x24, 0x68 });                 // mov r8,  [rsp+0x68]  (orig rdx)
    HookEmit(stub, { 0x4C, 0x8B, 0x4C, 0x24, 0x60 });                 // mov r9,  [rsp+0x60]  (orig r8)
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, caveVa + blobEntryOff); // mov rax, blob
    HookEmit(stub, { 0xFF, 0xD0 });                                   // call rax
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x30 });                       // add rsp,0x30
    HookEmit(stub, { 0x48, 0x83, 0xC4, 0x28 });                       // add rsp,0x28
    HookEmit(stub, { 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59 });           // pop r9,r8,rdx,rcx
    for (int i = 0; i < stolen; i++) stub.push_back(entry[i]);        // stolen prologue verbatim (RSP == original entry RSP)
    HookEmit(stub, { 0x48, 0xB8 }); HookPut64(stub, targetVa + stolen);
    HookEmit(stub, { 0xFF, 0xE0 });                                   // jmp rax
    if (stub.size() > STUB_LEN) { why = L"pre-stub too large"; return false; }
    std::vector<uint8_t> img(need, 0xCC);
    memcpy(img.data(), stub.data(), stub.size());
    memcpy(img.data() + blobOff, kHookBlob, blobLen);
    hi.origCave.assign(img.size(), 0);
    if (!KRead(dev, caveVa, hi.origCave.data(), (uint32_t)img.size())) { why = L"cave unreadable"; return false; }
    if (!KVirtToPhys(dev, caveVa, hi.cavePa)) { why = L"cave PA unresolved"; return false; }
    if (!KVirtToPhys(dev, targetVa, hi.targetPa)) { why = L"target PA unresolved"; return false; }
    if (!KPhysWriteVerify(dev, hi.cavePa, img.data(), (uint32_t)img.size())) { why = L"cave write failed"; return false; }
    std::vector<uint8_t> patch(entry, entry + stolen);
    patch[0] = 0x48; patch[1] = 0xB8; for (int i = 0; i < 8; i++) patch[2 + i] = (uint8_t)(caveVa >> (8 * i));
    patch[10] = 0xFF; patch[11] = 0xE0; for (int i = 12; i < stolen; i++) patch[i] = 0x90;
    hi.origEntry.assign(entry, entry + stolen);
    if (!KPhysWriteVerify(dev, hi.targetPa, patch.data(), (uint32_t)patch.size())) { why = L"entry patch failed"; return false; }
    uint8_t check[16] = {}; if (!KRead(dev, targetVa, check, 12) || memcmp(check, patch.data(), 12) != 0) {
        KPhysWrite(dev, hi.targetPa, hi.origEntry.data(), (uint32_t)hi.origEntry.size());
        why = L"entry readback mismatch"; return false;
    }
    hi.targetVa = targetVa; hi.ok = true; why = L"ok"; return true;
}
