// hookblob.c — freestanding kernel-cave post-hook logic. Compiled to raw position-independent .text (no imports, no libc).
// Entry: u64 HookBlob(Ctx* c /*rcx*/, u64 a1 /*rdx*/, u64 a2 /*r8*/, u64 a3 /*r9*/, u64 a4 /*[rsp+0x28]*/, u64 retval /*[rsp+0x30]*/)
// a1..a4 are the original function arguments (rcx, rdx, r8, r9); retval is the original function's return value.
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
#define HOOKCTX_MAGIC 0x4B484350u
struct PtSlotBlob { char serial[24]; char fw[10]; char model[44]; char pad[2]; };
struct HookCtxBlob {
    u32 magic; u32 kind; volatile u32 calls; volatile u32 patched;
    u32 slotCount; u32 mode; struct PtSlotBlob slots[8];
    u32 lastLen; u32 lastCmd; u32 lastOff; u32 lastStatus;
};
enum { HK_ATA = 0, HK_SCSI = 1, HK_NVME = 2 };

static void copy_pad(char* dst, u32 dstLen, const char* src, u32 srcLen) {
    for (u32 i = 0; i < dstLen; i++) dst[i] = (i < srcLen && src[i]) ? src[i] : ' ';
}
static int mem_eq(const u8* a, const char* b, u32 n) {
    for (u32 i = 0; i < n; i++) { if (!b[i]) return i == n; if (a[i] != (u8)b[i]) return 0; }
    return 1;
}
static struct PtSlotBlob* slot_for(struct HookCtxBlob* c, u64 key) {
    u32 n = c->slotCount; if (n < 1) n = 1; if (n > 8) n = 8;
    u32 idx = (u32)((key >> 4) % n);
    return &c->slots[idx];
}

__attribute__((ms_abi)) u64 HookBlob(struct HookCtxBlob* c, u64 a1, u64 a2, u64 a3, u64 a4, u64 ret) {
    if (!c || c->magic != HOOKCTX_MAGIC) return ret;
    c->calls++;
    // target-specific payload patching is filled in below (ATA / SCSI / NVMe)
    return ret;
}
