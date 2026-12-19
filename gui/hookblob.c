// hookblob.c — freestanding kernel-cave hook logic. Compiled to raw position-independent .text
// (no imports, no libc, no SSE/MMX — integer registers only so no nonvolatile vector state is touched).
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
#define HOOKCTX_MAGIC 0x4B484350u
struct PtSlotBlob { char serial[24]; char fw[10]; char model[44]; char pad[2]; };
struct HookCtxBlob {
    u32 magic; u32 kind; volatile u32 calls; volatile u32 patched;
    u32 slotCount; u32 mode; struct PtSlotBlob slots[8];
    u32 lastLen; u32 lastCmd; u32 lastOff; u32 lastStatus;
};
enum { HK_ATA = 0, HK_SCSI = 1, HK_NVME = 2, HK_SCSI_EX = 3, HK_SCSI_CP = 4 };

static u8* rd_ptr(u8* p) { return (u8*)(*(u64*)p); }
static u32 rd_u32(u8* p) { u32 v; for (int i = 0; i < 4; i++) ((u8*)&v)[i] = p[i]; return v; }
static u16 rd_u16(u8* p) { return (u16)(p[0] | ((u16)p[1] << 8)); }

static void put_ascii(char* dst, u32 n, const char* src, u32 slen) {
    for (u32 i = 0; i < n; i++) dst[i] = (i < slen && src[i]) ? src[i] : ' ';
}
// ATA IDENTIFY strings are byte-swapped inside each 16-bit word.
static void put_ata(char* dst, u32 n, const char* src, u32 slen) {
    for (u32 i = 0; i + 1 < n; i += 2) {
        char a = (i < slen && src[i]) ? src[i] : ' ';
        char b = (i + 1 < slen && src[i + 1]) ? src[i + 1] : ' ';
        dst[i] = b; dst[i + 1] = a;
    }
}
// Rewrites INQUIRY response data. evpd/page come from the request CDB. Returns 1 if modified.
static int patch_inquiry(u8* data, u32 len, struct PtSlotBlob* sl, u32 evpd, u32 page) {
    if (!data) return 0;
    if (evpd) {
        if (page != 0x80) return 0;                       // Unit Serial Number VPD page
        if (len < 5 || data[1] != 0x80) return 0;
        u32 plen = data[3]; if (plen > len - 4) plen = len - 4; if (!plen) return 0;
        u8 last = data[4 + plen - 1];
        for (u32 i = 0; i < plen; i++) data[4 + i] = (i < 24 && sl->serial[i]) ? (u8)sl->serial[i] : (u8)' ';
        if (last == 0 && plen > 1) data[4 + plen - 1] = 0;
        return 1;
    }
    // standard INQUIRY (36+ bytes): byte0 peripheral type; Vendor@8 (8), Product@16 (16), Revision@32 (4)
    if (len < 36) return 0;
    if ((data[0] & 0x1F) != 0) return 0;
    data[8] = 'S'; data[9] = 'P'; data[10] = 'U'; data[11] = 'F'; data[12] = 'M'; data[13] = 'E'; data[14] = ' '; data[15] = ' ';
    for (u32 i = 0; i < 16; i++) data[16 + i] = (sl->model[i]) ? (u8)sl->model[i] : (u8)' ';
    for (u32 i = 0; i < 4; i++) data[32 + i] = (sl->fw[i]) ? (u8)sl->fw[i] : (u8)' ';
    return 1;
}

__attribute__((ms_abi)) u64 HookBlob(struct HookCtxBlob* c, u64 a1, u64 a2, u64 a3, u64 a4, u64 ret) {
    if (!c || c->magic != HOOKCTX_MAGIC) return ret;
    c->calls++;
    struct PtSlotBlob* sl = &c->slots[0];
    if (c->kind == HK_SCSI) {
        // post-hook on PortPassThroughMarshalResultsFromSrb (classic SCSI_PASS_THROUGH / _DIRECT): a2 = SRB
        u8* srb = (u8*)a2; if (!srb) return ret;
        u8* data = rd_ptr(srb + 0x18); u32 len = rd_u32(srb + 0x10); u8* cdb = srb + 0x48;
        u8 op = cdb[0]; c->lastLen = len; c->lastCmd = op;
        if (op == 0x12) { if (patch_inquiry(data, len, sl, cdb[1] & 1, cdb[2])) c->patched++; }
        else if (op == 0xA1 && (cdb[2] == 0xEC || cdb[2] == 0xA1) && len >= 512 && data) {
            put_ata((char*)data + 20, 20, sl->serial, 20); put_ata((char*)data + 46, 8, sl->fw, 8); put_ata((char*)data + 54, 40, sl->model, 40); c->patched++;
        }
    } else if (c->kind == HK_SCSI_EX) {
        // post-hook on PortPassThroughExMarshalResultsFromSrbEx (SCSI_PASS_THROUGH_EX): a1 = IRP
        u8* irp = (u8*)a1; if (!irp) return ret; u8* sb = rd_ptr(irp + 0x18); if (!sb) return ret;
        u8* cdb = sb + 0x38; u32 len = rd_u32(sb + 0x24); u64 off = rd_u32(sb + 0x30); u8* data = sb + off;
        u8 op = cdb[0]; c->lastLen = len; c->lastCmd = op;
        if (op == 0x12) { if (patch_inquiry(data, len, sl, cdb[1] & 1, cdb[2])) c->patched++; }
    } else if (c->kind == HK_SCSI_CP) {
        // post-hook on classpnp ClasspDeviceSendIoctlPassThrough (classic SCSI_PASS_THROUGH 0x4D004): a2 = IRP
        u8* irp = (u8*)a2; if (!irp) return ret; u8* sb = rd_ptr(irp + 0x18); if (!sb) return ret;
        u8* cdb = sb + 0x24; u32 len = rd_u32(sb + 0x0C); u64 off = *(u64*)(sb + 0x18); u8* data = sb + off;
        u8 op = cdb[0]; c->lastLen = len; c->lastCmd = op;
        if (op == 0x12) { if (patch_inquiry(data, len, sl, cdb[1] & 1, cdb[2])) c->patched++; }
    } else if (c->kind == HK_ATA) {
        // post-hook on RaUnitAtaPassThroughIoctl: a2 = IRP, a3 = isDirect
        u8* irp = (u8*)a2; if (!irp) return ret; u8* sb = rd_ptr(irp + 0x18); if (!sb) return ret;
        u8 cmd = sb[0x2E]; u16 flags = rd_u16(sb + 2); u32 len = rd_u32(sb + 8);
        c->lastLen = len; c->lastCmd = cmd;
        if (cmd == 0xEC && (flags & 2) && len >= 512) {
            u64 off = *(u64*)(sb + 0x18); u8* data = a3 ? (u8*)off : (sb + off);
            if (data) {
                put_ata((char*)data + 20, 20, sl->serial, 20); put_ata((char*)data + 46, 8, sl->fw, 8); put_ata((char*)data + 54, 40, sl->model, 40);
                c->patched++;
            }
        }
    } else if (c->kind == HK_NVME) {
        // pre-hook on NVMe storage-protocol-command completions: a2 = &req*
        u8* req = a2 ? rd_ptr((u8*)a2) : (u8*)0; if (!req) return ret;
        u8* irp = rd_ptr(req + 0x1058); if (!irp) return ret; u8* sb = rd_ptr(irp + 0x18); if (!sb) return ret;
        u8 op = sb[0x50]; u32 cns = rd_u32(sb + 0x78) & 1; u32 dlenUser = rd_u32(sb + 0x24);
        c->lastLen = dlenUser; c->lastCmd = op;
        if (op != 0x06 || dlenUser < 0x1000) return ret;
        u8* dma = rd_ptr(req + 0x1040); u32 dlen = rd_u32(req + 0x1098);
        if (!dma || dlen < 0x1000) return ret;
        if (cns) {
            put_ascii((char*)dma + 4, 20, sl->serial, 20); put_ascii((char*)dma + 24, 40, sl->model, 40); put_ascii((char*)dma + 64, 8, sl->fw, 8);
        } else {
            for (u32 i = 0; i < 16; i++) dma[0x68 + i] = (u8)((u8)sl->serial[i % 20] ^ (0x40 + i * 7));
            for (u32 i = 0; i < 8; i++) dma[0x78 + i] = (u8)((u8)sl->serial[(i * 3) % 20] ^ (0x11 + i * 5));
        }
        c->patched++;
    }
    return ret;
}
