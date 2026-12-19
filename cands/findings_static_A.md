# Static IOCTL triage — batch A (TeeDriver, physX64, xvdd, gameflt, nvpcf, usbaapl64, wintun)

Method: pefile + capstone static analysis (imports, DriverEntry / WDF callbacks, IOCTL switch tables, callee triage, raw opcode scan for `rdmsr`/`wrmsr`/`rdpmc`). RVAs are relative to each PE's ImageBase. No dynamic testing was performed.

**Bottom line:** no driver in this batch exposes a clear arbitrary kernel read/write, physical-memory mapping, or MSR read/write primitive through an IOCTL. Two drivers contain interesting machinery that deserves a second look (xvdd's 86-code `MSFT_XVD` SRB_IO_CONTROL interface; nvpcf's internal MSR/CPUID/RDPMC descriptor interpreter + `\Device\PhysicalMemory` alias mapper), but in both cases the data path is not attacker-controlled via a normal user IOCTL as far as static triage can tell.

---

## 1. TeeDriverW8x64.sys — Intel Management Engine Interface (KMDF, 2020-era build, PDB `...\drivers\TeeDriver\...\TEEDriverW8x64.pdb`)

- **Device:** KMDF device; no `\Device\...` / `\DosDevices\...` string in the binary. Device-add routine (RVA `0x1fac`) loads a WDF device-interface GUID `{55BC022C-955B-4D87-A88D-D3E68CBEB2F4}` (followed by the literal `\CT`) and a `BusClients` name. Opened through that device interface.
- **Dispatch model:** KMDF; the IOCTL code arrives as a parameter to internal request handlers (not a raw `MajorFunction` table), so there is no single `IRP_MJ_DEVICE_CONTROL` RVA. Four IOCTL handler routines were located (each does `cmp <ioctl>, imm32`):
  - `0x28eec`
  - `0x16d40`
  - `0x23b60`
  - `0x24af0`
- **Imports of note:** `MmMapIoSpace`, `MmMapLockedPagesSpecifyCache`, `MmBuildMdlForNonPagedPool`, `IoAllocateMdl`, `WDFLDR!WdfVersionBind`. No `memcpy` to user addresses, no `MmCopyVirtualMemory`, no `ZwMapViewOfSection`, no `ProbeForRead/Write` (KMDF buffers). Raw scan of `.text`: **no `rdmsr`/`wrmsr`/`rdpmc`/`in`/`out` instructions.** `MmMapIoSpace` is only used in device power-up (`0x1d9f8`, maps the MEI PCI BAR, size 0x1000000, unmapped in `0x1d934`), not reachable from IOCTLs.

| IOCTL code | Access/Method | Handler RVA | Observed behavior |
|---|---|---|---|
| `0x8000e000` | any (acc 3) / BUFFERED | `0x28eec` → `0x29504` | WDF-retrieved input/output buffers, small fixed-size request/response (device state / version class) |
| `0x8000e00c` | BUFFERED | `0x28eec` → `0x2933e` | WDF buffers, fixed struct |
| `0x8000e018` | BUFFERED | `0x28eec` → `0x29276` | reads a byte from device context into output buffer (`[devctx+0x2600]`-style, 1 byte) |
| `0x8000e01c` | BUFFERED | `0x28eec` → `0x29018` | WDF buffers; logging + device-context copy |
| `0x8000e004`, `0x8000e010` | BUFFERED | `0x16d40` and `0x23b60` | two request paths (different WDF queue/role); WDF input buffer + length checks via WDF API |
| `0x8000e014` | BUFFERED | `0x23b60` → `0x23d03` | WDF buffers; handler drives a device command and waits on an event |
| `0x8000e140`, `0x8000e144`, `0x8000e148`, `0x8000e14c`, `0x8000e150`, `0x8000e154`, `0x8000e158`, `0x8000e15c`, `0x8000e160`, `0x8000e164`, `0x8000e168`, `0x8000e16c`, `0x8000e170`, `0x8000e174` | BUFFERED | `0x24af0` | MEI/TEE client message transport: `WdfRequestRetrieveInputBuffer` / `OutputBuffer` (via WDF function table), min/max length parameters hard-coded per code (e.g. 9 bytes at `0x24d0b`, 4 bytes at `0x24e52`), then internal ring-buffer send/receive (`0xf318`, `0x160bc`, `0x4b0c`, …). All buffers are WDF-owned kernel copies. |

- **Verdict: NO.** All IOCTLs are `METHOD_BUFFERED`; data is copied through KMDF-retrieved kernel buffers with fixed per-code minimum lengths. No user-supplied address/size is dereferenced as a pointer, no physical-memory mapping or alias, no MSR opcodes anywhere in the image. Confidence: high for "no direct arbitrary R/W / MSR / physmap by design"; the individual TEE message handlers were not exhaustively re-audited for logic bugs (e.g. ring-buffer length arithmetic).

---

## 2. physX64.sys — AGEIA PhysX PPU driver (WDM, 2008, PDB `e:\src\athena\...\physX64.pdb`)

- **Device:** AddDevice at RVA `0xe8dc`: `IoCreateDevice(DeviceName=NULL, DeviceExtensionSize=0x95c0, DeviceType=0xF59, Characteristics=0x100)` → unnamed filter FDO attached to the PhysX PCI device (`IoAttachDeviceToDeviceStack`), then `IoRegisterDeviceInterface` (`0xfafe`) with GUID `{29D2A384-2E47-49B5-AEBF-6962C22BD7C2}` or `{85CFDA8C-1431-4C6F-AC70-125E6EE86BC6}` (selected by OS version). No symbolic link. Reachable via the device interface if a PhysX PPU device is present.
- **`IRP_MJ_DEVICE_CONTROL` handler RVA: `0xa450`** (set in DriverEntry at `0x25150`: `MajorFunction[0x0E]`). Also sets Create=`0x9efc`, Close=`0x9efc`, Read/Write=`0x935c`, PnP=`0xecb4`, Power=`0x10cb4`, SystemControl=`0xd234`.
- **IOCTL conventions:** device type `0xA9EA`, access bits `0` (`FILE_ANY_ACCESS`), **`METHOD_NEITHER`** for all 24 codes. Handler reads `IO_STACK_LOCATION.IoControlCode` (`[Irp->CurrentStackLocation+0x18]` at `0xa531`), `InputBufferLength` at `0xa535`; Type3 input buffer = `IO_STACK_LOCATION+0x20`. Per-request:
  - A size table (`0xd090`) computes the required input length per code; `0xa557` rejects undersized requests.
  - For user callers (`Irp->RequestorMode != KernelMode`) it calls `ProbeForRead(Type3InputBuffer, 4)` + `ProbeForWrite(Type3InputBuffer, InputBufferLength)` and copies the input struct to a stack copy, converting 32-bit pointer fields to 64-bit for WOW64 (`0xccac`), writing back with `0xcf18`.
  - The switch starts at `0xa5b9`/`0xa5d0`.
- **Imports of note:** `ProbeForRead`, `ProbeForWrite`, `IoIs32bitProcess`, `IoAllocateMdl`, `MmBuildMdlForNonPagedPool`, `MmMapLockedPagesSpecifyCache`, `MmUnmapLockedPages`, `MmMapIoSpace`/`MmUnmapIoSpace`, `ObReferenceObjectByHandle`, `ExEventObjectType`, `IoBuildSynchronousFsdRequest`. No `memcpy` import (local `memcpy` at `0x15980`, `memset` at `0x15cd0`). No `rdmsr`/`wrmsr`/`rdpmc` (the `in`/`out` hits are in hardware command helpers at `0x96xx`, not IOCTL-reachable). `MmMapIoSpace` is only used in PnP start (`0xf6f0`, `0x100ca`).
- **MEMORY-MAPPING HELPER:** only `0x4e70` calls `IoAllocateMdl`+`MmBuildMdlForNonPagedPool`+`MmMapLockedPagesSpecifyCache`; it allocates its **own** nonpaged-pool buffer (size from struct `+8` << 15, max 0x100 pages = 16 MB), maps it to user mode, and returns the user VA in struct `+0x10`. User never supplies the physical/virtual address being mapped.

| IOCTL code (all `0xA9EA20xx`, METHOD_NEITHER, FILE_ANY_ACCESS) | Handler block | Observed behavior |
|---|---|---|
| `0xa9ea2007` | `0xac56` | buffer alloc + user-map (`0x4e70`) / unmap class |
| `0xa9ea200b` | `0xab4b` → `0x51bc` | release/lookup a previously returned buffer descriptor by handle; validates index against table count |
| `0xa9ea200f` | `0xaa85` | alloc/free PPU memory resource (`0x34f4`, `0x5344`) |
| `0xa9ea2013` | `0xa97a` | free PPU resource by index (validates via `0x5560`, then `0x4bb4`) |
| `0xa9ea2017` | `0xa82b` | device command via `0x15a0` (fixed 0x58-byte struct, status only) |
| `0xa9ea201b` | `0xa635` | submit command to PPU queue (`0x3928`); optional wait event handle at struct `+0x10` looked up with `ObReferenceObjectByHandle(ExEventObjectType)`; struct validated by `0xd090` |
| `0xa9ea201f` | `0xad6e` | alloc/map buffer (`0x4e70`) + queue submit (`0x3b54`) |
| `0xa9ea2023` | `0xb4e8` | query/free resource (`0x5798`-class helpers) |
| `0xa9ea2027` | `0xb2ac` | resource/state query |
| `0xa9ea2037` | `0xb140` | register access helper (`0xd744`: copies bounded data into a temp pool buffer, `KeSynchronizeExecution` hardware access, copies back) — source pointer is the probed user Type3 buffer |
| `0xa9ea203b` | `0xaf85` | "submit synchronous FSD request / register access": probes buffer ptr (`[struct+0x10]`) with len (`[struct+0x18]`), then `0xde84` (builds `IRP_MJ_PNP` request to attached device) or `0xd744` (register access) |
| `0xa9ea2043` | `0xaeca` | status/query class |
| `0xa9ea2047` | `0xb603` | status/query class |
| `0xa9ea2053` | `0xbc0f` | uses `0xe138` (`0xd744` register accesses) |
| `0xa9ea205b` | `0xbaee` | uses `0xe138`, `0x22a8` |
| `0xa9ea206b` | `0xb972` | resource/status class |
| `0xa9ea2073` | `0xb7db` | status/query class |
| `0xa9ea2077` | `0xb6ed` | status/query class |
| `0xa9ea2083` | `0xbd34` | status/query class |
| `0xa9ea2087` | `0xcb86` | status/query class |
| `0xa9ea208b` | `0xc9da` | writes fixed strings into user buffer `[struct+8]` (len `[struct+0x10]`, requires ≥0x13) after `ProbeForWrite` |
| `0xa9ea2093` | `0xc8ec` | collects telemetry/stats into struct |
| `0xa9ea2097` | `0xc041` | "get info" switch on `[struct+8]` (0..7), copies from device context into `[struct+0x10]` user buffer after `ProbeForWrite([struct+0x10], [struct+0xc])` |
| `0xa9ea209b` | `0xbf63` | reset/run control via `0xe59c` + `0x6710` |

- **Verdict: NO.** Every user-supplied pointer is either the Type3 input buffer itself (validated with `ProbeForRead`/`ProbeForWrite` + length table) or an event handle checked with `ObReferenceObjectByHandle`. There is no copy into/out of a caller-specified kernel address, no physical-memory mapping from user input, no MSR access. Caveat: hardware-facing helpers (`0xd744`, `0xde84`, `0x5344`) were triaged, not exhaustively audited for logic bugs; the driver requires a PhysX PCI device to be loaded/bound for AddDevice to run.

---

## 3. xvdd.sys — Microsoft Xbox virtual disk / storage miniport (StorPort miniport; PDB `xbox\lnm\storage\xvs\xvd\xvdd`)

- **Nature:** StorPort miniport (`StorPortInitialize` at `0xe633c`). No `IoCreateDevice`; creates ArcName symbolic links (`\ArcName\vbi(0)vdisk(0)`, `\Device\Harddisk%ld\Partition0`, etc., RVA `0x35780`) and relies on StorPort's adapter device. DriverEntry `0xe6000` hooks all `DriverObject->MajorFunction[0..0x1b]` with a thunk `0x35460` → `0x383b0`, which dispatches to StorPort's saved original handlers (except `IRP_MJ_SHUTDOWN` special-case). **No classic custom `IRP_MJ_DEVICE_CONTROL`.**
- **Real user-reachable control surface:** miniport `HwStartIo` at **RVA `0x35980`** (StorPort miniport config passed at `0xe633c`). For SRB function `0x02` (`SRB_FUNCTION_IO_CONTROL`, i.e. user sends **`IOCTL_SCSI_MINIPORT` = `0x0004D008`** to the adapter) it calls **`0x5e444`**.
  - `0x5e444` reads the SRB data buffer as `SRB_IO_CONTROL`: requires `HeaderLength == 0x1c`, `Signature == "MSFT_XVD"` (checked in `0x62b6c`), `Length >= table_entry.required_len`.
  - Special codes: `0x7800000c` → returns header/signature info (HeaderLength must be 0x1c, writes "MSFT_XVD"); `0x780000d8` and `0x7800014c` → `0x2d410` (returns `STATUS_NOT_IMPLEMENTED`).
  - All other codes are matched against a static table of **86 entries** at RVA `0x8a160` (stride 0x28: `{ControlCode, u32, required_len, 0, handler_va, ...}`), then `handler(payload = SRB_IO_CONTROL+0x1c, length = SRB_IO_CONTROL.Length, 0)` is invoked (via CFG guard thunk `0xe26b0`).
- **Control codes (0x78000000 range; all via IOCTL_SCSI_MINIPORT with "MSFT_XVD" signature):**
  `0x78000004, 08, 10, 18, 1c, 20, 24, 28, 2c, 30, 34, 38, 3c, 40, 44, 48, 50, 54, 78, 7c, 80, 84, 88, 8c, 90, 94, 9c, a0, a4, a8, ac, b0, b4, b8, bc, c0, c4, cc, d0, d4, d8, dc, e0, e4, e8, ec, f0, f4, f8, fc, 100, 104, 108, 10c, 110, 114, 118, 130, 134, 138, 13c, 140, 14c, 150, 154, 158, 15c, 164, 168, 16c, 170, 174, 17c, 180, 184, 188, 18c, 190, 194, 198, 1a4, 1a8, 1ac, 1b0, 1b4, 1bc, 1c8, 1cc`. Handler RVAs range `0x22220`–`0x71360` (many shared stubs; `0x2d410` = not implemented; `0x5f9e0` = returns 0; `0x2bf90` = returns 0).
  - Sample handlers triaged: `0x606a0` (`0x78000018`) copies a fixed 0x26 bytes from an XVD volume object into the payload; `0x610b0` (`0x780000f4`) copies up to 0x400 bytes from a pool buffer into payload after bounds checks; `0x60be0` (`0x7800002c`) queries XVD state and runs a SCSI/DMA transfer through `0x3b400` using **internally allocated** buffers; `0x61f30` (`0x78000040`) does wide-string path comparisons; `0x5e980`, `0x5ea10`, `0x5ea30`, `0x5ec80`, `0x5f1b0`, etc. manage XVD host/disk objects. Buffers are kernel `SystemBuffer` copies (IOCTL_SCSI_MINIPORT is METHOD_BUFFERED). No `ProbeForRead/Write` imports; MDL-building helper `0x3b400` (`IoAllocateMdl`+`MmProbeAndLockPages`) is called from handlers with pool buffers.
- **Verdict: NO** (with caveat). Extensive private IOCTL surface, but all payloads are kernel-copied buffered data; no handler triaged dereferences a payload-supplied address, maps physical memory, or executes MSR/port I/O. Not exhaustively audited — 86 handlers, only ~15 triaged; if a later pass wants to dig, the most complex are `0x621b0` (`0x78000030`), `0x62810` (`0x78000110`), `0x60a60`, `0x60e50`, `0x61f30`, and the `0x71340/0x71360` group.

---

## 4. gameflt.sys — Microsoft Gaming filter driver (minifilter)

- **Nature:** file-system minifilter (`FltRegisterFilter`, `FltStartFiltering`, `FltCreateCommunicationPort`, `FltSendMessage`). No `IoCreateDevice`, no symbolic link, no `IRP_MJ_DEVICE_CONTROL` handler (the only entries set are minifilter registration callbacks and process-notify callbacks).
- **User surface:** only the minifilter communication port (`FilterSendMessage`), not IOCTLs.
- **Verdict: NO.** No device IOCTL interface at all; comm-port message handlers are not classic IOCTL primitives and were not pursued (task scoped to IOCTLs). No `rdmsr`/`wrmsr`; no physical memory imports.

---

## 5. nvpcf.sys — NVIDIA Platform Controllers and Framework, r590 (32.0.15.9071), KMDF ACPI platform driver

- **Device / role:** KMDF PnP driver for `ACPI\NVDA0820` (NVIDIA Dynamic Boost / platform controller). `DriverEntry` `0x2c60` → `WdfDriverCreate` with `EvtDriverDeviceAdd` at `0x2d30`. No `\Device\...` name in strings; it **opens** `\Device\NvAdminDevice` (`IoGetDeviceObjectPointer` via helper `0x1690`, called from worker `0x36c0`/`0x3c2d`/`0x3d54`/`0x4232`/`0x44c9`) and is a *client* of that device, not its creator. Windows visible via WDF/ACPI device stack, not a custom control device.
- **IOCTL dispatch:** none found. Exhaustive immediate scan of `.text` for CTL_CODE-shaped `cmp/mov/sub/add` constants (device type 0x8000–0xffff and any 32-bit immediate ≥ 0x10000000) turned up **zero** IOCTL codes and no IOCTL switch; no EvtIoDeviceControl-style callback with an IOCTL switch. All communication with the GPU/admin side is outbound IRPs to `\Device\NvAdminDevice`.
- **Notable internals (not user-reachable as far as static analysis shows):**
  - **MSR/CPUID/RDPMC primitives**: `rdmsr` at `0x29cd0` (returns value in RAX, SEH-wrapped) and `0x29ce0` (to pointer), `wrmsr` at `0x29d00`, `rdpmc` at `0x29d20`, `cpuid` at `0x29c80`. Called only from the descriptor interpreter at **`0x1cdb0`** (opcode switch on `[desc+9]` 0..5: WRMSR / RDMSR / RDPMC / RDTSC / CPUID / ?), which evaluates platform descriptor tables read from firmware/driver configuration (count at `[tbl+0x34]`, entries at `[tbl+0x38]`), entered from the platform init/mode engine (`0x1c1e8`, `0x1dc55`, `0x24340` funclets; modes 0x100/0x200/0x300 set up at `0x20ab0`). No direct call path from any request/IOCTL buffer was found.
  - **`\Device\PhysicalMemory` mapping**: helper `0x50c0` opens `\Device\PhysicalMemory` (`ZwOpenSection` access `0xf001f`) and maps a view with `ZwMapViewOfSection`; its only caller `0x2018f` maps the physical address returned by `MmGetPhysicalAddress` for its **own** `MmAllocateContiguousMemorySpecifyCache` allocation (a self-alias/copy helper `0x1fd48`/`0x2018f`/`0x1fd48`-family), not a user-supplied physical address.
- **Verdict: NO** for direct user IOCTL primitives (no IOCTL interface exists in this driver). **Uncertainty / follow-up:** the MSR descriptor interpreter and `\Device\PhysicalMemory` mapper are real, high-value primitives if any path (ACPI/WMI method, registry/firmware config table, or an admin-device IRP handler in another component) lets user data reach the descriptor table; that was not established here. Confidence: moderate-high that nvpcf itself exposes no IOCTL.

---

## 6. usbaapl64.sys — Apple iPod USB audio driver (WDM filter, 2019/2020 build)

- **Devices:**
  - Unnamed filter FDO created in AddDevice `0x6738` (`IoCreateDevice(Type=0x22, Characteristics=0x80, Name=NULL)`, ext magic `0x4f444661` "aFDO") attached to the iPod USB stack; registers a device interface.
  - Named device **`\Device\IPOD`** (constructed at `0x4e54`: `"\Device\IPOD"` at `0xa5a0` + number via `RtlIntegerToUnicodeString`, `IoCreateDevice` at `0x505a`, PDO-style ext magic `0x4f445061` "aPDO").
- **Dispatch:** DriverEntry `0x1008` initially points all major functions at `0x11dc`; `0x11dc` selects a per-major-function table by device-extension magic: FDO table at `0xd2b8`, PDO table at `0xd478` (entries are 16 bytes, slot = VA of handler; raw table values are ImageBase+0x10000).
  - **FDO `IRP_MJ_DEVICE_CONTROL` handler RVA: `0x1350`**
  - **PDO `IRP_MJ_DEVICE_CONTROL` handler RVA: `0x7a80`** — immediately forwards to the lower device (`IofCallDriver` on `[devctx+0x88]`), just a pass-through.
- **FDO DeviceControl `0x1350` table:** all `METHOD_BUFFERED`, device type `0x2200`, access bits from code (`FILE_ANY_ACCESS` for these: all have access=0), input/output via `Irp->AssociatedIrp.SystemBuffer` (`[irp+0x18]`), lengths at `IO_STACK+0x10/0x8`.

| IOCTL code | Handler / callee | Observed behavior |
|---|---|---|
| `0x220000` | `0x1350`→`0x93f8`→`0x94eb` | requires out len ≥ 4; writes `{u16 1, u16 0}` (16-bit version) |
| `0x220004` | →`0x94c7` | copies device-extension buffer at `[devctx+0x200]` (len = byte `[ptr]`) to SystemBuffer if OutLen ≥ len |
| `0x220008` | →`0x94b1` | copies `[devctx+0x1f0]` (len = word `[ptr+2]`) to SystemBuffer if OutLen ≥ len |
| `0x22000c` | →`0x947c` | sends internal IOCTL `0x220013`, checks status bit 2, then internal `0x220007` |
| `0x220010`, `0x220014` | `0x93f8` default | no-op success |
| `0x2200a0` | `0x7d20` (r8=0) | builds/sends internal IRP to lower device, pool alloc, completion routine |
| `0x2200a4` | `0x7e78` (r8=1) | looks up USB pipe/endpoint info by index in device context; reads from fixed `[r8+...]` table into SystemBuffer (checks In/Out ≥ 0x18) |
| `0x2200a8` | `0x88d0` (r8=1) | small status/config handler |
| `0x2200ac` | `0x7f50` | ANSI-string conversion + copy of fixed device strings to SystemBuffer |
| `0x2200b0` | inline `0x1445` | returns 16 bytes `{1, 0x43, 1, 0}` (checks In≥0x10, Out≥0x10) |
| `0x2200b4` | inline `0x155f` | returns dword `[devctx+0x228]` (checks In/Out ≥ 4) |
| `0x2200b8` | inline `0x152e` | copies 0x4c bytes from `[devctx+0x2c8]` to SystemBuffer (checks In/Out ≥ 0x4c) |
| `0x2200bc` | inline `0x14e4` | returns dword `[devctx+0x94]` or `[+0x98]` (checks In/Out ≥ 4) |
| `0x2200c0` | `0x8504` | device relations / string helpers |
| `0x2200c4`, `0x2200c8` | `0x7e78`/`0x88d0` (r8=2) | as above with index 2 |
| `0x2200cc` | inline `0x159c` | checks 7-byte input equals `"USBAAPL"`, then sends internal IOCTL `0x22001f` (`0x191c`) with no buffers |
| `0x2200d0` | `0x8698` | lower-driver request / async helper |
| `0x2200d4` | inline `0x1630` | copies 16 bytes from `[devctx+0x710]` to SystemBuffer (OutLen≥0x10) |
| `0x2200d8` | inline `0x1625`/`0x161a` | variants of `0x7e78`/`0x88d0` with r8=2 |
| `0x2200dc` | `0x8b2c` | internal request helpers (`0x8c98`, `0x8edc`) |
| others | `0x1610` → `0x8b2c` | default |

- **Verdict: NO.** Buffered IOCTLs only; all copies use `SystemBuffer` with explicit input/output length checks; any pointer fields are internal. PDO DeviceControl is a pass-through. No MSR/physmap/arbitrary-address helper.

---

## 7. wintun.sys — WireGuard Wintun NDIS 6 miniport (0.14)

- **Nature:** NDIS miniport (`NdisMRegisterMiniportDriver`; DriverEntry `0x7300`). No `IoCreateDevice`, no symbolic link, no `IRP_MJ_DEVICE_CONTROL` dispatch, no `IoBuildDeviceIoControlRequest`. Imports are NDIS + kernel primitives (`MmProbeAndLockPages`, `MmMapLockedPagesSpecifyCache`, `IoBuildPartialMdl`, `PsLookupProcessByProcessId`, `KeStackAttachProcess`, etc.) used for its packet ring / process-attach read-write of adapter buffers.
- **Control surface:** NDIS OIDs and the NDIS device stack (userspace talks to it via the Wintun DLL over NDIS ioctls handled by NDIS.SYS, not a driver-owned IOCTL). No CTL_CODE switch present; only `0xc0000510` NTSTATUS constant appears.
- **Verdict: NO.** No custom IOCTL interface in the driver; no MSR/physmap primitives. Its MDL mapping functions operate on its own ring buffers.

---

### Cross-driver notes
- Raw `.text` opcode scan: only `nvpcf.sys` contains `rdmsr`/`wrmsr`/`rdpmc` (`0x29cd0`, `0x29ce0`, `0x29d00`, `0x29d20`) plus `cpuid` (`0x29c80`); `physX64.sys` contains legacy `in`/`out` inside PPU helpers. All other drivers: none.
- `MmMapIoSpace` appears only in `TeeDriverW8x64.sys` (BAR map in D0Entry, `0x1d9f8`) and `physX64.sys` (PnP resource map, `0xf6f0`/`0x100ca`), neither IOCTL-reachable.
- `\Device\PhysicalMemory` + `ZwMapViewOfSection` appears only in `nvpcf.sys` (`0x50c0`, only caller maps the driver's own contiguous allocation).
