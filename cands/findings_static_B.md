# Static findings B — 14 WHQL candidates (IOCTL primitive audit)

Scope: static PE/Capstone audit of the 14 drivers staged in `cands/` for any IOCTL reachable from
user mode that gives a spoofer: arbitrary kernel read/write from/to a user-supplied address,
physical-memory mapping (MmMapIoSpace / MmMapLockedPages of attacker-chosen PFN /
`\Device\PhysicalMemory` view), MSR access (rdmsr/wrmsr), or physical-address translation.

Method: `pefile` imports/strings + `capstone` disassembly of executable sections and `.pdata`
function ranges; DriverEntry / WDF queue-config (WDF_IO_QUEUE_CONFIG: Size=0x60, EvtIoRead@0x18,
EvtIoDeviceControl@0x28) / WDM MajorFunction[IRP_MJ_DEVICE_CONTROL] (DRIVER_OBJECT+0xE0) recovery;
handler disassembly and CTL_CODE extraction. No dynamic testing was done.

Result: **no driver among the 14 exposes any of the sought primitives (all verdict NO).**
No inline `rdmsr`/`wrmsr` instructions exist in any of the 14 images (only data-disassembly
false positives). The only physical-memory/mapping code is on firmware/ACPI-owned addresses
(bertreader, UcmCxUcsiNvppc) or on the driver's own MDLs (NDIS/TAP/WDF buffer mapping).

| # | Driver | Device / symlink | DeviceControl RVA | Verdict |
|---|--------|------------------|-------------------|---------|
| 1 | bertreader.sys | `\DosDevices\Global\bertreader` (WDF, read-only queue) | — (no IOCTL handler; EvtIoRead 0x2A90) | NO |
| 2 | IntcDAud.sys | KS/portcls audio adapter (no control device) | — | NO |
| 3 | logi_joy_hid_filter.sys | HID filter (no named control device created here) | 0x1E80 | NO |
| 4 | netaapl64.sys | NDIS miniport (no control device) | — | NO |
| 5 | UcmCxUcsiNvppc.sys | `\DosDevices\Global\Nvppc[%d]` (UcmCxUcsi transport) | internal only (0x1AD0 for IRP_MJ_INTERNAL_DEVICE_CONTROL) | NO |
| 6 | tap-pia-0901.sys | `\Device\Global\<name>` + `\DosDevices\Global\<name>` (NDIS) | 0x80D0 | NO |
| 7 | tapexpressvpn.sys | same TAP-Windows6 pattern (ExpressVPN TAP) | 0x80D0 | NO |
| 8 | tapprotonvpn.sys | same TAP-Windows6 pattern (ProtonVPN TAP) | 0x80D0 | NO |
| 9 | rt640x64.sys | `\Device\RealTekCard<id>` / `\DosDevices\RealTekCard<id>` (NDIS) | 0x108450 (IRP_MJ_DEVICE_CONTROL path @0x108596) | NO |
| 10 | wireguard.sys | `\Device\WireGuard*` (NDIS + WDM control device) | 0x137E0 | NO |
| 11 | nvvhci.sys | Virtual USB HCI (WDM, IoCreateDevice) | 0x9190 | NO |
| 12 | logi_lamparray.AMD64.sys | `LampArray Support Virtual Device` (WDF) | 0x1050 (→ vtable dispatch 0x6270) | NO |
| 13 | pelusblf.sys | `\Device\PrimaxUSBMouseLowFilterDriver` + `\DosDevices\PrimaxUSBMouseLowFilterDriver` | 0x68D8 (via default dispatch 0x1008) | NO |
| 14 | phidmice.sys | `\Device\LEUSBMouseLowFilterDriver` + `\DosDevices\LEUSBMouseLowFilterDriver` | 0x6800 (via default dispatch 0x1008) | NO |

---

## 1. bertreader.sys — Intel Boot Error Record Reader Driver (WDF) — VERDICT: NO

- EntryPoint RVA `0x2E50`. WDF client (`WdfVersionBind` at 0x2EE1, FxDriverEntry `0x8000`).
  EvtDriverDeviceAdd `0x79D0`; device/queue setup `0x7000`/`0x7A44`.
- Name: `\DosDevices\Global\bertreader` (UTF-16 at RVA `0x7E50`, built at `0x7000`).
- Queue config built at `0x7A44` (`WDF_IO_QUEUE_CONFIG` Size=0x60): DispatchType=Parallel,
  PowerManaged=WdfUseDefault, DefaultQueue=TRUE, **EvtIoRead = 0x2A90**; EvtIoDeviceControl = NULL.
  There is **no IOCTL surface**.
- `EvtIoRead 0x2A90` → `0x2010`:
  - gets device context (`WdfObjectGetTypedContextWorker`, context-type-info at 0x5000 / global 0x5018)
  - ctx is filled by `0x1034`: `ZwQuerySystemInformation(SystemFirmwareTableInformation=0x4C,
    provider 'IPCA' (0x41435049), table 'BERT' (0x54524542))` (calls at `0x10B5`, `0x12BB`) — the
    ACPI Boot Error Record Table from firmware. Fields `[ctx+0x24]`=length, `[ctx+0x28]`=physical address.
  - `0x1E04` validates the range by opening `\Device\PhysicalMemory` (string RVA 0x3900),
    `ZwOpenSection`/`ZwMapViewOfSection`, then maps with `MmMapIoSpaceEx(phys, len, 2)`,
    `memcpy(outbuf+0x30, mapped, len)` (memcpy `0x3400`), `MmUnmapIoSpace`.
- Verdict NO: only primitive is a **read of the firmware-defined BERT crash record physical range**
  into the caller's read buffer. Address/length are not user-controlled (firmware ACPI table only);
  no write path, no MSR, no arbitrary address.

## 2. IntcDAud.sys — Intel Display Audio miniport (portcls) — VERDICT: NO

- EntryPoint RVA `0x9B000`. Port-class miniport: imports `PcAddAdapterDevice`, `PcRegisterSubdevice`,
  `PcNewPort`, `PcDispatchIrp`, `IoRegisterDeviceInterface`; **no `IoCreateDevice`**.
- `MmMapLockedPagesSpecifyCache`, `MmAllocatePagesForMdlEx`, `MmFreePagesFromMdl` are used for
  audio DMA/wave cyclic buffers (portcls/KS), not user address translation.
- No custom DeviceControl dispatch: IOCTLs reaching the driver are KS property/format requests
  handled through portcls (`PcDispatchIrp`). Only large immediates in the image are HDA verb
  constants (`0x226124`, `0x22E014`), not CTL_CODEs.
- Verdict NO. (Static only; KS/portcls standard property surface not exhaustively modelled.)

## 3. logi_joy_hid_filter.sys — Logitech joystick HID filter (WDM) — VERDICT: NO

- EntryPoint RVA `0xD180`. DriverEntry sets `DriverObject->MajorFunction[0x0E] = 0x1E80` at `0xD15E`
  (also `[0x100]=0x2230`, `[0x68]=0x1C60`, plus IRP_MJ_PNP-style entry `[0x148]?`).
- **DeviceControl handler RVA `0x1E80`.**
- Handler logic:
  - `IoControlCode = IOSL+0x18`; computes `x = (code>>2)&0xFFF`; if `(x&0xF00)==0x900` then
    `x = (x & 0x70FF) | 0x8000`; accepts iff `x == 0x8021`.
    ⇒ `x0 = 0x921` ⇒ Access = FILE_ANY_ACCESS (0), Function = `0x921`, **DeviceType arbitrary**,
    Method arbitrary: code matches `0x????2484`..`0x????2487` (i.e. `(DT<<16)|0x2484|method`).
  - Requires `Irp->SystemBuffer != NULL` and `OutputBufferLength >= 0x288` (METHOD_BUFFERED).
  - Copies a fixed `0x288`-byte entry out of an internal 8-slot ring buffer (ctx+0x1A0) into
    `Irp->SystemBuffer`; slot bookkeeping via spinlock/`cmpxchg`; allocates a request object
    (`ExAllocatePoolWithTag` tag `'TVEN'`) to pend requests when the ring is empty
    (`STATUS_PENDING`).
  - All other codes: forwarded unchanged to lower HID driver (`IofCallDriver`).
- Verdict NO: fixed-size structured HID/vendor report retrieval, no user-supplied pointer,
  no physical memory / MSR.

## 4. netaapl64.sys — Apple Mobile Device Ethernet (NDIS miniport) — VERDICT: NO

- EntryPoint RVA `0x2920` (KMDF stub wrapper → `NdisMRegisterMiniportDriver`).
- Imports only NDIS miniport, USBD and KMDF-loader APIs. **No `IoCreateDevice`,
  `NdisRegisterDeviceEx`, `IoCreateSymbolicLink`** → no user-mode IOCTL device surface.
- `MmMapLockedPagesSpecifyCache` is used on its own RX/TX MDLs.
- Verdict NO (only NDIS OIDs; not audited individually — standard miniport OID handlers, no CTL_CODEs).

## 5. UcmCxUcsiNvppc.sys — NVIDIA UCSI (USB Type-C) transport/client — VERDICT: NO

- EntryPoint RVA `0xE390`; KMDF + UcmCxUcsi class-extension client (FxStub bind style; Wdf API
  function pointers resolved at runtime into .data at 0x9F5xx-0xA02xx).
- Device names: `\DosDevices\Global\Nvppc` (RVA 0xAB9E0) and `\DosDevices\Global\Nvppc%d`
  (RVA 0xABA20); built/created in PAGE function `0xA2660` (WDF device/interface setup).
- Callback set wired in `0xA2660`: 0x1890, 0x1A00, 0x1AD0, 0x1D60, 0x1E00, 0x1EA0, 0x1F40,
  0x1FE0, 0x2080, 0x2120, plus PAGE callbacks 0xA3930, 0xA3D20, 0xA3F00, 0xA42C0, 0xA4660,
  0xA4750, 0xA4800.
- `0x1AD0` is an IRP_MJ_INTERNAL_DEVICE_CONTROL handler (checks MajorFunction byte == 0x0F):
  handles internal IOCTLs `0x80012400` (disc 0x8001, func 0x900, METHOD_BUFFERED, ANY) and
  `0x800F603C` (UCSI internal command; payload contains (ptr,len) pair validated against the
  UcmCxUcsi transport GUIDs at 0x102D8/0x102E0 before forwarding to the class extension).
  These are kernel-internal UcmCxUcsi transport requests, **not user-mode CTL_CODEs**.
- `MmMapIoSpaceEx` (call at `0xA4FE7` in helper `0xA4F70`, protect=0x204) is called only from
  `0xA3A98` inside PAGE function `0xA3930` while walking PnP/ACPI resource descriptors
  (CM_RESOURCE_LIST, descriptor type byte==2) → maps the UCSI firmware mailbox/register block at
  firmware-supplied physical address. No user-controlled address/length.
- No CTL_CODE comparisons in the 1..0xFFFF file-device range were found in any executable section.
- Verdict NO. Uncertainty: WDF/UcmCx callback roles inferred statically; the user-mode device
  `\DosDevices\Global\Nvppc` appears to exist for internal NVIDIA/UCSI communication, but no
  handler accepting user-buffer pointers, physical addresses or MSR operations was found.

## 6. tap-pia-0901.sys — TAP-Windows6 (PIA/OpenVPN TAP, NDIS) — VERDICT: NO

- EntryPoint RVA `0x9310`; NDIS 6 miniport + `NdisRegisterDeviceEx` control device named from
  adapter name: `\Device\Global\<name>` / `\DosDevices\Global\<name>` (strings at 0x4D40/0x4D70).
- **DeviceControl handler RVA `0x80D0`** (verified via `.pdata`: 0x80D0 size 0x57A).
  Buffers are METHOD_BUFFERED: `SystemBuffer = Irp->AssociatedIrp.SystemBuffer [Irp+0x18]`;
  `InputBufferLength = IOSL+0x10`, `OutputBufferLength = IOSL+0x8`, `IoControlCode = IOSL+0x18`.
- CTL codes (standard TAP-Windows6 `device.c` set):

| CTL_CODE | Behavior |
|---|---|
| 0x220004 (TAP_WIN_IOCTL_GET_MAC) | writes 6-byte MAC from ctx to SystemBuffer (checks OutLen>=6) |
| 0x220008 (GET_VERSION) | writes 12-byte {major=9, minor=0x18, debug=0} |
| 0x22000C (GET_MTU) | writes dword MTU from ctx |
| 0x220010 (GET_MEDIA_STATUS) | writes bstring/status string into SystemBuffer |
| 0x220014 (SET_MEDIA_STATUS) | reads 8-byte {status,len} from SystemBuffer, toggles adapter state |
| 0x220018 (CONFIG_TUN) | reads 1 byte from SystemBuffer, sets tun/config flags |
| 0x22001C (SET_CONFIG) | reads 16-byte config struct from SystemBuffer into ctx |
| 0x220020? / 0x220024 (SET_MTU?) | reads up to 0x100 bytes from SystemBuffer into ctx buffer |
| 0x220028/0x22002C | 4-byte/dword config reads from SystemBuffer |

  (Exact mapping of 0x220024..0x22002C from dispatch at 0x844E-0x8500: 0x22001C→0x8567 (16-byte),
  0x220024→0x8522 (<=0x100 byte copy via 0x4880), 0x220028→0x84AF (12-byte), 0x22002C→0x847D.)
- All copies are fixed-size, bounds-checked, between SystemBuffer and internal context.
  `MmMapLockedPagesSpecifyCache` lives in the RX/TX path on IRP MDLs, not on user addresses.
- Verdict NO.

## 7. tapexpressvpn.sys — ExpressVPN TAP adapter (tap-windows6 fork, NDIS) — VERDICT: NO

- EntryPoint RVA `0x9260`; same tap-windows6 `device.c` source tree (`c:\projects\xv-tapdriver\src`).
  Device names built dynamically `\Device\Global\<name>` / `\DosDevices\Global\<name>` (0x44C0/0x44F0).
- **DeviceControl handler RVA `0x80D0`** (size 0x3DC; codes at 0x810F).
- CTL codes: 0x220004, 0x220008, 0x22000C, 0x220010, 0x220014, 0x220018, 0x22001C, 0x220024,
  0x220028 (same TAP_WIN_IOCTL_GET_MAC/VERSION/MTU/MEDIA_STATUS/SET_MEDIA_STATUS/CONFIG_TUN/SET_CONFIG/
  SET_MTU-like set as tap-pia). All METHOD_BUFFERED, bounds-checked copies between SystemBuffer and
  device context; unknown code → STATUS_INVALID_DEVICE_REQUEST (0xC0000010).
- `0x8580` is the RX/TX path; `MmMapLockedPagesSpecifyCache` is called on the IRP's own MDL.
- Verdict NO.

## 8. tapprotonvpn.sys — ProtonVPN TAP adapter (tap-windows6 fork, NDIS) — VERDICT: NO

- EntryPoint RVA `0x9310`; identical tap-windows6 layout to tap-pia-0901.sys (same relative
  offsets, `ProtonVPN\Windows\win-tap-adapter` build path). Names `\Device\Global\<name>` /
  `\DosDevices\Global\<name>` (0x4D00/0x4D30).
- **DeviceControl handler RVA `0x80D0`** (size 0x57A). CTL codes: 0x220004..0x22002C family
  (same TAP_WIN_IOCTL set as tap-pia-0901, see table above).
- Verdict NO.

## 9. rt640x64.sys — Realtek Ethernet NDIS driver (with diagnostic control device) — VERDICT: NO

- EntryPoint RVA `0x10A010`. NDIS miniport + a custom control device created at `0x108BD0` via
  `NdisRegisterDeviceEx` (thunk 0x10A4CA) with a 27-entry dispatch table all initialized to
  **default dispatch `0x108450`** (rep stosq at 0x108CCF-0x108D03).
- Names: `\Device\RealTekCard<NetCfgInstanceId>` + `\DosDevices\RealTekCard<id>` (strings
  0x10D3A0/0x10D3E0, format `%s%s`).
- `0x108450` reads `MajorFunction = IOSL[0]`: 0x00 (CREATE), 0x02 (CLOSE), 0x0E
  (IRP_MJ_DEVICE_CONTROL → path from `0x108596`); other majors → STATUS_INVALID_DEVICE_REQUEST.
- **DeviceControl** (`0x108596`..`0x108A8A`): `SystemBuffer = Irp+0x18`, `InputBufferLength =
  IOSL+0x10`, `OutputBufferLength = IOSL+0x8`, `IoControlCode = IOSL+0x18`.
  CTL codes:

| CTL_CODE | Behavior |
|---|---|
| 0x12C818 | `0x109008(ctx, SystemBuffer, OutLen)` — Realtek diag request: reads 12-byte {tag, len} from buffer; tag `0xFF816705` returns counter; `0xFF816706` toggles/changes something via MP hooks; `0xFF816708` if OutLen>=0x4E28 copies 10×0x7D0-byte internal statistic/EEPROM blobs (int-callbacks) into buffer |
| 0x12C81C | `0x109300(ctx, SystemBuffer, InLen)` — parses 12-byte {tag, len}; tags `0xFF816700..07` write ctx flags (0x5534/0x5538/0x553C/0x5544) or copy up to 0x5F2 bytes into ctx buffer at 0x5548 (set-MAC/EEPROM-like, bounded 500 entries) |
| 0x12C820 | diagnostics: if OutLen>=0x400, reads `DeviceInstanceID` (0x190 bytes) into ctx and copies 0x400-byte reply struct into SystemBuffer; sets Information=0x400 |
| 0x12C828 | `0x109180(ctx, SystemBuffer, OutLen)` — parses 12-byte {tag,len}; tag-specific request forwarded to helper `0x108EEC(ctx, buf+8, len-8, ...)` (hardware/firmware command, e.g. read/write registers/PHY via internal callbacks) |
| 0x12C82C | `0x109248(ctx, SystemBuffer, InLen)` — same but input direction (`0x108EEC` with dir=1) |

- All copies are fixed/validated lengths between SystemBuffer and internal buffers. `0x108EEC`
  executes Realtek hardware/firmware mailbox requests, not arbitrary kernel memory access.
- Verdict NO.

## 10. wireguard.sys — WireGuard NT (NDIS + WDM control device) — VERDICT: NO

- EntryPoint RVA `0x47EF0`. `NdisMRegisterMiniportDriver` then hooks driver object majors:
  `[0xE0]=0x137E0` (IRP_MJ_DEVICE_CONTROL), `[0x70]=0x13B10` (IRP_MJ_CREATE), `[0x148]=0x13C40`
  (IRP_MJ_INTERNAL? / PNP); later wrapper `0x24318` saved original handlers.
- **DeviceControl handler RVA `0x137E0`** (`IoControlCode = IOSL+0x18`, `SystemBuffer =
  Irp+0x18`, `OutLen = IOSL+0x8`).

| CTL_CODE | Behavior |
|---|---|
| 0xB098C506 | SET_DEVICE — parses WireGuard device config from SystemBuffer (structured; calls `0x12450` for input validation) |
| 0xB098C509 | SET_PEER — sets peer config (structured) |
| 0xB098C50C | helper `0x13550` (peer/device update op) |
| 0xB098C510 | GET_DEVICE — out buffer must be >= 0x80; copies 0x80-byte device info struct from adapter context into SystemBuffer; `MmMapLockedPagesSpecifyCache` at 0x13A62 is applied to the IRP's MDL for direct I/O of the peer endpoint data |

- Verdict NO: fixed WireGuard structs, bounds-checked; MDL mapping is the IRP's own buffer.

## 11. nvvhci.sys — NVIDIA Virtual USB Host Controller (WDM) — VERDICT: NO

- EntryPoint RVA `0xD148`. DriverEntry at 0xD105 sets `MajorFunction[0x0E]=0x9190` (and
  `[0xE8]=0x1070` for IRP_MJ_INTERNAL_DEVICE_CONTROL, `[0x88]=0x93E0`, `[0x90]=0xA860`,
  `[0x120]=0x3790`, `[0x148]=0xA860`).
- **DeviceControl handler RVA `0x9190`** (`IoControlCode = IOSL+0x18`, base `0x2A6000`,
  `SystemBuffer=Irp+0x18`, `InputBufferLength=IOSL+0x10`, `OutputBufferLength=IOSL+0x8`,
  `FileObject=IOSL+0x30` passed to helpers).

| CTL_CODE | Behavior |
|---|---|
| 0x2A6000 (func 0, BUFFERED) | `0xA530` — creates a virtual USB device: needs InLen>=0x18 (port byte/first field `[buf+0xF]>0`), InLen==0x10 or >=0x18; copies structured descriptors into internal device object; attaches via USB bus callbacks |
| 0x2A6004 (func 1) | `0xA6A0` — creates virtual device (same 0x10/0x18+ input struct, flag byte `[buf+0x12]&1`), allocates new device, plugs in |
| 0x2A6008 (func 2) | `0xA900` — unplug/remove device by index (`movsx ecx,byte [SystemBuffer]`, <=0x7F) |
| 0x2A600C (func 3) | `0x9EA0` — ejects devices (InLen==0x10 or >=0x18; input dword `[buf+4]`), `IoRequestDeviceEject` under fast mutex |
| 0x2A6010 (func 4) | `0xA4B0` — requires OutLen==0x80; fills 0x80-byte bus/enumeration struct into SystemBuffer and sets Information=0x80 |

- All other codes → STATUS_INVALID_DEVICE_REQUEST. No pointer-taking from user data, no physical
  memory/MMIO, no MSR. (`MmMapLockedPagesSpecifyCache` used at 0x11A6, 0x164C, 0x1979, 0x2266
  on MDLs built from internal IRPs, not user addresses.)
- Verdict NO. (Virtual-USB-device creation is a bus-level primitive, but nothing memory-related.)

## 12. logi_lamparray.AMD64.sys — Logitech LampArray Support Virtual Device (WDF/C++) — VERDICT: NO

- EntryPoint RVA `0x730C`. KMDF client (WdfVersionBind), C++ (vtables via relocations).
- Device: interface `LampArray Support Virtual Device` (string 0xA510); EvtDriverDeviceAdd creates
  three WDF queues at `0x29E0` (configs at 0x2EC1/0x2F3E/0x2FE5):
  - default queue: **EvtIoDeviceControl = 0x1050** (config: Size=0x60, DispatchType=Parallel,
    PowerManaged=WdfUseDefault, DefaultQueue=TRUE, EvtIoDeviceControl@+0x28 = 0x1050)
  - EvtIoRead = 0x1170 (0x2F4D), EvtIoWrite = 0x1760 (0x2FF4)
- `EvtIoDeviceControl 0x1050`: gets queue/device context (`0x3320`), selects one of two objects in
  the table at `0xC250` by ctx field, calls vtable[0] = `0x6C90(this, IoControlCode)` as a code
  filter, then vtable[1] = **`0x6270`** dispatcher (6 args: this, Queue, Request, OutLen, InLen,
  IoControlCode from arg5 at caller `[rsp+0x28]`/callee `[rsp+0x30]`).
- `0x6270` switch on IoControlCode (vtable at `0xA9E0`):

| CTL_CODE | vtable target | Behavior (summary) |
|---|---|---|
| 0x494000 | vtable+0x18 → 0x5C50 | uses WdfRequestRetrieveInput/OutputBuffer (Wdf API idx 0x870 etc.) — structured HID/LampArray request |
| 0x494004 | +0x20 → 0x6A70 | structured request (retrieve buffers, process) |
| 0x494008 | +0x30 → 0x6310 | structured request |
| 0x49400C | +0x38 → 0x5A80 | structured request with fixed-size output |
| 0x498010 | +0x28 → 0x6640 | structured request |
| 0x498014 | +0x40 → 0x5850 | retrieves input buffer via WdfRequestRetrieveInputBuffer (idx 0x858), allocates buffer, copies/validates (len checks) |
| 0x498018 | +0x48 → 0x6140 | structured request (calls 0x3320/0x3590) |
| 0x49801C | +0x50 → 0x5E50 | structured request |
| other | — | WdfRequestComplete(status=0xA1061007) |

- All handlers use WDF request input/output buffer APIs and fixed struct lengths; no import of
  `MmMapIoSpace*`, `ZwMapViewOfSection`, `MmGetPhysicalAddress`, `ProbeForRead/Write`, and no
  `rdmsr/wrmsr`. `IoAllocateMdl/MmBuildMdlForNonPagedPool` are used to send IRPs to a lower HID
  device with a non-paged buffer (internal, not user address).
- Verdict NO (structured LampArray/HID control channel; no address arithmetic or memory mapping).

## 13. pelusblf.sys — Primax USB Mouse Low Filter Driver (KMDF-wrapped WDM filter) — VERDICT: NO

- EntryPoint RVA `0xC160` (→ INIT `0xC008`). `0xC008`: `IoCreateDevice` (DeviceType 0x22,
  extension 0x20) name `\Device\PrimaxUSBMouseLowFilterDriver` (0xC180 / 0xB010) and
  `IoCreateSymbolicLink` `\DosDevices\PrimaxUSBMouseLowFilterDriver`; fills all 27 MajorFunction
  slots with default dispatch **`0x1008`**; sets DriverUnload/AddDevice.
- `0x1008` routes `IRP_MJ_DEVICE_CONTROL (0x0F)` → **handler RVA `0x68D8`** (function size 0x1B7).
- Handler (`ctx = DeviceObject+0x40`, `IOSL = Irp+0xB8`; `IoControlCode = IOSL+0x18`,
  `InputBufferLength = IOSL+0x10`, `Type3InputBuffer = IOSL+0x20`, `SystemBuffer = Irp+0x18`):
  - **0x222C03** (DeviceType 0x22, Access 0, Function 0xB00, **METHOD_NEITHER**):
    if `InputBufferLength >= 0x30` and `ctx+0xD0` (lower-driver callback) non-NULL:
    `memcpy` (`0x6B00`) of **0x30 bytes from `Type3InputBuffer` (raw user pointer, no
    ProbeForRead visible) into device context buffer `ctx+0xC8`**, then calls `[ctx+0xD0]`
    (lower-driver-provided function) with fixed-size stack report structs; returns STATUS 0x201F78E4.
  - **0x220003** (DeviceType 0x22, Access 0, Function 0, **METHOD_NEITHER**):
    reads `rcx = *(QWORD*)(IOSL+0x8)` (OutputBufferLength/pad slot used as a pointer — looks
    like a driver oddity/bug rather than intentional user pointer, see uncertainty), tests
    `*(WORD*)(rcx+2)==9` and `*(BYTE*)(rcx+0x20)&1`; on match clones the current IOSL to the next
    slot (memcpy 0x38), sets a completion routine (`0x1130`-style at RVA 0x1130?/0x1116) and
    forwards the IRP down via `IofCallDriver` (with a completion routine); on non-match just
    increments stack and forwards.
  - All other codes (and boot-start type 6/7 devices): forwarded to lower device.
- Verdict NO: only a fixed 0x30-byte copy *from* a raw user pointer into kernel device context
  (unvalidated METHOD_NEITHER read; no data returned, no kernel-address write), plus pass-through.
  No physical memory, no MSR, no arbitrary kernel read/write primitive. Uncertainty: the
  `0x220003` dereference of `IOSL+0x8` is odd; if the actual intent was a user buffer pointer it
  still only gates pass-through and never copies kernel memory back.

## 14. phidmice.sys — LE (Logitech/TPMX) USB Mouse Low Filter Driver — VERDICT: NO

- Same code base as pelusblf.sys (bytes nearly identical; same imports/INIT layout).
  EntryPoint RVA `0xC160`. Device `\Device\LEUSBMouseLowFilterDriver` (0xC180) + symlink
  `\DosDevices\LEUSBMouseLowFilterDriver` (0xB000).
- Default dispatch `0x1008` → **DeviceControl handler RVA `0x6800`** (size 0x1B7).
- Same two IOCTLs: **0x222C03** (METHOD_NEITHER, `memcpy` 0x30 bytes from `Type3InputBuffer` into
  device context + lower callback, `0x222C03` at 0x684E/0x6800 region) and **0x220003**
  (pass-through with completion routine and the same `[IOSL+8]` pointer-like test at 0x6821).
  Other codes forwarded down.
- Verdict NO (identical reasoning to pelusblf.sys).

---

## Cross-cutting notes / honesty

1. **No YES.** Nothing here gives arbitrary kernel R/W, user-selected physical mapping, MSR access,
   or virtual→physical translation.
2. **Physical-memory-adjacent code**: only `bertreader.sys` (reads firmware BERT crash record via
   `\Device\PhysicalMemory` validation + `MmMapIoSpaceEx`) and `UcmCxUcsiNvppc.sys`
   (`MmMapIoSpaceEx` over ACPI/PnP resource descriptor physical range for UCSI registers).
   Neither takes an address from user input, and neither writes through the mapping.
3. **Raw user pointer touch**: only pelusblf/phidmice `0x222C03` copies 0x30 bytes *from*
   `Type3InputBuffer` (METHOD_NEITHER) without ProbeForRead — an unvalidated read into kernel
   context, not an arbitrary read/write primitive (no readback).
4. **No `rdmsr`/`wrmsr`** instruction bytes in any of the 14 `.text`/PAGE sections (only spurious
   byte matches in non-code/data regions).
5. **Uncertainty**: NetAdapter/NDIS OID handlers for netaapl64/rt640x64 and the KS/portcls
   property path for IntcDAud were not modelled; those are not CTL_CODE surfaces and NDIS/portcls
   validate OID/KS buffers. WDF/UcmCx callback role mapping in UcmCxUcsiNvppc and logi_lamparray
   was inferred from WDF API usage patterns (no PDBs).
