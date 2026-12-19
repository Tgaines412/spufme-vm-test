#!/usr/bin/env python3
"""
drvscan.py - internal candidate-driver scanner.

Finds drivers that could replace a BYOVD-style helper:
  1. Authenticode signature is VALID and signed by "Microsoft Windows Hardware Compatibility Publisher"
     (WHQL / attestation - accepted by Secure Boot's kernel signature policy on Win10/11).
  2. File SHA-256 is not present in the public vulnerable/malicious driver list (loldrivers.io dataset,
     cached next to this script as loldrivers.json; Microsoft's blocklist largely overlaps it).
     Still verify the shortlisted candidate against the live Microsoft Vulnerable Driver Blocklist.
  3. Static capability indicators (pefile + capstone):
       devctrl    - writes a handler into DRIVER_OBJECT.MajorFunction[IRP_MJ_DEVICE_CONTROL] (+0xE0)
       ioctls     - count of CTL_CODE-like immediates compared inside the module
       va_copy    - references memcpy/memmove/RtlCopyMemory-like copy helpers
       phys_map   - MmMapIoSpace / MmMapLockedPages / ZwMapViewOfSection / "PhysicalMemory"
       msr        - rdmsr / wrmsr instructions
       phys_trans - MmGetPhysicalAddress / IoAllocateMdl
       device     - IoCreateDevice / IoCreateSymbolicLink
Usage:
    python drvscan.py [root_dir ...]
Default roots: C:\\Windows\\System32\\drivers and C:\\Windows\\System32\\DriverStore\\FileRepository (recursive).
Needs: pip install pefile capstone   (PowerShell 5+ for signature checks)
"""
import os, re, sys, json, hashlib, subprocess, tempfile, urllib.request

try:
    import pefile
    import capstone
except Exception as e:
    print("missing dependency:", e); sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
LOL_FILE = os.path.join(HERE, "loldrivers.json")
LOL_URL = "https://www.loldrivers.io/api/drivers.json"
WHQL_SIGNER = "microsoft windows hardware compatibility publisher"
MAX_TEXT = 6 * 1024 * 1024  # skip giant text sections (GPU drivers etc.)

SENSITIVE = {
    "MmMapIoSpace": "phys_map", "MmMapIoSpaceEx": "phys_map", "MmMapLockedPagesSpecifyCache": "phys_map",
    "MmMapLockedPages": "phys_map", "ZwMapViewOfSection": "phys_map", "NtMapViewOfSection": "phys_map",
    "MmGetPhysicalAddress": "phys_trans", "MmGetPhysicalMemoryRanges": "phys_trans",
    "IoAllocateMdl": "phys_trans", "MmProbeAndLockPages": "phys_trans", "MmBuildMdlForNonPagedPool": "phys_trans",
    "memcpy": "va_copy", "memmove": "va_copy", "RtlCopyMemory": "va_copy", "RtlMoveMemory": "va_copy",
    "IoCreateDevice": "device", "IoCreateSymbolicLink": "device",
}

def load_lol():
    hashes = set()
    if not os.path.exists(LOL_FILE):
        try:
            print("[*] fetching loldrivers dataset ...")
            req = urllib.request.Request(LOL_URL, headers={"User-Agent": "drvscan/1.0"})
            data = urllib.request.urlopen(req, timeout=60).read()
            open(LOL_FILE, "wb").write(data)
        except Exception as e:
            print("[!] could not download loldrivers.json:", e, "- blocklist check will use an empty list")
            return hashes
    try:
        txt = open(LOL_FILE, "rb").read().decode("utf-8", "replace")
        hashes = set(m.lower() for m in re.findall(r"[0-9a-fA-F]{64}", txt))
        print("[*] loldrivers hashes loaded: %d" % len(hashes))
    except Exception as e:
        print("[!] loldrivers parse failed:", e)
    return hashes

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def get_signatures(paths):
    """Bulk Authenticode check via one PowerShell process."""
    res = {}
    if not paths:
        return res
    script = r'''
$ErrorActionPreference = 'SilentlyContinue'
$list = Get-Content -LiteralPath $env:DRVSCAN_LIST -Raw | ConvertFrom-Json
foreach ($p in $list) {
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $subj = ''; if ($s.SignerCertificate) { $subj = $s.SignerCertificate.Subject }
  [pscustomobject]@{ p = $p; st = [string]$s.Status; subj = $subj } | ConvertTo-Json -Compress
}
'''
    lst = os.path.join(tempfile.gettempdir(), "drvscan_list.json")
    sp = os.path.join(tempfile.gettempdir(), "drvscan_sig.ps1")
    json.dump(paths, open(lst, "w", encoding="utf-8"))
    open(sp, "w", encoding="utf-8").write(script)
    env = dict(os.environ); env["DRVSCAN_LIST"] = lst
    try:
        out = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", sp],
                             capture_output=True, text=True, env=env, timeout=900).stdout
    except Exception as e:
        print("[!] signature batch failed:", e); return res
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
            res[o.get("p", "").lower()] = (o.get("st", ""), o.get("subj", ""))
        except Exception:
            pass
    return res

def analyze_pe(path):
    f = {"devctrl": 0, "ioctls": 0, "va_copy": 0, "phys_map": 0, "msr": 0, "phys_trans": 0, "device": 0, "size": 0}
    try:
        pe = pefile.PE(path, fast_load=False)
    except Exception:
        return None
    f["size"] = os.path.getsize(path)
    try:
        # imports
        iat = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for imp in pe.DIRECTORY_ENTRY_IMPORT:
                for e in imp.imports:
                    nm = (e.name or b"").decode("ascii", "replace")
                    base = nm
                    for k in SENSITIVE:
                        if nm == k or nm.startswith(k + "@") or nm.startswith(k + "_"):
                            f[SENSITIVE[k]] += 1
                            base = k
                    if e.address:
                        iat[e.address] = nm
        # strings in data sections
        for s in pe.sections:
            nmsec = s.Name.rstrip(b"\0").lower()
            if nmsec in (b".rdata", b".data"):
                d = s.get_data()
                if b"\\Device\\PhysicalMemory" in d or b"\\??\\PhysicalMemory" in d: f["phys_map"] += 1
                if b"\\Device\\" in d or b"\\DosDevices\\" in d or b"\\??\\" in d: f["device"] += 1
        # code scan
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
        text = None
        for s in pe.sections:
            if s.Name.rstrip(b"\0").lower() in (b".text", b"init", b"page"):
                d = s.get_data()
                if s.Name.rstrip(b"\0").lower() == b".text": text = (s.VirtualAddress, d[:MAX_TEXT])
                if d[:MAX_TEXT]:
                    ioctl_imms = 0; msr = 0
                    code = d[:MAX_TEXT]; base = s.VirtualAddress
                    import struct
                    for ins in md.disasm(code, base):
                        m = ins.mnemonic
                        if m == "rdmsr" or m == "wrmsr": msr += 1
                        elif m == "cmp" and len(ins.operands) == 2 and ins.operands[1].type == capstone.x86.X86_OP_IMM:
                            v = ins.operands[1].imm & 0xFFFFFFFF
                            if 0x10000 <= v < 0xFFFF0000 and (v & 3) in (0, 3) and ((v >> 16) & 0xFF) not in (0xFF,):
                                # CTL_CODE-ish: device type >= 0x22 or custom 0x8000+
                                dt = v >> 16
                                if dt >= 0x22 or dt >= 0x8000:
                                    ioctl_imms += 1
                        elif m == "call":
                            if "qword ptr [rip" in ins.op_str:
                                mm = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
                                if mm:
                                    disp = int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1)
                                    tgt = ins.address + ins.size + disp
                                    nm = iat.get(tgt, "")
                                    for k in SENSITIVE:
                                        if nm == k or nm.startswith(k + "@") or nm.startswith(k + "_"):
                                            f[SENSITIVE[k]] += 1
                        elif m == "mov" and ("+ 0xe0]" in ins.op_str or "+ 0xe0]," in ins.op_str):
                            f["devctrl"] += 1
                    f["ioctls"] += ioctl_imms if ioctl_imms >= 2 else 0
                    f["msr"] += msr
    except Exception:
        pass
    try:
        pe.close()
    except Exception:
        pass
    return f

def main():
    roots = sys.argv[1:] or [r"C:\Windows\System32\drivers", r"C:\Windows\System32\DriverStore\FileRepository"]
    files = []
    for r in roots:
        if os.path.isfile(r) and r.lower().endswith(".sys"):
            files.append(os.path.abspath(r)); continue
        for dp, dn, fn in os.walk(r):
            for n in fn:
                if n.lower().endswith(".sys"):
                    files.append(os.path.join(dp, n))
    files = sorted(set(files))
    print("[*] .sys files found:", len(files))
    hashes = load_lol()
    sigs = {}
    B = 250
    for i in range(0, len(files), B):
        print("[*] signature check %d/%d" % (min(i + B, len(files)), len(files)), flush=True)
        sigs.update(get_signatures(files[i:i + B]))
    rows = []
    for idx, p in enumerate(files):
        st, subj = sigs.get(p.lower(), ("", ""))
        whql = (st == "Valid" and WHQL_SIGNER in subj.lower())
        if not whql:
            continue
        try:
            h = sha256_file(p)
        except Exception:
            continue
        f = analyze_pe(p)
        if not f:
            continue
        score = 3 * int(f["phys_map"] > 0) + 2 * int(f["msr"] > 0) + 2 * int(f["va_copy"] > 0) + 2 * int(f["devctrl"] > 0) \
                + 2 * int(f["ioctls"] > 0) + int(f["phys_trans"] > 0) + int(f["device"] > 0)
        rows.append((score, p, h, h in hashes, f))
    rows.sort(key=lambda x: -x[0])
    print("\n=== WHQL-signed drivers analysed: %d ===" % len(rows))
    print("%-5s %-4s %-4s %-5s %-5s %-5s %-5s %-5s %-5s %-5s  %s" % ("score", "devc", "ioct", "vacp", "phmp", "msr", "phtr", "dev", "lol", "kb", "path"))
    for score, p, h, lol, f in rows:
        if score < 4 and not lol:
            continue
        print("%-5d %-4d %-4d %-4d %-4d %-4d %-4d %-4d %-5s %-5d %s" % (score, f["devctrl"] > 0, f["ioctls"], f["va_copy"] > 0, f["phys_map"] > 0, f["msr"] > 0, f["phys_trans"] > 0, f["device"] > 0, "YES" if lol else "no", f["size"] // 1024, p))
    out = os.path.join(HERE, "drvscan_results.json")
    json.dump([{"score": s, "path": p, "sha256": h, "lol": l, "flags": f} for s, p, h, l, f in rows], open(out, "w"), indent=1)
    print("\n[*] full results written to", out)

if __name__ == "__main__":
    main()
