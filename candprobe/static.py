#!/usr/bin/env python3
"""Static pre-pass over cands/*.sys: extract device names / symlinks and candidate IOCTL codes.
Usage: static.py <cands_dir> <out_json>
"""
import sys, os, re, json, struct

try:
    import pefile
except Exception:
    pefile = None
try:
    import capstone
except Exception:
    capstone = None

# Device-ish strings inside printable runs
STR_ASCII = re.compile(rb'[\x20-\x7e]{4,400}')
STR_UTF16 = re.compile(rb'(?:[\x20-\x7e]\x00){4,400}')
DEV_RE = re.compile(r'(?:\\\\\?\\|\\\?\?\\|\\DosDevices\\|\\Device\\|\\BaseNamedObjects\\|\\Callback\\|\\KernelObjects\\|\\ObjectTypes\\)[A-Za-z0-9_\-\.\{\}\(\)\[\]#@!%~+]+')

def extract_strings(data):
    out = []
    for m in STR_ASCII.finditer(data):
        out.append(m.group(0).decode('latin1'))
    for m in STR_UTF16.finditer(data):
        try:
            out.append(m.group(0).decode('utf-16le'))
        except Exception:
            pass
    return out

def extract_devices(strs):
    devs = []
    seen = set()
    for s in strs:
        for m in DEV_RE.finditer(s):
            d = m.group(0).rstrip('\\.,;:')
            if len(d) < 6:
                continue
            if '%' in d or not re.match(r'^[A-Za-z0-9_\-\\.]+$', d):
                continue
            if d.lower() in ('\\dosdevices\\global', '\\??\\global', '\\device\\global'):
                continue
            if d not in seen:
                seen.add(d)
                devs.append(d)
    return devs

def dev_to_open_paths(devs, stem):
    paths = []
    seen = set()
    def add(p):
        if p and p not in seen:
            seen.add(p); paths.append(p)
    for d in devs:
        if d.lower().startswith('\\device\\'):
            rest = d[len('\\device\\'):]
            if rest.lower() in ('physicalmemory',):
                continue
            add('\\\\.\\' + rest)
            add('\\\\.\\GLOBALROOT\\Device\\' + rest)
        elif d.lower().startswith('\\dosdevices\\'):
            add('\\\\.\\' + d[len('\\dosdevices\\'):])
        elif d.startswith('\\??\\'):
            add('\\\\.\\' + d[len('\\??\\'):])
        elif d.startswith('\\\\?\\'):
            add(d)
    # common fallbacks
    for cand in (stem, stem.lower(), stem.upper(), stem.replace('_', '')):
        add('\\\\.\\' + cand)
    return paths[:24]

def cand_ok(v):
    if v < 0x00020000 or v > 0xFFFF0000:
        return False
    if (v & 3) not in (0, 3):
        return False
    dt = (v >> 16) & 0xFFFF
    # NTSTATUS-looking values (severity=error, facility < 0x10, e.g. 0xC0000023)
    if (v & 0xF0000000) == 0xC0000000 and dt < 0xC010:
        return False
    if dt in (0, 0xFFFF, 0xFFFE, 0xFFFD):
        return False
    return True

def rank_ioctl(v):
    dt = (v >> 16) & 0xFFFF
    fn = (v >> 2) & 0xFFF
    acc = (v >> 14) & 3
    if dt == 0x22:
        r = 0            # FILE_DEVICE_UNKNOWN - most common for custom drivers
    elif 0x8000 <= dt <= 0x82FF:
        r = 1            # custom device types (FILE_DEVICE_* user defined)
    elif 1 <= dt <= 0xFF:
        r = 2            # standard device types (e.g. FILE_DEVICE_NETWORK=0x12)
    elif 0x8300 <= dt <= 0x8FFF or dt >= 0xC010:
        r = 3            # other custom device types (e.g. 0xC05E)
    else:
        r = 6
    if fn == 0:
        r += 4
    if acc == 3:
        r += 1
    return r

def scan_raw_text(data, limit=200):
    out = []
    n = len(data) - 3
    # pure-python byte scan, capped; only used as a fallback
    for i in range(0, min(n, 2 * 1024 * 1024)):
        v = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        if 0x00020000 <= v <= 0xFFFF0000 and (v & 3) in (0, 3) and cand_ok(v):
            dt = (v >> 16) & 0xFFFF
            # keep only plausible custom device types to avoid x86 code noise
            if dt == 0x22 or 0x8000 <= dt <= 0x82FF:
                out.append(v)
                if len(out) >= limit * 4:
                    break
    return out

def analyze(path, max_codes=200):
    res = {'devices': [], 'open_paths': [], 'ioctls': [], 'sources': {}, 'sections': [], 'error': None}
    stem = os.path.splitext(os.path.basename(path))[0]
    with open(path, 'rb') as f:
        raw = f.read()
    try:
        if pefile is None:
            raise RuntimeError('pefile unavailable')
        pe = pefile.PE(data=raw, fast_load=True)
        secs = []
        for s in pe.sections:
            nm = s.Name.rstrip(b'\0').decode('latin1', 'replace')
            data = s.get_data()
            secs.append((nm, s.VirtualAddress, s.Characteristics, data))
            res['sections'].append('%s:0x%x:0x%x' % (nm, s.VirtualAddress, len(data)))
        strings = []
        for nm, va, ch, data in secs:
            strings.extend(extract_strings(data))
        res['devices'] = extract_devices(strings)
        res['open_paths'] = dev_to_open_paths(res['devices'], stem)
        cmp_imms = []
        mov_imms = []
        raw_imms = []
        if capstone is not None:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = True
            for nm, va, ch, data in secs:
                lname = nm.lower()
                # executable sections
                if lname not in ('.text', 'init', 'page', 'pagef', 'paged', '.textbss', 'text') and not (ch & 0x20000000):
                    continue
                if lname in ('.rdata', '.data', '.rsrc', '.reloc', '.pdata'):
                    continue
                code = data[: 3 * 1024 * 1024]
                try:
                    for ins in md.disasm(code, va):
                        m = ins.mnemonic
                        if m == 'cmp' and len(ins.operands) == 2 and ins.operands[1].type == capstone.x86.X86_OP_IMM:
                            v = ins.operands[1].imm & 0xFFFFFFFF
                            if cand_ok(v):
                                cmp_imms.append(v)
                        elif m in ('mov', 'and') and len(ins.operands) == 2 and ins.operands[1].type == capstone.x86.X86_OP_IMM:
                            v = ins.operands[1].imm & 0xFFFFFFFF
                            if cand_ok(v):
                                dt = (v >> 16) & 0xFFFF
                                if dt == 0x22 or 0x8000 <= dt <= 0x8FFF:
                                    mov_imms.append(v)
                except Exception as e:
                    res['error'] = 'disasm:%s:%s' % (nm, e)
        # raw fallback scan on .text only if few codes found
        def dedupe(seq):
            seen = set(); out = []
            for v in seq:
                if v not in seen:
                    seen.add(v); out.append(v)
            return out
        cmp_u = dedupe(cmp_imms)
        mov_u = dedupe(mov_imms)
        if len(cmp_u) < 8 and capstone is not None:
            for nm, va, ch, data in secs:
                if nm.lower() == '.text':
                    raw_imms = scan_raw_text(data, limit=400)
                    break
        cmp_u.sort(key=rank_ioctl)
        mov_u.sort(key=rank_ioctl)
        fresh = []
        seen = set()
        for v in cmp_u + mov_u + raw_imms:
            if v not in seen:
                seen.add(v); fresh.append(v)
        res['ioctls'] = fresh[:max_codes]
        res['sources'] = {'cmp': len(cmp_imms), 'cmp_uniq': len(cmp_u), 'mov_uniq': len(mov_u), 'raw': len(raw_imms), 'kept': len(res['ioctls']), 'capstone': capstone is not None}
        try:
            pe.close()
        except Exception:
            pass
    except Exception as e:
        res['error'] = str(e)
        # regex-only fallback over whole raw file
        strings = extract_strings(raw)
        res['devices'] = extract_devices(strings)
        res['open_paths'] = dev_to_open_paths(res['devices'], stem)
        if not res['ioctls']:
            raws = scan_raw_text(raw[: 2 * 1024 * 1024], limit=200)
            raws = sorted(set(raws), key=rank_ioctl)
            res['ioctls'] = raws[:max_codes]
        res['sources'] = {'fallback': True, 'kept': len(res['ioctls'])}
    return res

def main():
    cands = sys.argv[1] if len(sys.argv) > 1 else 'cands'
    out = sys.argv[2] if len(sys.argv) > 2 else 'probe_plan.json'
    man_path = os.path.join(cands, 'manifest.json')
    names = []
    if os.path.isfile(man_path):
        with open(man_path, 'r', encoding='utf-8') as f:
            names = [e['name'] for e in json.load(f)]
    else:
        names = sorted(x for x in os.listdir(cands) if x.lower().endswith('.sys'))
    drivers = []
    for i, name in enumerate(names):
        p = os.path.join(cands, name)
        if not os.path.isfile(p):
            continue
        a = analyze(p)
        a['idx'] = i
        a['name'] = name
        a['file'] = 'cands/' + name
        a['size'] = os.path.getsize(p)
        drivers.append(a)
        print('[%02d] %-28s devices=%d paths=%d ioctls=%d src=%s err=%s' % (
            i, name, len(a['devices']), len(a['open_paths']), len(a['ioctls']),
            a['sources'].get('cmp_uniq', a['sources'].get('fallback')), a['error']))
        for d in a['devices'][:8]:
            print('      dev: %s' % d)
        if a['ioctls']:
            print('      ioctls: ' + ' '.join('0x%08X' % v for v in a['ioctls'][:12]) + (' ...' if len(a['ioctls']) > 12 else ''))
    with open(out, 'w', encoding='utf-8') as f:
        json.dump({'drivers': drivers, 'capstone': capstone is not None, 'pefile': pefile is not None}, f, indent=1)
    print('WROTE %s drivers=%d' % (out, len(drivers)))

if __name__ == '__main__':
    main()
