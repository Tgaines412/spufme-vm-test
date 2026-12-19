// sp_resolve.h — runtime kernel profile resolver.
// Reads the local system files' CodeView (RSDS) records, fetches the matching public PDBs from
// Microsoft's symbol server, extracts the offsets needed for this exact Windows build and caches them.
// This file is included from sp_kernel.h after KernelProfile / KernelCompat are declared.
#pragma once
#include <cctype>

struct PeSec { uint32_t va = 0, vsize = 0, raw = 0, rsize = 0; };
struct PeDebug { bool ok = false; std::wstring pdbName; std::string key; std::vector<PeSec> secs; };
static inline uint16_t HyRd16(const uint8_t* p, size_t o) { return (uint16_t)(p[o] | (p[o + 1] << 8)); }
static inline uint32_t HyRd32(const uint8_t* p, size_t o) { return (uint32_t)(p[o] | (p[o + 1] << 8) | (p[o + 2] << 16) | ((uint32_t)p[o + 3] << 24)); }
static size_t HyPeOff(const std::vector<PeSec>& secs, uint32_t rva) {
    for (auto& s : secs) if (rva >= s.va && rva < s.va + (s.vsize ? s.vsize : s.rsize)) return s.raw + (rva - s.va);
    return (size_t)-1;
}
static bool ReadPeDebugInfo(const std::wstring& path, PeDebug& out) {
    std::vector<uint8_t> b;
    if (!FileReadAll(path, b) || b.size() < 0x200) return false;
    if (HyRd16(b.data(), 0) != 0x5A4D) return false;
    uint32_t pe = HyRd32(b.data(), 0x3C); if ((uint64_t)pe + 0x18 > b.size() || HyRd32(b.data(), pe) != 0x4550) return false;
    uint16_t nsec = HyRd16(b.data(), pe + 6), optSize = HyRd16(b.data(), pe + 20);
    size_t opt = (size_t)pe + 24; if (opt + optSize > b.size() || optSize < 120) return false;
    if (HyRd16(b.data(), opt) != 0x20B) return false;
    uint32_t ndd = HyRd32(b.data(), opt + 108); size_t dd = opt + 112;
    if (ndd <= 6 || dd + 7 * 8 > opt + optSize) return false;
    uint32_t dbgRva = HyRd32(b.data(), dd + 6 * 8), dbgSize = HyRd32(b.data(), dd + 6 * 8 + 4);
    size_t sh = opt + optSize;
    for (int i = 0; i < nsec; i++) {
        size_t s = sh + (size_t)i * 40; if (s + 40 > b.size()) break;
        PeSec ps; ps.vsize = HyRd32(b.data(), s + 8); ps.va = HyRd32(b.data(), s + 12); ps.rsize = HyRd32(b.data(), s + 16); ps.raw = HyRd32(b.data(), s + 20);
        out.secs.push_back(ps);
    }
    if (!dbgRva || !dbgSize) return false;
    size_t doff = HyPeOff(out.secs, dbgRva); if (doff == (size_t)-1) return false;
    for (uint32_t i = 0; i + 28 <= dbgSize; i += 28) {
        size_t e = doff + i; if (e + 28 > b.size()) break;
        uint32_t type = HyRd32(b.data(), e + 12), sz = HyRd32(b.data(), e + 16), praw = HyRd32(b.data(), e + 24);
        if (type != 2 || sz < 24 || (uint64_t)praw + sz > b.size()) continue;
        const uint8_t* p = b.data() + praw;
        if (memcmp(p, "RSDS", 4) != 0) continue;
        const uint8_t* g = p + 4;
        char key[64];
        snprintf(key, sizeof(key), "%08X%04X%04X", HyRd32(g, 0), HyRd16(g, 4), HyRd16(g, 6));
        std::string ks = key;
        for (int k = 8; k < 16; k++) { char h[4]; snprintf(h, sizeof(h), "%02X", g[k]); ks += h; }
        uint32_t age = HyRd32(p, 20);
        snprintf(key, sizeof(key), "%X", age); ks += key;
        out.key = ks;
        const char* nm = (const char*)p + 24; size_t nl = 0; while (24 + nl < sz && nm[nl]) nl++;
        out.pdbName = U2W(std::string(nm, nl));
        out.ok = !out.pdbName.empty() && ks.size() >= 33;
        return out.ok;
    }
    return false;
}

struct PdbFile {
    std::vector<uint8_t> d; uint32_t bs = 0;
    std::vector<uint32_t> sizes; std::vector<std::vector<uint32_t>> blocks;
    bool Open(const std::wstring& path) {
        if (!FileReadAll(path, d) || d.size() < 1024) return false;
        if (memcmp(d.data(), "Microsoft C/C++ MSF 7.00", 24) != 0) return false;
        bs = HyRd32(d.data(), 32); uint32_t numDirBytes = HyRd32(d.data(), 44); uint32_t blockMapAddr = HyRd32(d.data(), 52);
        if (bs < 512 || bs > 65536 || (bs & (bs - 1)) || !numDirBytes) return false;
        uint32_t dirBlocks = (numDirBytes + bs - 1) / bs;
        if ((uint64_t)blockMapAddr * bs + (uint64_t)dirBlocks * 4 > d.size()) return false;
        std::vector<uint8_t> dir; dir.reserve((size_t)dirBlocks * bs);
        for (uint32_t i = 0; i < dirBlocks; i++) {
            uint32_t blk = HyRd32(d.data(), (size_t)blockMapAddr * bs + (size_t)i * 4);
            if ((uint64_t)(blk + 1) * bs > d.size()) return false;
            dir.insert(dir.end(), d.begin() + (size_t)blk * bs, d.begin() + ((size_t)blk + 1) * bs);
        }
        if (numDirBytes > dir.size()) return false;
        uint32_t n = HyRd32(dir.data(), 0); if (4 + (uint64_t)n * 4 > numDirBytes) return false;
        sizes.resize(n); for (uint32_t i = 0; i < n; i++) sizes[i] = HyRd32(dir.data(), 4 + (size_t)i * 4);
        size_t off = 4 + (size_t)n * 4; blocks.resize(n);
        for (uint32_t i = 0; i < n; i++) {
            if (sizes[i] == 0 || sizes[i] == 0xFFFFFFFF) continue;
            uint32_t nb = (sizes[i] + bs - 1) / bs;
            if (off + (uint64_t)nb * 4 > numDirBytes) return false;
            blocks[i].resize(nb);
            for (uint32_t j = 0; j < nb; j++) blocks[i][j] = HyRd32(dir.data(), off + (size_t)j * 4);
            off += (size_t)nb * 4;
        }
        return true;
    }
    std::vector<uint8_t> Stream(uint32_t idx) const {
        std::vector<uint8_t> o;
        if (idx >= sizes.size() || sizes[idx] == 0xFFFFFFFF || !sizes[idx]) return o;
        o.reserve(sizes[idx]);
        for (uint32_t b : blocks[idx]) {
            if ((uint64_t)(b + 1) * bs > d.size()) { o.clear(); return o; }
            size_t take = std::min((size_t)bs, (size_t)sizes[idx] - o.size());
            o.insert(o.end(), d.begin() + (size_t)b * bs, d.begin() + (size_t)b * bs + take);
        }
        return o;
    }
};
static bool PdbFindSym(const PdbFile& pdb, const std::vector<PeSec>& secs, const char* name, uint64_t& rva, bool exact = true) {
    auto dbi = pdb.Stream(3); if (dbi.size() < 64) return false;
    uint16_t symrec = HyRd16(dbi.data(), 20);
    auto sym = pdb.Stream(symrec); if (sym.empty()) return false;
    size_t nl = strlen(name), p = 0;
    while (p + 4 <= sym.size()) {
        uint16_t ln = HyRd16(sym.data(), p), kind = HyRd16(sym.data(), p + 2);
        if (ln < 2) break;
        size_t blen = (size_t)ln - 2, body = p + 4;
        if ((kind == 0x110E || kind == 0x110C || kind == 0x110D) && blen >= 14) {
            uint32_t off = HyRd32(sym.data(), body + 4); uint16_t seg = HyRd16(sym.data(), body + 8);
            const char* nm = (const char*)sym.data() + body + 10; size_t avail = blen - 10;
            size_t l2 = 0; while (l2 < avail && nm[l2]) l2++;
            bool match = exact ? (l2 == nl && memcmp(nm, name, nl) == 0) : (l2 >= nl && memcmp(nm, name, nl) == 0);
            if (match && seg >= 1 && seg <= secs.size()) { rva = (uint64_t)secs[seg - 1].va + off; return true; }
        }
        p += 2 + (size_t)ln;
    }
    return false;
}

struct TpiView {
    std::vector<uint8_t> recs; uint32_t tiBegin = 0;
    bool Open(const PdbFile& pdb) {
        auto t = pdb.Stream(2); if (t.size() < 56) return false;
        uint32_t hdr = HyRd32(t.data(), 4), tiB = HyRd32(t.data(), 8), recBytes = HyRd32(t.data(), 16);
        if ((uint64_t)hdr + recBytes > t.size() || recBytes < 4) return false;
        recs.assign(t.begin() + hdr, t.begin() + hdr + recBytes); tiBegin = tiB; return true;
    }
    const uint8_t* Rec(uint32_t ti, uint32_t& len, uint16_t& kind) const {
        if (ti < tiBegin) return nullptr;
        uint32_t want = ti - tiBegin, idx = 0; size_t p = 0;
        while (p + 4 <= recs.size()) {
            uint16_t l = HyRd16(recs.data(), p), k = HyRd16(recs.data(), p + 2);
            if (l < 2) return nullptr;
            if (idx == want) { if (p + 2 + (size_t)l > recs.size()) return nullptr; len = (uint32_t)l - 2; kind = k; return recs.data() + p + 4; }
            p += 2 + (size_t)l; idx++;
        }
        return nullptr;
    }
};
static bool TpiNum(const uint8_t* pl, uint32_t len, size_t& q, uint32_t& val) {
    if (q + 2 > len) return false; uint16_t v = HyRd16(pl, q); q += 2;
    if (v < 0x8000) { val = v; return true; }
    if (v == 0x8000) { if (q + 1 > len) return false; val = (uint32_t)(int32_t)(int8_t)pl[q]; q += 1; return true; }
    if (v == 0x8001) { if (q + 2 > len) return false; val = (uint32_t)(int32_t)(int16_t)HyRd16(pl, q); q += 2; return true; }
    if (v == 0x8002) { if (q + 2 > len) return false; val = HyRd16(pl, q); q += 2; return true; }
    if (v == 0x8003 || v == 0x8004) { if (q + 4 > len) return false; val = HyRd32(pl, q); q += 4; return true; }
    if (v == 0x8009 || v == 0x800A) { if (q + 8 > len) return false; val = HyRd32(pl, q); q += 8; return true; }
    return false;
}
static bool TpiFindStruct(const TpiView& tpi, const char* name, uint32_t& fieldList, uint32_t& size, uint16_t& kindOut, uint32_t* typeIdxOut = nullptr) {
    size_t nl = strlen(name);
    for (uint32_t ti = tpi.tiBegin; ; ti++) {
        uint32_t len = 0; uint16_t kind = 0; const uint8_t* pl = tpi.Rec(ti, len, kind); if (!pl) break;
        if ((kind == 0x1505 || kind == 0x1507) && len >= 18) {
            uint16_t count = HyRd16(pl, 0); if (count == 0) continue;
            uint32_t fl = HyRd32(pl, 4); size_t q = 16; uint32_t sz = 0; if (!TpiNum(pl, len, q, sz)) continue;
            if (q + nl < len && memcmp(pl + q, name, nl) == 0 && pl[q + nl] == 0) { fieldList = fl; size = sz; kindOut = kind; if (typeIdxOut) *typeIdxOut = ti; return true; }
        }
    }
    return false;
}
static bool TpiStructFieldList(const TpiView& tpi, uint32_t ti, uint32_t& fl) {
    uint32_t len = 0; uint16_t kind = 0; const uint8_t* pl = tpi.Rec(ti, len, kind);
    if (!pl) return false;
    if (kind == 0x1001 && len >= 4) return TpiStructFieldList(tpi, HyRd32(pl, 0), fl);   // LF_MODIFIER
    if (kind != 0x1505 && kind != 0x1507) return false;
    if (len < 18) return false;
    uint16_t count = HyRd16(pl, 0); uint32_t f = HyRd32(pl, 4);
    if (count > 0 && f) { fl = f; return true; }
    // forward reference: resolve the real definition by name
    size_t q = 16; uint32_t sz = 0; if (!TpiNum(pl, len, q, sz)) return false;
    size_t nl = 0; while (q + nl < len && pl[q + nl]) nl++;
    if (!nl) return false;
    std::string nm((const char*)pl + q, nl);
    uint32_t f2 = 0, sz2 = 0; uint16_t k2 = 0;
    if (TpiFindStruct(tpi, nm.c_str(), f2, sz2, k2)) { fl = f2; return true; }
    return false;
}
static bool TpiFindMember(const TpiView& tpi, uint32_t fl, const char* fname, uint32_t base, uint32_t depth, uint32_t& outOff, uint32_t& outType) {
    if (depth > 5) return false;
    uint32_t len = 0; uint16_t kind = 0; const uint8_t* pl = tpi.Rec(fl, len, kind); if (!pl || kind != 0x1203) return false;
    size_t p = 0, nl = strlen(fname);
    while (p + 2 <= len) {
        while (p < len && (pl[p] & 0xF0) == 0xF0) p++;
        if (p + 2 > len) break;
        uint16_t lk = HyRd16(pl, p); p += 2;
        if (lk == 0x150D) {             // LF_MEMBER
            if (p + 2 > len) break; p += 2;
            if (p + 4 > len) break; uint32_t tf = HyRd32(pl, p); p += 4;
            uint32_t off = 0; if (!TpiNum(pl, len, p, off)) break;
            size_t e = p; while (e < len && pl[e]) e++;
            if (e - p == nl && memcmp(pl + p, fname, nl) == 0) { outOff = base + off; outType = tf; return true; }
            p = e + 1;
        } else if (lk == 0x1404) {      // LF_INDEX
            if (p + 6 > len) break; uint32_t idx = HyRd32(pl, p + 2); p += 6;
            if (TpiFindMember(tpi, idx, fname, base, depth + 1, outOff, outType)) return true;
        } else if (lk == 0x1400) {      // LF_BCLASS
            uint32_t bo = 0; if (!TpiNum(pl, len, p, bo)) break; p += 4; p = (p + 3) & ~(size_t)3;
        } else if (lk == 0x1401 || lk == 0x1402) {
            uint32_t v = 0; if (!TpiNum(pl, len, p, v)) break; if (!TpiNum(pl, len, p, v)) break; p += 4; p = (p + 3) & ~(size_t)3;
        } else if (lk == 0x150E) {      // LF_STMEMBER
            p += 4; size_t e = p; while (e < len && pl[e]) e++; p = e + 1;
        } else break;
    }
    return false;
}

static bool PdbEnsureCached(const std::wstring& cacheDir, const PeDebug& pe, std::wstring& outPath, std::wstring& why) {
    outPath = cacheDir + L"\\" + pe.pdbName + L"_" + U2W(pe.key) + L".pdb";
    auto valid = [](const std::wstring& p) -> bool {
        std::vector<uint8_t> h; FILE* f = _wfopen(p.c_str(), L"rb"); if (!f) return false;
        uint8_t b[24] = {}; size_t n = fread(b, 1, 24, f); fclose(f);
        return n == 24 && memcmp(b, "Microsoft C/C++ MSF 7.00", 24) == 0;
    };
    if (valid(outPath)) return true;
    DeleteFileW(outPath.c_str());
    std::wstring url = L"https://msdl.microsoft.com/download/symbols/" + pe.pdbName + L"/" + U2W(pe.key) + L"/" + pe.pdbName;
    // Try three independent download paths: certutil, Windows curl.exe, PowerShell Invoke-WebRequest.
    int attempts = 0;
    std::wstring detail;
    RunHidden(L"certutil.exe -urlcache -split -f \"" + url + L"\" \"" + outPath + L"\"", 120000);
    attempts++;
    if (valid(outPath)) return true;
    { WIN32_FILE_ATTRIBUTE_DATA fa{}; if (GetFileAttributesExW(outPath.c_str(), GetFileExInfoStandard, &fa)) detail += L" certutil_bytes=" + std::to_wstring(fa.nFileSizeLow); else detail += L" certutil=no-file"; }
    DeleteFileW(outPath.c_str());
    RunHidden(L"curl.exe -L -s -S --max-time 110 -o \"" + outPath + L"\" \"" + url + L"\"", 125000);
    attempts++;
    if (valid(outPath)) return true;
    { WIN32_FILE_ATTRIBUTE_DATA fa{}; if (GetFileAttributesExW(outPath.c_str(), GetFileExInfoStandard, &fa)) detail += L" curl_bytes=" + std::to_wstring(fa.nFileSizeLow); else detail += L" curl=no-file"; }
    DeleteFileW(outPath.c_str());
    std::wstring ps = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"try { Invoke-WebRequest -Uri '" + url + L"' -OutFile '" + outPath + L"' -UseBasicParsing -TimeoutSec 100 -ErrorAction Stop } catch { exit 1 }\"";
    RunHidden(ps, 115000);
    attempts++;
    if (valid(outPath)) return true;
    { WIN32_FILE_ATTRIBUTE_DATA fa{}; if (GetFileAttributesExW(outPath.c_str(), GetFileExInfoStandard, &fa)) detail += L" ps_bytes=" + std::to_wstring(fa.nFileSizeLow); else detail += L" ps=no-file"; }
    why = L"download failed: " + pe.pdbName + L" key=" + U2W(pe.key) + L" url=" + url + detail + L" attempts=" + std::to_wstring(attempts);
    return false;
}

// Build a KernelProfile for the running Windows build from Microsoft's public PDBs. Cached PDBs live in cacheDir.
static bool ResolveDynamicProfile(KernelCompat& kc, const std::wstring& cacheDir, KernelProfile& out, std::wstring& log) {
    wchar_t wd[MAX_PATH] = L""; UINT n = GetSystemWindowsDirectoryW(wd, MAX_PATH);
    std::wstring base = n ? std::wstring(wd, n) : L"C:\\Windows";
    CreateDirectoryW(L"C:\\ProgramData\\Spufme", nullptr);
    CreateDirectoryW(cacheDir.c_str(), nullptr);
    PeDebug nt, mss, sp, cp;
    if (!ReadPeDebugInfo(base + L"\\System32\\ntoskrnl.exe", nt)) { log = L"ntoskrnl debug info unreadable"; return false; }
    if (!ReadPeDebugInfo(base + L"\\System32\\drivers\\mssmbios.sys", mss)) { log = L"mssmbios debug info unreadable"; return false; }
    if (!ReadPeDebugInfo(base + L"\\System32\\drivers\\storport.sys", sp)) { log = L"storport debug info unreadable"; return false; }
    if (!ReadPeDebugInfo(base + L"\\System32\\drivers\\classpnp.sys", cp)) { log = L"classpnp debug info unreadable"; return false; }
    std::wstring pNt, pMss, pSp, pCp, why;
    if (!PdbEnsureCached(cacheDir, nt, pNt, why)) { log = why; return false; }
    if (!PdbEnsureCached(cacheDir, mss, pMss, why)) { log = why; return false; }
    if (!PdbEnsureCached(cacheDir, sp, pSp, why)) { log = why; return false; }
    if (!PdbEnsureCached(cacheDir, cp, pCp, why)) { log = why; return false; }
    PdbFile pnt, pmss, psp, pcp;
    if (!pnt.Open(pNt)) { log = L"ntkrnlmp.pdb parse failed"; return false; }
    if (!pmss.Open(pMss)) { log = L"mssmbios.pdb parse failed"; return false; }
    if (!psp.Open(pSp)) { log = L"storport.pdb parse failed"; return false; }
    if (!pcp.Open(pCp)) { log = L"classpnp.pdb parse failed"; return false; }
    KernelProfile kp{};
    kp.ntVer = kc.ntVer.c_str(); kp.mssVer = kc.mssVer.c_str(); kp.spVer = kc.storportVer.c_str(); kp.cpVer = kc.classpnpVer.c_str();
    uint64_t r = 0;
    if (!PdbFindSym(pnt, nt.secs, "KiSystemCall64", r)) { log = L"KiSystemCall64 missing"; return false; }
    kp.rvaKiSystemCall64 = r;
    { uint64_t s = 0; if (PdbFindSym(pnt, nt.secs, "KiSystemCall64Shadow", s)) kp.rvaKiSystemCall64Shadow = s; else kp.rvaKiSystemCall64Shadow = r; }
    if (!PdbFindSym(pnt, nt.secs, "WmipSMBiosTablePhysicalAddress", r)) { log = L"WmipSMBiosTablePhysicalAddress missing"; return false; } kp.rvaWmipPhys = r;
    if (!PdbFindSym(pnt, nt.secs, "WmipSMBiosTableLength", r)) { log = L"WmipSMBiosTableLength missing"; return false; } kp.rvaWmipLen = r;
    if (!PdbFindSym(pnt, nt.secs, "WmipSMBiosVersionInfo", r)) { log = L"WmipSMBiosVersionInfo missing"; return false; } kp.rvaWmipVer = r;
    if (!PdbFindSym(pnt, nt.secs, "PsLoadedModuleList", r)) { log = L"PsLoadedModuleList missing"; return false; } kp.rvaPsLoadedModuleList = r;
    if (!PdbFindSym(pmss, mss.secs, "SMBiosDriverSMBiosObject", r)) { log = L"SMBiosDriverSMBiosObject missing"; return false; } kp.mssObj0 = (uint32_t)r;
    if (!PdbFindSym(pmss, mss.secs, "SMBiosDriverSMBiosLightObject", r)) { log = L"SMBiosDriverSMBiosLightObject missing"; return false; } kp.mssObj1 = (uint32_t)r;
    // classpnp: _FUNCTIONAL_DEVICE_EXTENSION.LowerPdo
    TpiView tcp; if (!tcp.Open(pcp)) { log = L"classpnp TPI missing"; return false; }
    { uint32_t fl = 0, sz = 0; uint16_t k = 0; uint32_t off = 0, tf = 0;
      if (!TpiFindStruct(tcp, "_FUNCTIONAL_DEVICE_EXTENSION", fl, sz, k)) { log = L"_FUNCTIONAL_DEVICE_EXTENSION missing"; return false; }
      if (!TpiFindMember(tcp, fl, "LowerPdo", 0, 0, off, tf)) { log = L"LowerPdo missing"; return false; }
      kp.fdoLowerPdo = off; }
    // storport: _RAID_UNIT_EXTENSION.Identity.SerialNumber (+ Length at +0, Buffer pointer at +8)
    TpiView tsp; if (!tsp.Open(psp)) { log = L"storport TPI missing"; return false; }
    { uint32_t fl = 0, sz = 0; uint16_t k = 0; uint32_t idOff = 0, idType = 0;
      if (!TpiFindStruct(tsp, "_RAID_UNIT_EXTENSION", fl, sz, k)) { log = L"_RAID_UNIT_EXTENSION missing"; return false; }
      if (!TpiFindMember(tsp, fl, "Identity", 0, 0, idOff, idType)) { log = L"Identity missing"; return false; }
      uint32_t ifl = 0;
      if (!TpiStructFieldList(tsp, idType, ifl)) { log = L"Identity type unresolved"; return false; }
      uint32_t serOff = 0, serType = 0;
      if (!TpiFindMember(tsp, ifl, "SerialNumber", 0, 0, serOff, serType)) { log = L"SerialNumber missing"; return false; }
      kp.unitSerialLen = idOff + serOff; kp.unitSerialBuf = idOff + serOff + 8; kp.unitTag = 0; }
    // storage pass-through hook RVAs (optional; 0 when a symbol is absent)
    { uint64_t s = 0;
      if (PdbFindSym(psp, sp.secs, "RaUnitAtaPassThroughIoctl", s)) kp.rvaSpAtaPt = s;
      if (PdbFindSym(psp, sp.secs, "RaUnitAtaPassThroughMarshalResults", s)) kp.rvaSpAtaMarshal = s;
      if (PdbFindSym(psp, sp.secs, "RaUnitScsiPassThroughIoctl", s)) kp.rvaSpScsiPt = s;
      if (PdbFindSym(psp, sp.secs, "PortPassThroughExMarshalResultsFromSrbEx", s)) kp.rvaSpScsiMarshal = s;
      if (PdbFindSym(psp, sp.secs, "PortPassThroughMarshalResultsFromSrb", s)) kp.rvaSpScsiMarshalCl = s;
      if (PdbFindSym(psp, sp.secs, "NvmeNamespaceStorageProtocolCommandIoctlCompletion", s)) kp.rvaSpNvmeUnitComp = s;
      if (PdbFindSym(psp, sp.secs, "NvmeAdapterStorageProtocolCommandIoctlCompletion", s)) kp.rvaSpNvmeAdpComp = s;
      if (PdbFindSym(pcp, cp.secs, "ClasspDeviceSendIoctlPassThrough", s)) kp.rvaCpScsiPt = s;
    }
    out = kp;
    log = L"resolved";
    return true;
}
