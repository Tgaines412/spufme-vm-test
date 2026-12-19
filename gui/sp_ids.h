// sp_ids.h — Phase 1 extra identifiers: MountedDevices volume labels, USBSTOR/USB instance names,
// and the SYSTEM helper task used to rename protected Enum keys. Reversible + restart-reset aware.
#pragma once
#include "sp_common.h"

static const wchar_t* kJobTaskName = L"SpufmeJob";
static const wchar_t* kMountedPath = L"SYSTEM\\MountedDevices";
static const wchar_t* kUsbStorRoot = L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR";
static const wchar_t* kUsbRoot = L"SYSTEM\\CurrentControlSet\\Enum\\USB";

static bool IsLocalSystem() {
    HANDLE tok = nullptr; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    BYTE buf[256]; DWORD n = 0; bool sys = false;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n)) {
        PSID sid = ((TOKEN_USER*)buf)->User.Sid; LPWSTR s = nullptr;
        if (ConvertSidToStringSidW(sid, &s)) { sys = wcscmp(s, L"S-1-5-18") == 0; LocalFree(s); }
    }
    CloseHandle(tok); return sys;
}
static bool RegValueExists(const wchar_t* path, const wchar_t* name) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegQueryValueExW(hk, name, nullptr, nullptr, nullptr, nullptr);
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}

// ---------------- registry key rename / delete (works for Enum when running as SYSTEM) ----------------
typedef LONG (WINAPI* pRegRenameKeyFn)(HKEY, LPCWSTR, LPCWSTR);
typedef LONG (NTAPI* pNtRenameKeyFn)(HANDLE, void*);
static LONG RegRenameKeyRaw(HKEY hParent, const std::wstring& from, const std::wstring& to) {
    static pRegRenameKeyFn fn = (pRegRenameKeyFn)GetProcAddress(GetModuleHandleW(L"advapi32.dll"), "RegRenameKey");
    if (fn) return fn(hParent, from.c_str(), to.c_str());
    static pNtRenameKeyFn ntfn = (pNtRenameKeyFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtRenameKey");
    if (!ntfn) return ERROR_CALL_NOT_IMPLEMENTED;
    HKEY hSub = nullptr;
    LONG r = RegOpenKeyExW(hParent, from.c_str(), 0, KEY_ALL_ACCESS | DELETE, &hSub);
    if (r != ERROR_SUCCESS) return r;
    struct { USHORT Length, MaximumLength; PWSTR Buffer; } us;
    us.Length = (USHORT)(to.size() * 2); us.MaximumLength = (USHORT)(us.Length + 2); us.Buffer = (PWSTR)to.c_str();
    r = ntfn(hSub, &us);
    RegCloseKey(hSub);
    return r;
}
static bool RegRenameSubKey(const std::wstring& parentRel, const std::wstring& from, const std::wstring& to) {
    if (_wcsicmp(from.c_str(), to.c_str()) == 0) return true;
    HKEY hp = nullptr;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, parentRel.c_str(), 0, KEY_ALL_ACCESS, &hp);
    if (r != ERROR_SUCCESS) r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, parentRel.c_str(), 0, KEY_READ | KEY_WRITE | KEY_CREATE_SUB_KEY, &hp);
    if (r != ERROR_SUCCESS) return false;
    bool ok = RegRenameKeyRaw(hp, from, to) == ERROR_SUCCESS;
    RegCloseKey(hp);
    return ok;
}
static bool RegDeleteSubKeyTree(const std::wstring& parentRel, const std::wstring& name) {
    std::wstring full = parentRel + L"\\" + name;
    LONG r = RegDeleteTreeW(HKEY_LOCAL_MACHINE, full.c_str());
    return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
}
static bool RegSubKeyExists(const std::wstring& parentRel, const std::wstring& name) {
    std::wstring full = parentRel + L"\\" + name; HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    RegCloseKey(hk); return true;
}

// ---------------- generic registry operation + SYSTEM job helper ----------------
struct RegOp { int kind = 0; std::wstring parent, from, to; };   // 0 = rename from->to, 1 = delete key from
static bool ExecRegOpDirect(const RegOp& op) {
    if (op.kind == 0) return RegRenameSubKey(op.parent, op.from, op.to);
    return RegDeleteSubKeyTree(op.parent, op.from);
}
static std::wstring SelfExePath() { wchar_t b[MAX_PATH] = L""; GetModuleFileNameW(nullptr, b, MAX_PATH); return b; }
static bool EnsureSysCopy() {
    CreateDirectoryW(kDataDir, nullptr);
    std::wstring dst = std::wstring(kDataDir) + L"\\spufme.exe";
    if (_wcsicmp(SelfExePath().c_str(), dst.c_str()) == 0) return true;
    return CopyFileW(SelfExePath().c_str(), dst.c_str(), FALSE) != 0;
}
// Runs ops as SYSTEM if the current process is not SYSTEM; returns true only if every op succeeded.
static bool ExecRegOpsSystem(const std::vector<RegOp>& ops, std::wstring& summary) {
    summary.clear();
    if (ops.empty()) return true;
    if (IsLocalSystem()) {
        int okN = 0; for (auto& op : ops) if (ExecRegOpDirect(op)) okN++;
        summary = L"direct " + std::to_wstring(okN) + L"/" + std::to_wstring(ops.size());
        return okN == (int)ops.size();
    }
    if (!EnsureSysCopy()) { summary = L"helper copy failed"; return false; }
    std::wstring dir = kDataDir;
    std::string job;
    for (auto& op : ops) {
        std::wstring l = (op.kind == 0 ? L"RENAME|" : L"DELKEY|") + op.parent + L"|" + op.from + (op.kind == 0 ? L"|" + op.to : L"") + L"\n";
        job += W2U(l);
    }
    if (!FileWriteAll(dir + L"\\sysjob.txt", std::vector<uint8_t>(job.begin(), job.end()))) { summary = L"job write failed"; return false; }
    DeleteFileW((dir + L"\\sysjob.done").c_str()); DeleteFileW((dir + L"\\sysjob.result").c_str());
    std::string cmd = W2U(L"@echo off\r\n\"" + dir + L"\\spufme.exe\" --sysjob > \"" + dir + L"\\sysjob.log\" 2>&1\r\n");
    if (!FileWriteAll(dir + L"\\sysjob.cmd", std::vector<uint8_t>(cmd.begin(), cmd.end()))) { summary = L"cmd write failed"; return false; }
    std::wstring create = L"schtasks.exe /Create /TN " + std::wstring(kJobTaskName) + L" /SC ONSTART /RU SYSTEM /RL HIGHEST /TR \"cmd.exe /c " + dir + L"\\sysjob.cmd\" /F";
    bool okc = RunHidden(create, 30000);
    bool okr = okc && RunHidden(L"schtasks.exe /Run /TN " + std::wstring(kJobTaskName), 15000);
    bool done = false;
    if (okr) for (int i = 0; i < 240; i++) {
        if (GetFileAttributesW((dir + L"\\sysjob.done").c_str()) != INVALID_FILE_ATTRIBUTES) { done = true; break; }
        Sleep(150);
    }
    std::vector<uint8_t> res; FileReadAll(dir + L"\\sysjob.result", res);
    std::wstring rt = U2W(std::string(res.begin(), res.end()));
    RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(kJobTaskName) + L" /F", 15000);
    for (const wchar_t* f : { L"\\sysjob.txt", L"\\sysjob.cmd", L"\\sysjob.log", L"\\sysjob.done", L"\\sysjob.result" })
        DeleteFileW((dir + f).c_str());
    bool all = false;
    size_t p = rt.find(L"SUMMARY|");
    if (p != std::wstring::npos) { int o = 0, f = 0; if (swscanf(rt.c_str() + p + 8, L"%d|%d", &o, &f) == 2) all = (f == 0 && o == (int)ops.size()); }
    size_t e = rt.find(L'\n'); summary = (e == std::wstring::npos) ? rt : rt.substr(0, e);
    if (!done) summary = L"helper timeout";
    return done && all;
}
// entry point for `spufme.exe --sysjob` (runs as SYSTEM via SpufmeJob)
static int RunSysJobHelper() {
    std::wstring dir = kDataDir;
    std::vector<uint8_t> jb; std::wstring out; int okN = 0, failN = 0;
    if (FileReadAll(dir + L"\\sysjob.txt", jb)) {
        std::wstring txt = U2W(std::string(jb.begin(), jb.end()));
        size_t pos = 0;
        while (pos < txt.size()) {
            size_t e = txt.find(L'\n', pos); if (e == std::wstring::npos) e = txt.size();
            std::wstring line = txt.substr(pos, e - pos); pos = e + 1;
            while (!line.empty() && (line.back() == L'\r' || line.back() == L' ')) line.pop_back();
            if (line.empty()) continue;
            std::vector<std::wstring> f; size_t p = 0;
            while (true) { size_t q = line.find(L'|', p); if (q == std::wstring::npos) { f.push_back(line.substr(p)); break; } f.push_back(line.substr(p, q - p)); p = q + 1; }
            RegOp op; bool ok = false;
            if (f.size() >= 4 && f[0] == L"RENAME") { op.kind = 0; op.parent = f[1]; op.from = f[2]; op.to = f[3]; ok = ExecRegOpDirect(op); }
            else if (f.size() >= 3 && f[0] == L"DELKEY") { op.kind = 1; op.parent = f[1]; op.from = f[2]; ok = ExecRegOpDirect(op); }
            if (ok) okN++; else failN++;
            out += (ok ? L"OK|" : L"ERR|") + (f.size() > 1 ? f[1] : L"") + L"|" + (f.size() > 2 ? f[2] : L"") + L"\n";
        }
    } else failN = 1;
    out += L"SUMMARY|" + std::to_wstring(okN) + L"|" + std::to_wstring(failN) + L"\n";
    std::string o = W2U(out); FileWriteAll(dir + L"\\sysjob.result", std::vector<uint8_t>(o.begin(), o.end()));
    std::string d = "done\n"; FileWriteAll(dir + L"\\sysjob.done", std::vector<uint8_t>(d.begin(), d.end()));
    return failN == 0 ? 0 : 1;
}

// ---------------- MountedDevices volume labels (names only; binary mapping data is never altered) ----------------
struct MntVal { std::wstring name; DWORD type = 0; std::vector<uint8_t> data; };
// true when this binary blob is the arrival identity of a drive letter (active volume -> never touch)
static bool MntBlobIsActive(const std::vector<uint8_t>& d) {
    HKEY hk; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMountedPath, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    bool act = false;
    for (DWORD i = 0; !act; i++) {
        wchar_t name[512]; DWORD nl = 512, type = 0, sz = 0;
        LONG r = RegEnumValueW(hk, i, name, &nl, nullptr, &type, nullptr, &sz);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        std::wstring nm(name, nl);
        if (nm.rfind(L"\\DosDevices\\", 0) != 0 || type != REG_BINARY || sz != d.size()) continue;
        std::vector<uint8_t> b(sz); nl = 512;
        if (RegEnumValueW(hk, i, name, &nl, nullptr, &type, b.data(), &sz) == ERROR_SUCCESS && b == d) act = true;
    }
    RegCloseKey(hk); return act;
}
// Only stale/historical \??\Volume{GUID} labels (not referenced by any drive-letter mapping) are returned.
static std::vector<MntVal> EnumMountedVolumeVals() {
    std::vector<MntVal> out; HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMountedPath, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    for (DWORD i = 0; ; i++) {
        wchar_t name[512]; DWORD nl = 512, type = 0, sz = 0;
        LONG r = RegEnumValueW(hk, i, name, &nl, nullptr, &type, nullptr, &sz);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        std::wstring nm(name, nl);
        if (nm.rfind(L"\\??\\Volume{", 0) != 0 || nm.empty() || nm.back() != L'}') continue;
        if (type != REG_BINARY || (sz != 12 && sz != 24)) continue;
        std::vector<uint8_t> d(sz); nl = 512;
        r = RegEnumValueW(hk, i, name, &nl, nullptr, &type, d.data(), &sz);
        if (r != ERROR_SUCCESS) continue;
        d.resize(sz);
        if (MntBlobIsActive(d)) continue;            // active volume mapping: never touched
        out.push_back({ nm, type, d });
    }
    RegCloseKey(hk); return out;
}
struct Phase1Res { int ok = 0, fail = 0; bool any = false; std::wstring detail, why; };

static Phase1Res DoMountedApply(Prof& prof) {
    Phase1Res r;
    auto cur = EnumMountedVolumeVals();
    auto findData = [&](const std::wstring& nm, std::vector<uint8_t>& d) -> bool {
        for (auto& v : cur) if (v.name == nm) { d = v.data; return true; }
        return false;
    };
    std::vector<MntTgt> list; std::vector<std::wstring> used;
    for (auto& e : prof.mnts) {
        std::vector<uint8_t> d;
        if (findData(e.cur, d)) { MntTgt t = e; t.data = d; list.push_back(t); used.push_back(e.cur); if (e.orig != e.cur) used.push_back(e.orig); }
        else if (findData(e.orig, d)) { MntTgt t = e; t.cur = e.orig; t.data = d; list.push_back(t); used.push_back(e.orig); }
    }
    for (auto& v : cur) {
        bool seen = false; for (auto& u : used) if (u == v.name) { seen = true; break; }
        if (!seen && !MntBlobIsActive(v.data)) { MntTgt t; t.orig = v.name; t.cur = v.name; t.data = v.data; list.push_back(t); }
    }
    if (list.empty()) { prof.mnts.clear(); r.detail = L"no mounted volume IDs found on this system"; return r; }
    r.any = true;
    for (auto& e : list) {
        std::wstring nn;
        for (int t = 0; t < 16; t++) {
            std::wstring cand = L"\\??\\Volume{" + RandomGUID(false, true) + L"}";
            bool taken = RegValueExists(kMountedPath, cand.c_str());
            for (auto& v : cur) if (v.name == cand) taken = true;
            if (!taken) { nn = cand; break; }
        }
        if (nn.empty()) { r.fail++; r.why += L" name generation failed"; e.cur = e.cur; continue; }
        DWORD er = 0;
        bool w = SetBinWithFix(kMountedPath, nn.c_str(), e.data, &er);
        std::vector<uint8_t> back; bool rb = w && RegGetBin(kMountedPath, nn.c_str(), back) && back == e.data;
        bool del = true, gone = false;
        if (w && rb) {
            del = DelValWithFix(kMountedPath, e.cur.c_str());
            gone = !RegValueExists(kMountedPath, e.cur.c_str());
        }
        if (w && rb && del && gone) {
            std::wstring oldName = e.cur; e.cur = nn; r.ok++;
            r.detail += (r.detail.empty() ? L"" : L" | ") + e.orig + L" \u2192 " + nn;
            cur.push_back({ nn, REG_BINARY, e.data });
            (void)oldName;
        } else {
            if (w) DelValWithFix(kMountedPath, nn.c_str());
            r.fail++; r.why += L" write/rename verify failed";
        }
    }
    prof.mnts = list;
    return r;
}
static void DoMountedRevert(Prof& prof, int& okN, int& failN, std::wstring& detail) {
    for (auto& e : prof.mnts) {
        bool changed = false;
        if (e.cur != e.orig && RegValueExists(kMountedPath, e.cur.c_str())) {
            if (DelValWithFix(kMountedPath, e.cur.c_str()) && !RegValueExists(kMountedPath, e.cur.c_str())) changed = true;
            else { failN++; detail += L"\nRestore Mounted Volume ID " + e.orig + L": delete spoof value failed"; continue; }
        }
        std::vector<uint8_t> has; bool present = RegGetBin(kMountedPath, e.orig.c_str(), has);
        if (!present || has != e.data) {
            if (SetBinWithFix(kMountedPath, e.orig.c_str(), e.data)) changed = true;
            else { failN++; detail += L"\nRestore Mounted Volume ID " + e.orig + L": value restore failed"; continue; }
        }
        e.cur = e.orig;
        if (changed) { okN++; detail += L"\nRestore Mounted Volume ID: \u2192 '" + e.orig + L"'  (restored)"; }
    }
}
static bool VerifyMounted(const Prof& prof, std::wstring& detail) {
    detail = L"Mounted Volume ID : ";
    if (prof.mnts.empty()) { detail += L"no recorded volume IDs"; return false; }
    bool all = true;
    for (size_t i = 0; i < prof.mnts.size(); i++) {
        auto& e = prof.mnts[i]; std::vector<uint8_t> d;
        bool hasCur = RegGetBin(kMountedPath, e.cur.c_str(), d) && d == e.data;
        bool oldGone = (e.cur == e.orig) || !RegValueExists(kMountedPath, e.orig.c_str());
        bool ok = hasCur && oldGone; if (!ok) all = false;
        if (i) detail += L" | ";
        detail += e.orig + L" \u2192 " + e.cur + (ok ? L" (spoofed)" : L" (not spoofed)");
    }
    return all;
}

// ---------------- USBSTOR / USB serial instance names ----------------
struct UsbInst { std::wstring parent, name; bool stor = false; };
typedef DWORD (WINAPI* pCMLocateFn)(void*, const wchar_t*, ULONG);
static bool IsDevNodeActive(const std::wstring& instId) {
    static pCMLocateFn fn = nullptr; static bool tried = false;
    if (!tried) { tried = true; HMODULE m = LoadLibraryW(L"cfgmgr32.dll"); if (m) fn = (pCMLocateFn)GetProcAddress(m, "CM_Locate_DevNodeW"); }
    if (!fn) return false;
    void* dn = nullptr; return fn(&dn, instId.c_str(), 0) == 0;   // CR_SUCCESS
}
static std::vector<UsbInst> EnumUsbSerialInstances(int* activeSkips = nullptr) {
    std::vector<UsbInst> out;
    struct Root { const wchar_t* path; bool stor; };
    Root roots[2] = { { kUsbStorRoot, true }, { kUsbRoot, false } };
    for (auto& rt : roots) {
        HKEY hr = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, rt.path, 0, KEY_READ, &hr) != ERROR_SUCCESS) continue;
        for (DWORD i = 0; ; i++) {
            wchar_t model[512]; DWORD ml = 512;
            if (RegEnumKeyExW(hr, i, model, &ml, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring m(model, ml);
            if (!rt.stor && m.find(L"&MI_") != std::wstring::npos) continue;   // composite interfaces
            std::wstring parent = std::wstring(rt.path) + L"\\" + m;
            HKEY hm = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, parent.c_str(), 0, KEY_READ, &hm) != ERROR_SUCCESS) continue;
            for (DWORD j = 0; ; j++) {
                wchar_t inst[512]; DWORD il = 512;
                if (RegEnumKeyExW(hm, j, inst, &il, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring nm(inst, il);
                std::wstring devId;
                if (rt.stor) {
                    size_t amp = nm.rfind(L'&');
                    if (amp == std::wstring::npos || amp < 4 || amp + 2 > nm.size()) continue;
                    std::wstring suf = nm.substr(amp + 1);
                    bool digits = !suf.empty() && suf.size() <= 3; for (wchar_t c : suf) if (c < L'0' || c > L'9') digits = false;
                    if (!digits) continue;
                    std::wstring ser = nm.substr(0, amp);
                    if (ser.find(L'&') != std::wstring::npos) continue;
                    devId = L"USBSTOR\\" + m + L"\\" + nm;
                } else {
                    if (nm.size() < 4 || nm.find(L'&') != std::wstring::npos) continue;
                    devId = L"USB\\" + m + L"\\" + nm;
                }
                if (IsDevNodeActive(devId)) { if (activeSkips) (*activeSkips)++; continue; }   // attached device: leave untouched
                out.push_back({ parent, nm, rt.stor });
            }
            RegCloseKey(hm);
        }
        RegCloseKey(hr);
    }
    return out;
}
static std::wstring UsbSerialOf(const std::wstring& parent, const std::wstring& nm) {
    bool stor = parent.find(L"\\USBSTOR\\") != std::wstring::npos;
    if (stor) {
        size_t amp = nm.rfind(L'&');
        if (amp != std::wstring::npos && amp >= 4) {
            std::wstring suf = nm.substr(amp + 1);
            bool digits = !suf.empty() && suf.size() <= 3; for (wchar_t c : suf) if (c < L'0' || c > L'9') digits = false;
            if (digits) return nm.substr(0, amp);
        }
    }
    return nm;
}
static std::wstring GenSpoofSerial(const std::wstring& oser) {
    for (int t = 0; t < 16; t++) {
        std::wstring s = U2W(RandomizeLike(W2U(oser)));
        if (!s.empty() && s != oser) return s;
    }
    return oser + L"X";
}
static Phase1Res DoUsbApply(Prof& prof) {
    Phase1Res r;
    std::vector<RenameTgt> list;
    for (auto& e : prof.usbRenames) {
        if (RegSubKeyExists(e.parent, e.cur)) list.push_back(e);
        else if (RegSubKeyExists(e.parent, e.orig)) { RenameTgt t = e; t.cur = e.orig; list.push_back(t); }
    }
    auto known = [&](const std::wstring& parent, const std::wstring& nm) {
        for (auto& e : list) if (e.parent == parent && (e.cur == nm || e.orig == nm)) return true;
        return false;
    };
    int activeSkips = 0;
    for (auto& f : EnumUsbSerialInstances(&activeSkips))
        if (!known(f.parent, f.name)) { RenameTgt t; t.parent = f.parent; t.orig = f.name; t.cur = f.name; list.push_back(t); }
    if (list.empty()) {
        prof.usbRenames.clear();
        r.detail = activeSkips > 0 ? L"active USB device left unchanged (unplug it to rename its history record on the next Apply)" : L"no removable USB serial instance found on this system";
        return r;
    }
    r.any = true;
    std::vector<std::pair<std::wstring, std::wstring>> smap;
    std::vector<std::wstring> newNames(list.size());
    std::vector<RegOp> ops; std::vector<size_t> opIdx;
    for (size_t i = 0; i < list.size(); i++) {
        auto& e = list[i]; bool stor = e.parent.find(L"\\USBSTOR\\") != std::wstring::npos;
        std::wstring oser = UsbSerialOf(e.parent, e.orig);
        std::wstring nn;
        for (int t = 0; t < 16; t++) {
            std::wstring sser;
            for (auto& kv : smap) if (kv.first == oser) { sser = kv.second; break; }
            if (sser.empty() || t > 0) {
                sser = GenSpoofSerial(oser);
                bool upd = false; for (auto& kv : smap) if (kv.first == oser) { kv.second = sser; upd = true; break; }
                if (!upd) smap.push_back({ oser, sser });
            }
            nn = stor ? sser + e.orig.substr(oser.size()) : sser;
            if (nn != e.cur && !RegSubKeyExists(e.parent, nn)) break;
            nn.clear();
        }
        if (nn.empty()) { r.fail++; r.why += L" name generation failed"; continue; }
        newNames[i] = nn;
        ops.push_back({ 0, e.parent, e.cur, nn }); opIdx.push_back(i);
    }
    std::wstring sum;
    ExecRegOpsSystem(ops, sum);
    // verify every op by readback, mark state per entry
    for (size_t k = 0; k < ops.size(); k++) {
        auto& op = ops[k]; size_t i = opIdx[k]; auto& e = list[i];
        bool ok = RegSubKeyExists(e.parent, op.to) && !RegSubKeyExists(e.parent, op.from);
        if (ok) { e.cur = op.to; r.ok++; r.detail += (r.detail.empty() ? L"" : L" | ") + UsbSerialOf(e.parent, e.orig) + L" \u2192 " + op.to; }
        else { r.fail++; r.why += L" rename verify failed"; }
    }
    prof.usbRenames = list;
    return r;
}
static void DoUsbRevert(Prof& prof, int& okN, int& failN, std::wstring& detail) {
    std::vector<RegOp> ops; std::vector<size_t> opIdx; std::vector<bool> wasRename;
    for (size_t i = 0; i < prof.usbRenames.size(); i++) {
        auto& e = prof.usbRenames[i];
        if (e.cur == e.orig) continue;
        if (!RegSubKeyExists(e.parent, e.cur)) { e.cur = e.orig; continue; }
        if (RegSubKeyExists(e.parent, e.orig)) { ops.push_back({ 1, e.parent, e.cur, L"" }); opIdx.push_back(i); wasRename.push_back(false); }
        else { ops.push_back({ 0, e.parent, e.cur, e.orig }); opIdx.push_back(i); wasRename.push_back(true); }
    }
    if (ops.empty()) return;
    std::wstring sum; ExecRegOpsSystem(ops, sum);
    for (size_t k = 0; k < ops.size(); k++) {
        auto& op = ops[k]; auto& e = prof.usbRenames[opIdx[k]];
        bool ok = wasRename[k] ? (RegSubKeyExists(op.parent, op.to) && !RegSubKeyExists(op.parent, op.from)) : !RegSubKeyExists(op.parent, op.from);
        if (ok) {
            okN++; e.cur = e.orig;
            detail += L"\nRestore USB Serial " + UsbSerialOf(e.parent, e.orig) + L": \u2192 '" + e.orig + L"'  (" + std::wstring(wasRename[k] ? L"restored)" : L"ghost removed)");
        } else {
            failN++;
            detail += L"\nRestore USB Serial " + UsbSerialOf(e.parent, e.orig) + L": failed";
        }
    }
}
static bool VerifyUsb(const Prof& prof, std::wstring& detail) {
    detail = L"USB Serial     : ";
    if (prof.usbRenames.empty()) { detail += L"no recorded USB serial instances"; return false; }
    bool all = true;
    for (size_t i = 0; i < prof.usbRenames.size(); i++) {
        auto& e = prof.usbRenames[i];
        bool hasCur = RegSubKeyExists(e.parent, e.cur);
        bool origGone = (e.cur == e.orig) || !RegSubKeyExists(e.parent, e.orig);
        bool ok = hasCur && origGone; if (!ok) all = false;
        if (i) detail += L" | ";
        std::wstring leaf = e.parent.substr(e.parent.rfind(L'\\') + 1);
        detail += leaf + L"\\" + e.orig + L" \u2192 " + e.cur + (ok ? L" (spoofed)" : L" (not spoofed)");
    }
    return all;
}
