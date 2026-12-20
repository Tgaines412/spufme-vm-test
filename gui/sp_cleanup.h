// sp_cleanup.h — post-spoof trace cleanup (user-mode traces of spufme.exe).
// Best-effort; never touches the protected profile, reset/boot task files, trace.log or the Desktop report (unless asked).
#pragma once
#include "sp_common.h"

struct CleanupResult {
    int cleaned = 0, absent = 0, skipped = 0;
    std::vector<std::wstring> lines;
    std::wstring ShortLine(const std::wstring& label = L"cleanup") const {
        return label + L" " + std::to_wstring(cleaned) + L" cleaned, " + std::to_wstring(skipped) + L" skipped (" + std::to_wstring(absent) + L" not present)";
    }
    std::wstring SummaryLine() const {
        return L"CLEANUP cleaned=" + std::to_wstring(cleaned) + L" absent=" + std::to_wstring(absent) + L" skipped=" + std::to_wstring(skipped);
    }
};

static std::wstring CleanLower(const std::wstring& s) { std::wstring o = s; for (auto& c : o) c = (wchar_t)towlower(c); return o; }
static std::wstring CleanRot13(const std::wstring& s) {
    std::wstring o = s;
    for (auto& c : o) {
        if (c >= L'a' && c <= L'z') c = (wchar_t)(L'a' + (c - L'a' + 13) % 26);
        else if (c >= L'A' && c <= L'Z') c = (wchar_t)(L'A' + (c - L'A' + 13) % 26);
    }
    return o;
}
static void CleanItem(CleanupResult& r, int kind, const std::wstring& item, int count = 0) {
    if (kind == 0) { r.cleaned++; r.lines.push_back(L"cleaned: " + item + (count > 1 ? L" (" + std::to_wstring(count) + L")" : L"")); }
    else if (kind == 1) { r.absent++; r.lines.push_back(L"not present: " + item); }
    else { r.skipped++; r.lines.push_back(L"skipped (not removed safely): " + item); }
}

// Delete values under HKCU\<subkey> whose (mode 0) name, (mode 1) ROT13(name) or (mode 2) string data contain "spufme".
static int CleanHkcuValues(const wchar_t* subkey, int mode) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ | KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> del;
    for (DWORD idx = 0; idx < 4096; idx++) {
        wchar_t name[1024]; DWORD nlen = 1024, type = 0; BYTE data[4096]; DWORD dlen = sizeof(data);
        LONG rr = RegEnumValueW(hk, idx, name, &nlen, nullptr, &type, data, &dlen);
        if (rr == ERROR_NO_MORE_ITEMS) break;
        if (rr != ERROR_SUCCESS) continue;
        std::wstring nm(name, nlen);
        bool hit = false;
        if (mode == 0) hit = CleanLower(nm).find(L"spufme") != std::wstring::npos;
        else if (mode == 1) hit = CleanLower(CleanRot13(nm)).find(L"spufme") != std::wstring::npos;
        else if (type == REG_SZ || type == REG_EXPAND_SZ) {
            DWORD chars = dlen / sizeof(wchar_t); if (chars > 2048) chars = 2048;
            std::wstring val((const wchar_t*)data, chars);
            hit = CleanLower(val).find(L"spufme") != std::wstring::npos;
        }
        if (hit) del.push_back(nm);
    }
    int n = 0;
    for (auto& d : del) if (RegDeleteValueW(hk, d.c_str()) == ERROR_SUCCESS) n++;
    RegCloseKey(hk);
    return n;
}

// UserAssist stores ROT13-encoded executables under ...\UserAssist\<GUID>\Count in HKCU.
static int CleanUserAssist() {
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", 0, KEY_READ, &root) != ERROR_SUCCESS) return 0;
    int total = 0;
    for (DWORD i = 0; i < 256; i++) {
        wchar_t sub[128]; DWORD sl = 128; FILETIME ft{};
        if (RegEnumKeyExW(root, i, sub, &sl, nullptr, nullptr, nullptr, &ft) != ERROR_SUCCESS) break;
        std::wstring path = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\") + sub + L"\\Count";
        total += CleanHkcuValues(path.c_str(), 1);
    }
    RegCloseKey(root);
    return total;
}

static int CleanPrefetch() {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(L"C:\\Windows\\Prefetch\\SPUFME.EXE-*.pf", &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do { std::wstring p = std::wstring(L"C:\\Windows\\Prefetch\\") + fd.cFileName; if (DeleteFileW(p.c_str())) n++; } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int CleanTransientJob() {
    int n = 0;
    for (const wchar_t* f : { L"sysjob.txt", L"sysjob.cmd", L"sysjob.log", L"sysjob.done", L"sysjob.result" })
        if (DeleteFileW((std::wstring(kDataDir) + L"\\" + f).c_str())) n++;
    return n;
}

// Removes user-mode traces of spufme.exe. NEVER touches profile.bin, host.exe, reset.cmd, boot.cmd, cache\, tasks,
// trace.log or (by default) the Desktop report. Items that cannot be removed safely are reported as skipped.
static CleanupResult RunPostSpoofCleanup(bool deleteDesktopLog = false) {
    CleanupResult r;
    int pf = CleanPrefetch();
    if (pf > 0) CleanItem(r, 0, L"Prefetch entries for spufme.exe", pf); else CleanItem(r, 1, L"Prefetch entries for spufme.exe");
    int ua = CleanUserAssist();
    if (ua > 0) CleanItem(r, 0, L"UserAssist entries for spufme.exe", ua); else CleanItem(r, 1, L"UserAssist entries for spufme.exe");
    int mc = CleanHkcuValues(L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", 0);
    if (mc > 0) CleanItem(r, 0, L"MuiCache entries for spufme.exe", mc); else CleanItem(r, 1, L"MuiCache entries for spufme.exe");
    int rm = CleanHkcuValues(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 2);
    if (rm > 0) CleanItem(r, 0, L"Run dialog history entries", rm); else CleanItem(r, 1, L"Run dialog history entries");
    int tj = CleanTransientJob();
    if (tj > 0) CleanItem(r, 0, L"Transient job files", tj); else CleanItem(r, 1, L"Transient job files");
    if (deleteDesktopLog) {
        std::wstring dl = DesktopLogPath();
        if (DeleteFileW(dl.c_str())) CleanItem(r, 0, L"Desktop report (spufme-log.txt)", 1); else CleanItem(r, 1, L"Desktop report (spufme-log.txt)");
    }
    CleanItem(r, 2, L"System event log service-install records", 0);
    CleanItem(r, 2, L"Amcache application store", 0);
    CleanItem(r, 2, L"Kernel unloaded-driver history", 0);
    return r;
}

// ---------------- v1.32 stealth teardown ----------------
// Removes the Spufme files/tasks/logs that are not needed while a spoof is active, leaving only the DPAPI-encrypted
// profile (needed for Revert / the next run / same identity). Auto-restore at restart is disabled while stealth is on.
struct StealthResult { int removed = 0; std::vector<std::wstring> lines; };
static int StealthDelTree(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring p = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { n += StealthDelTree(p); RemoveDirectoryW(p.c_str()); }
        else if (DeleteFileW(p.c_str())) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}
static StealthResult RunStealthTeardown() {
    StealthResult r;
    for (const wchar_t* tn : { kResetTaskName, kTaskName }) {
        if (!RunHidden(L"schtasks.exe /Query /TN " + std::wstring(tn), 10000)) continue;
        if (RunHidden(L"schtasks.exe /Delete /TN " + std::wstring(tn) + L" /F", 15000)) { r.removed++; r.lines.push_back(std::wstring(L"removed task ") + tn); }
    }
    for (const wchar_t* f : { L"\\host.exe", L"\\reset.cmd", L"\\boot.cmd", L"\\trace.log" }) {
        std::wstring p = std::wstring(kDataDir) + f;
        if (DeleteFileW(p.c_str())) { r.removed++; r.lines.push_back(std::wstring(L"removed ") + (f + 1)); }
    }
    int cn = StealthDelTree(std::wstring(kDataDir) + L"\\cache");
    if (cn > 0) { r.removed++; r.lines.push_back(L"removed cache files (" + std::to_wstring(cn) + L")"); }
    RemoveDirectoryW((std::wstring(kDataDir) + L"\\cache").c_str());   // remove the now-empty folder itself
    for (const wchar_t* f : { L"\\sysjob.txt", L"\\sysjob.cmd", L"\\sysjob.log", L"\\sysjob.done", L"\\sysjob.result" })
        DeleteFileW((std::wstring(kDataDir) + f).c_str());
    if (DeleteFileW(DesktopLogPath().c_str())) { r.removed++; r.lines.push_back(L"removed Desktop log"); }
    return r;
}
