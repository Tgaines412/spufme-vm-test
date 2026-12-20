// sp_gametrace.h — pre-spoof cleanup of previous-account traces: Steam login/config/userdata/logs/cache,
// EasyAntiCheat + game-local logs/crash dumps, and Windows recent-app traces referencing Steam/EAC/games.
// Best effort; never touches game installs, EAC services/drivers, or the Spufme profile/tasks.
#pragma once
#include "sp_cleanup.h"
#include <initializer_list>

static bool GcPathExists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
static bool GcIsDir(const std::wstring& p) { DWORD a = GetFileAttributesW(p.c_str()); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }

static int GcDeleteTree(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring p = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { n += GcDeleteTree(p); RemoveDirectoryW(p.c_str()); }
        else if (DeleteFileW(p.c_str())) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

// Delete the contents of dir (files + subfolders) but keep dir itself; returns number of entries removed.
static int GcClearDirContents(const std::wstring& dir) {
    if (!GcIsDir(dir)) return 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring p = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { n += GcDeleteTree(p); if (RemoveDirectoryW(p.c_str())) n++; }
        else if (DeleteFileW(p.c_str())) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int GcDeletePatternInDir(const std::wstring& dir, const wchar_t* pattern, bool recurse) {
    if (!GcIsDir(dir)) return 0;
    int n = 0; WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\" + pattern).c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++; } } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (recurse) {
        HANDLE hd = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (hd != INVALID_HANDLE_VALUE) {
            do {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L".."))
                    n += GcDeletePatternInDir(dir + L"\\" + fd.cFileName, pattern, true);
            } while (FindNextFileW(hd, &fd));
            FindClose(hd);
        }
    }
    return n;
}

static bool GcHasAny(const std::wstring& s, std::initializer_list<const wchar_t*> needles) {
    for (auto n : needles) if (s.find(n) != std::wstring::npos) return true;
    return false;
}

// Delete values under HKCU\<subkey> whose (mode 0) name, (mode 1) ROT13(name) or (mode 2) string data match a needle.
static int GcRegDelHkcu(const wchar_t* subkey, int mode, std::initializer_list<const wchar_t*> needles) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ | KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> del;
    for (DWORD idx = 0; idx < 8192; idx++) {
        wchar_t name[1024]; DWORD nlen = 1024, type = 0; BYTE data[4096]; DWORD dlen = sizeof(data);
        LONG rr = RegEnumValueW(hk, idx, name, &nlen, nullptr, &type, data, &dlen);
        if (rr == ERROR_NO_MORE_ITEMS) break;
        if (rr != ERROR_SUCCESS) continue;
        std::wstring nm(name, nlen);
        bool hit = false;
        if (mode == 0) hit = GcHasAny(CleanLower(nm), needles);
        else if (mode == 1) hit = GcHasAny(CleanLower(CleanRot13(nm)), needles);
        else if (type == REG_SZ || type == REG_EXPAND_SZ) {
            DWORD chars = dlen / sizeof(wchar_t); if (chars > 2048) chars = 2048;
            hit = GcHasAny(CleanLower(std::wstring((const wchar_t*)data, chars)), needles);
        }
        if (hit) del.push_back(nm);
    }
    int n = 0;
    for (auto& d : del) if (RegDeleteValueW(hk, d.c_str()) == ERROR_SUCCESS) n++;
    RegCloseKey(hk);
    return n;
}

static bool GcDetectSteam(std::wstring& root) {
    std::wstring p;
    if (RegGetStr(L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath", p) && GcIsDir(p)) { root = p; return true; }
    if (RegGetStr(L"SOFTWARE\\Valve\\Steam", L"InstallPath", p) && GcIsDir(p)) { root = p; return true; }
    for (const wchar_t* c : { L"C:\\Program Files (x86)\\Steam", L"C:\\Program Files\\Steam", L"C:\\Steam" }) if (GcIsDir(c)) { root = c; return true; }
    return false;
}

static int GcRemoveSteamUserdata(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        bool numeric = fd.cFileName[0] != 0;
        for (const wchar_t* p = fd.cFileName; *p; p++) if (*p < L'0' || *p > L'9') { numeric = false; break; }
        if (!numeric) continue;
        std::wstring p = dir + L"\\" + fd.cFileName;
        GcDeleteTree(p);
        if (RemoveDirectoryW(p.c_str())) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int GcSteamRegClean() {
    int n = 0;
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_READ | KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        for (const wchar_t* v : { L"AutoLoginUser", L"RememberPassword", L"LastGameNameUsed", L"PseudoConfig", L"RunningAppID", L"SteamID" })
            if (RegDeleteValueW(hk, v) == ERROR_SUCCESS) n++;
        RegCloseKey(hk);
    }
    if (RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\Apps") == ERROR_SUCCESS) n++;
    return n;
}

// Game-local EasyAntiCheat logs/dumps + per-game LocalAppData logs/crash dumps (game folders under steamapps\common).
static int GcCleanGameEacLogs(const std::wstring& commonDir) {
    int n = 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((commonDir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    wchar_t la[MAX_PATH] = L""; GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring gdir = commonDir + L"\\" + fd.cFileName;
        n += GcDeletePatternInDir(gdir, L"EasyAntiCheat*.log", false);
        for (const wchar_t* sub : { L"EasyAntiCheat", L"EasyAntiCheat_EOS", L"EasyAntiCheatEOS" }) {
            std::wstring ed = gdir + L"\\" + sub;
            if (!GcIsDir(ed)) continue;
            n += GcDeletePatternInDir(ed, L"*.log", true);
            n += GcDeletePatternInDir(ed, L"*.dmp", true);
            n += GcClearDirContents(ed + L"\\logs");
        }
        if (la[0]) {
            std::wstring gd = std::wstring(la) + L"\\" + fd.cFileName;
            n += GcDeletePatternInDir(gd + L"\\Saved\\Logs", L"*.log", false);
            n += GcDeletePatternInDir(gd + L"\\Saved\\Crashes", L"*.dmp", true);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int GcCleanSharedEacLogs() {
    int n = 0;
    wchar_t la[MAX_PATH] = L"", ad[MAX_PATH] = L"", pd[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH);
    GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
    std::vector<std::wstring> dirs = {
        L"C:\\Program Files (x86)\\EasyAntiCheat", L"C:\\Program Files (x86)\\EasyAntiCheat_EOS",
        L"C:\\Program Files\\EasyAntiCheat", L"C:\\Program Files\\EasyAntiCheat_EOS",
    };
    if (pd[0]) { dirs.push_back(std::wstring(pd) + L"\\EasyAntiCheat"); dirs.push_back(std::wstring(pd) + L"\\EasyAntiCheat_EOS"); }
    if (la[0]) { dirs.push_back(std::wstring(la) + L"\\EasyAntiCheat"); dirs.push_back(std::wstring(la) + L"\\EasyAntiCheat_EOS"); }
    if (ad[0]) { dirs.push_back(std::wstring(ad) + L"\\EasyAntiCheat"); dirs.push_back(std::wstring(ad) + L"\\EasyAntiCheat_EOS"); }
    for (auto& d : dirs) {
        if (!GcIsDir(d)) continue;
        n += GcDeletePatternInDir(d, L"*.log", false);
        n += GcDeletePatternInDir(d, L"*.dmp", false);
        n += GcClearDirContents(d + L"\\logs");
    }
    return n;
}

static int GcDelPrefetch(const wchar_t* pattern) {
    int n = 0; WIN32_FIND_DATAW fd{};
    std::wstring dir = L"C:\\Windows\\Prefetch";
    HANDLE h = FindFirstFileW((dir + L"\\" + pattern).c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++; } } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int GcCleanSteamPrefetch(const std::wstring& steam) {
    int n = 0;
    for (const wchar_t* p : { L"STEAM.EXE-*.pf", L"STEAMWEBHELPER.EXE-*.pf", L"STEAMSERVICE.EXE-*.pf", L"GAMEOVERLAYUI.EXE-*.pf",
                              L"EASYANTICHEAT*.pf", L"EASYANTICHEAT_EOS*.pf", L"STEAMERRORREPORTER.EXE-*.pf", L"STEAMTMP*.EXE-*.pf" })
        n += GcDelPrefetch(p);
    if (!steam.empty()) {
        std::wstring common = steam + L"\\steamapps\\common";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((common + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
                std::wstring gdir = common + L"\\" + fd.cFileName;
                WIN32_FIND_DATAW fe{}; HANDLE he = FindFirstFileW((gdir + L"\\*.exe").c_str(), &fe);
                if (he != INVALID_HANDLE_VALUE) {
                    do {
                        if (fe.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                        std::wstring ex = fe.cFileName; for (auto& c : ex) c = (wchar_t)towupper(c);
                        n += GcDelPrefetch((ex + L"-*.pf").c_str());
                    } while (FindNextFileW(he, &fe));
                    FindClose(he);
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    return n;
}

static int GcCleanUserAssistSteam() {
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", 0, KEY_READ, &root) != ERROR_SUCCESS) return 0;
    int total = 0;
    for (DWORD i = 0; i < 256; i++) {
        wchar_t sub[128]; DWORD sl = 128; FILETIME ft{};
        if (RegEnumKeyExW(root, i, sub, &sl, nullptr, nullptr, nullptr, &ft) != ERROR_SUCCESS) break;
        std::wstring path = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\") + sub + L"\\Count";
        total += GcRegDelHkcu(path.c_str(), 1, { L"steam", L"easyanticheat", L"gameoverlayui" });
    }
    RegCloseKey(root);
    return total;
}

static int GcCleanRecentLnk() {
    wchar_t ad[MAX_PATH] = L""; if (!GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH)) return 0;
    std::wstring dir = std::wstring(ad) + L"\\Microsoft\\Windows\\Recent";
    WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((dir + L"\\*.lnk").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        std::wstring lo = CleanLower(fd.cFileName);
        if (lo.find(L"steam") != std::wstring::npos || lo.find(L"easyanticheat") != std::wstring::npos)
            if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int GcCleanWer() {
    int n = 0;
    wchar_t pd[MAX_PATH] = L"", la[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
    GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    if (pd[0]) {
        for (const wchar_t* sub : { L"\\Microsoft\\Windows\\WER\\ReportArchive", L"\\Microsoft\\Windows\\WER\\ReportQueue", L"\\Microsoft\\Windows\\WER\\Temp" }) {
            std::wstring dir = std::wstring(pd) + sub;
            WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE) continue;
            std::vector<std::wstring> del;
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
                std::wstring lo = CleanLower(fd.cFileName);
                if (lo.find(L"steam") != std::wstring::npos || lo.find(L"easyanticheat") != std::wstring::npos) del.push_back(dir + L"\\" + fd.cFileName);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
            for (auto& d : del) if (GcDeleteTree(d) > 0 || RemoveDirectoryW(d.c_str())) n++;
        }
    }
    if (la[0]) {
        std::wstring dir = std::wstring(la) + L"\\CrashDumps";
        WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((dir + L"\\*.dmp").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                std::wstring lo = CleanLower(fd.cFileName);
                if (lo.find(L"steam") != std::wstring::npos || lo.find(L"easyanticheat") != std::wstring::npos)
                    if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    return n;
}

// Pre-spoof cleanup: removes previous Steam-account traces, EAC/game logs and Windows recent traces for Steam/EAC/games.
static CleanupResult RunPreSpoofTraceCleanup() {
    CleanupResult r;
    std::wstring steam;
    bool hasSteam = GcDetectSteam(steam);
    const wchar_t* steamProcs[] = { L"steam.exe" };
    bool steamRunning = ProcessRunningAny(steamProcs, 1);
    if (hasSteam && steamRunning) {
        CleanItem(r, 2, L"Steam account files (Steam is running - close Steam and click Apply again)", 0);
    } else if (hasSteam) {
        { std::wstring f = steam + L"\\config\\loginusers.vdf"; if (GcPathExists(f) && DeleteFileW(f.c_str())) CleanItem(r, 0, L"Steam saved logins (loginusers.vdf)", 1); else CleanItem(r, 1, L"Steam saved logins (loginusers.vdf)"); }
        { std::wstring f = steam + L"\\config\\config.vdf"; if (GcPathExists(f) && DeleteFileW(f.c_str())) CleanItem(r, 0, L"Steam client config with account list (config.vdf)", 1); else CleanItem(r, 1, L"Steam client config with account list (config.vdf)"); }
        int logs = GcClearDirContents(steam + L"\\logs");
        if (logs) CleanItem(r, 0, L"Steam log files", logs); else CleanItem(r, 1, L"Steam log files");
        int cache = GcClearDirContents(steam + L"\\appcache\\httpcache") + GcClearDirContents(steam + L"\\config\\avatarcache");
        if (cache) CleanItem(r, 0, L"Steam web/avatar cache files", cache); else CleanItem(r, 1, L"Steam web/avatar cache files");
        int ud = GcRemoveSteamUserdata(steam + L"\\userdata");
        if (ud) CleanItem(r, 0, L"Steam per-account userdata folders", ud); else CleanItem(r, 1, L"Steam per-account userdata folders");
        int reg = GcSteamRegClean();
        if (reg) CleanItem(r, 0, L"Steam login registry values", reg); else CleanItem(r, 1, L"Steam login registry values");
        int geac = GcCleanGameEacLogs(steam + L"\\steamapps\\common");
        if (geac) CleanItem(r, 0, L"Game-local EasyAntiCheat / game log and crash files", geac); else CleanItem(r, 1, L"Game-local EasyAntiCheat / game log and crash files");
    } else {
        CleanItem(r, 1, L"Steam account files (Steam not installed)");
    }
    { wchar_t la[MAX_PATH] = L""; if (GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH)) {
        int hc = GcClearDirContents(std::wstring(la) + L"\\Steam\\htmlcache");
        if (hc) CleanItem(r, 0, L"Steam CEF cache (htmlcache)", hc); else CleanItem(r, 1, L"Steam CEF cache (htmlcache)");
      } else CleanItem(r, 1, L"Steam CEF cache (htmlcache)"); }
    int eac = GcCleanSharedEacLogs();
    if (eac) CleanItem(r, 0, L"EasyAntiCheat log and crash files", eac); else CleanItem(r, 1, L"EasyAntiCheat log and crash files");
    int pf = GcCleanSteamPrefetch(hasSteam ? steam : L"");
    if (pf) CleanItem(r, 0, L"Prefetch entries for Steam / EasyAntiCheat / game exes", pf); else CleanItem(r, 1, L"Prefetch entries for Steam / EasyAntiCheat / game exes");
    int ua = GcCleanUserAssistSteam();
    if (ua) CleanItem(r, 0, L"UserAssist entries for Steam / EasyAntiCheat / games", ua); else CleanItem(r, 1, L"UserAssist entries for Steam / EasyAntiCheat / games");
    int mc = GcRegDelHkcu(L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", 0, { L"steam", L"easyanticheat" });
    if (mc) CleanItem(r, 0, L"MuiCache entries for Steam / EasyAntiCheat", mc); else CleanItem(r, 1, L"MuiCache entries for Steam / EasyAntiCheat");
    int rm = GcRegDelHkcu(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 2, { L"steam", L"easyanticheat" });
    if (rm) CleanItem(r, 0, L"Run dialog history entries (Steam / EasyAntiCheat)", rm); else CleanItem(r, 1, L"Run dialog history entries (Steam / EasyAntiCheat)");
    int lnk = GcCleanRecentLnk();
    if (lnk) CleanItem(r, 0, L"Recent shortcuts for Steam / EasyAntiCheat", lnk); else CleanItem(r, 1, L"Recent shortcuts for Steam / EasyAntiCheat");
    int wer = GcCleanWer();
    if (wer) CleanItem(r, 0, L"Windows Error Reporting entries for Steam / EasyAntiCheat", wer); else CleanItem(r, 1, L"Windows Error Reporting entries for Steam / EasyAntiCheat");
    CleanItem(r, 2, L"System/Application event logs (not removed safely)", 0);
    CleanItem(r, 2, L"Amcache application store (not removed safely)", 0);
    CleanItem(r, 2, L"ShellBags and jump lists (not removed safely)", 0);
    return r;
}
