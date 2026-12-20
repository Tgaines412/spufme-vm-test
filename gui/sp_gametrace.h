// sp_gametrace.h — pre-spoof cleanup of previous-account traces: Steam login/config/userdata/logs/cache,
// EasyAntiCheat + BattlEye + game-local logs/crash dumps, other launcher logs/caches (Epic, Battle.net, Riot,
// Ubisoft, EA), crash dumps, and Windows recent-app traces referencing launchers/anti-cheats/games.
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
static bool GcHasAnyVec(const std::wstring& s, const std::vector<std::wstring>& needles) {
    for (auto& n : needles) if (!n.empty() && s.find(n) != std::wstring::npos) return true;
    return false;
}

// Launchers / anti-cheats referenced in Windows recent-app traces.
#define GC_TRACE_NEEDLES { L"steam", L"easyanticheat", L"gameoverlayui", L"battle.net", L"blizzard", L"riotclient", L"riot client", \
    L"ubisoft", L"uplay", L"electronic arts", L"ea desktop", L"eadesktop", L"epicgames", L"battleye", L"vanguard", L"vgc.exe", L"vgtray" }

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

// Top-level .exe names (lowercase, no extension) of every game folder under steamapps\common.
static std::vector<std::wstring> GcCollectGameExeNames(const std::wstring& steam) {
    std::vector<std::wstring> out;
    if (steam.empty()) return out;
    std::wstring common = steam + L"\\steamapps\\common";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((common + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        WIN32_FIND_DATAW fe{}; HANDLE he = FindFirstFileW((common + L"\\" + fd.cFileName + L"\\*.exe").c_str(), &fe);
        if (he == INVALID_HANDLE_VALUE) continue;
        do {
            if (fe.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring n = CleanLower(fe.cFileName);
            if (n.size() > 4) n = n.substr(0, n.size() - 4);
            if (n.size() >= 4 && std::find(out.begin(), out.end(), n) == out.end()) out.push_back(n);
        } while (FindNextFileW(he, &fe));
        FindClose(he);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return out;
}

// Game-local EasyAntiCheat/BattlEye logs/dumps + per-game LocalAppData logs/crash dumps.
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
        for (const wchar_t* sub : { L"EasyAntiCheat", L"EasyAntiCheat_EOS", L"EasyAntiCheatEOS", L"BattlEye" }) {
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
    if (pd[0]) {
        dirs.push_back(std::wstring(pd) + L"\\EasyAntiCheat"); dirs.push_back(std::wstring(pd) + L"\\EasyAntiCheat_EOS");
        dirs.push_back(std::wstring(pd) + L"\\Riot Vanguard\\Logs"); dirs.push_back(std::wstring(pd) + L"\\BattlEye");
    }
    if (la[0]) { dirs.push_back(std::wstring(la) + L"\\EasyAntiCheat"); dirs.push_back(std::wstring(la) + L"\\EasyAntiCheat_EOS"); dirs.push_back(std::wstring(la) + L"\\BattlEye"); }
    if (ad[0]) { dirs.push_back(std::wstring(ad) + L"\\EasyAntiCheat"); dirs.push_back(std::wstring(ad) + L"\\EasyAntiCheat_EOS"); }
    for (auto& d : dirs) {
        if (!GcIsDir(d)) continue;
        n += GcDeletePatternInDir(d, L"*.log", true);
        n += GcDeletePatternInDir(d, L"*.dmp", true);
        n += GcClearDirContents(d + L"\\logs");
    }
    return n;
}

// Other launchers: logs and web caches (Epic, Battle.net, Riot, Ubisoft, EA).
static int GcCleanLauncherLogs() {
    int n = 0;
    wchar_t la[MAX_PATH] = L"", ad[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH);
    std::vector<std::wstring> logDirs;
    if (la[0]) {
        std::wstring L = la;
        logDirs.push_back(L + L"\\EpicGamesLauncher\\Saved\\Logs");
        logDirs.push_back(L + L"\\Battle.net\\Logs");
        logDirs.push_back(L + L"\\Blizzard Entertainment\\Battle.net\\Logs");
        logDirs.push_back(L + L"\\Riot Games\\Riot Client\\Logs");
        logDirs.push_back(L + L"\\Riot Games\\Riot Client\\Data\\Logs");
        logDirs.push_back(L + L"\\Ubisoft Game Launcher\\logs");
        logDirs.push_back(L + L"\\Ubisoft\\Ubisoft Game Launcher\\logs");
        logDirs.push_back(L + L"\\Electronic Arts\\EA Desktop\\Logs");
        logDirs.push_back(L + L"\\Origin\\Logs");
    }
    if (ad[0]) logDirs.push_back(std::wstring(ad) + L"\\Battle.net\\Logs");
    for (auto& d : logDirs) { n += GcDeletePatternInDir(d, L"*.log", true); n += GcDeletePatternInDir(d, L"*.dmp", true); }
    if (la[0]) {
        std::wstring saved = std::wstring(la) + L"\\EpicGamesLauncher\\Saved";
        WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((saved + L"\\webcache*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) n += GcClearDirContents(saved + L"\\" + fd.cFileName); } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    return n;
}

static int GcCleanAllCrashDumps() {
    wchar_t la[MAX_PATH] = L""; if (!GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH)) return 0;
    std::wstring dir = std::wstring(la) + L"\\CrashDumps";
    int n = 0; WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.dmp").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) { if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++; } } while (FindNextFileW(h, &fd));
    FindClose(h);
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

static int GcCleanLauncherPrefetch(const std::vector<std::wstring>& gameExes) {
    int n = 0;
    for (const wchar_t* p : { L"STEAM.EXE-*.pf", L"STEAMWEBHELPER.EXE-*.pf", L"STEAMSERVICE.EXE-*.pf", L"GAMEOVERLAYUI.EXE-*.pf",
                              L"EASYANTICHEAT*.pf", L"EASYANTICHEAT_EOS*.pf", L"STEAMERRORREPORTER.EXE-*.pf", L"STEAMTMP*.EXE-*.pf",
                              L"EPICGAMESLAUNCHER.EXE-*.pf", L"BATTLE.NET.EXE-*.pf", L"BATTLE.NET LAUNCHER.EXE-*.pf",
                              L"RIOTCLIENTSERVICES.EXE-*.pf", L"RIOTCLIENTUX.EXE-*.pf", L"UBISOFTGAMELAUNCHER.EXE-*.pf", L"UPCL.EXE-*.pf",
                              L"UBISOFTGAMELAUNCHER.EXE-*.pf", L"ORIGIN.EXE-*.pf", L"EADESKTOP.EXE-*.pf", L"VGTRAY.EXE-*.pf",
                              L"BESERVICE.EXE-*.pf", L"BESERVICE_X64.EXE-*.pf", L"VGC.EXE-*.pf" })
        n += GcDelPrefetch(p);
    for (auto& g : gameExes) {
        std::wstring up = g; for (auto& c : up) c = (wchar_t)towupper(c);
        n += GcDelPrefetch((up + L".EXE-*.pf").c_str());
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
        total += GcRegDelHkcu(path.c_str(), 1, GC_TRACE_NEEDLES);
    }
    RegCloseKey(root);
    return total;
}

static int GcCleanRecentLnk(const std::vector<std::wstring>& gameExes) {
    wchar_t ad[MAX_PATH] = L""; if (!GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH)) return 0;
    std::wstring dir = std::wstring(ad) + L"\\Microsoft\\Windows\\Recent";
    WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((dir + L"\\*.lnk").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        std::wstring lo = CleanLower(fd.cFileName);
        if (GcHasAny(lo, GC_TRACE_NEEDLES) || GcHasAnyVec(lo, gameExes))
            if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static int GcCleanWer(const std::vector<std::wstring>& gameExes) {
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
                if (GcHasAny(lo, GC_TRACE_NEEDLES) || GcHasAnyVec(lo, gameExes)) del.push_back(dir + L"\\" + fd.cFileName);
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
                if (GcHasAny(lo, GC_TRACE_NEEDLES) || GcHasAnyVec(lo, gameExes))
                    if (DeleteFileW((dir + L"\\" + fd.cFileName).c_str())) n++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    return n;
}


static int GcCleanAllRecentAndJumpLists() {
    int n = 0;
    wchar_t ad[MAX_PATH] = L""; if (!GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH)) return 0;
    std::wstring recent = std::wstring(ad) + L"\\Microsoft\\Windows\\Recent";
    n += GcDeletePatternInDir(recent, L"*.lnk", false);
    n += GcClearDirContents(recent + L"\\AutomaticDestinations");
    n += GcClearDirContents(recent + L"\\CustomDestinations");
    return n;
}

static int GcCleanRecentDocsReg() {
    int n = 0;
    const wchar_t* base = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs";
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, base, 0, KEY_READ | KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        std::vector<std::wstring> vals;
        for (DWORD i = 0; i < 4096; i++) { wchar_t nm[256]; DWORD nl = 256; LONG r = RegEnumValueW(hk, i, nm, &nl, nullptr, nullptr, nullptr, nullptr); if (r == ERROR_NO_MORE_ITEMS) break; if (r == ERROR_SUCCESS) vals.push_back(nm); }
        for (auto& v : vals) if (RegDeleteValueW(hk, v.c_str()) == ERROR_SUCCESS) n++;
        RegCloseKey(hk);
    }
    std::vector<std::wstring> subs;
    HKEY rk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, base, 0, KEY_READ, &rk) == ERROR_SUCCESS) {
        for (DWORD i = 0; i < 256; i++) { wchar_t nm[256]; DWORD nl = 256; LONG r = RegEnumKeyExW(rk, i, nm, &nl, nullptr, nullptr, nullptr, nullptr); if (r == ERROR_NO_MORE_ITEMS) break; if (r == ERROR_SUCCESS) subs.push_back(nm); }
        RegCloseKey(rk);
    }
    for (auto& sb : subs) if (RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(base) + L"\\" + sb).c_str()) == ERROR_SUCCESS) n++;
    return n;
}


static int GcClearShellBags() {
    int n = 0;
    for (const wchar_t* k : { L"Software\\Microsoft\\Windows\\Shell\\BagMRU", L"Software\\Microsoft\\Windows\\Shell\\Bags",
                              L"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU", L"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags" })
        if (RegDeleteTreeW(HKEY_CURRENT_USER, k) == ERROR_SUCCESS) n++;
    return n;
}
static int GcCleanTimeline() {
    wchar_t la[MAX_PATH] = L""; if (!GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH)) return 0;
    int n = 0;
    WIN32_FIND_DATAW fd{};
    std::wstring base = std::wstring(la) + L"\\ConnectedDevicesPlatform";
    HANDLE h = FindFirstFileW((base + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        n += GcDeletePatternInDir(base + L"\\" + fd.cFileName, L"ActivitiesCache.db*", false);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}
static int GcCleanDefenderHistory() {
    int n = 0;
    n += GcDeletePatternInDir(L"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory", L"*", true);
    return n;
}
static int GcCleanSearchIndex() {
    std::wstring dir = L"C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows";
    if (!GcIsDir(dir)) return 0;
    bool stopped = RunHidden(L"net stop WSearch", 20000);
    if (!stopped) return 0;
    int n = GcDeletePatternInDir(dir, L"Windows.edb*", false) + GcDeletePatternInDir(dir, L"*.edb", false);
    RunHidden(L"net start WSearch", 20000);
    return n;
}
static std::vector<std::wstring> GcCollectGameNames(const std::wstring& steam, const std::vector<std::wstring>& gameExes) {
    std::vector<std::wstring> names;
    if (!steam.empty()) {
        std::wstring common = steam + L"\\steamapps\\common";
        WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((common + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) names.push_back(fd.cFileName); } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    for (auto& e : gameExes) if (e.size() >= 4) names.push_back(e);
    return names;
}
static int GcCleanGameUserData(const std::wstring& steam, const std::vector<std::wstring>& gameExes) {
    int n = 0;
    std::vector<std::wstring> names = GcCollectGameNames(steam, gameExes);
    if (names.empty()) return 0;
    wchar_t up[MAX_PATH] = L"", ad[MAX_PATH] = L"", la[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH); GetEnvironmentVariableW(L"APPDATA", ad, MAX_PATH); GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    std::vector<std::wstring> roots;
    if (up[0]) { roots.push_back(std::wstring(up) + L"\\Documents"); roots.push_back(std::wstring(up) + L"\\Saved Games"); }
    if (ad[0]) roots.push_back(std::wstring(ad));
    if (la[0]) roots.push_back(std::wstring(la));
    for (auto& r : roots) {
        if (!GcIsDir(r)) continue;
        WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((r + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        std::vector<std::wstring> matched;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            std::wstring lo = CleanLower(fd.cFileName);
            for (auto& nm : names) if (CleanLower(nm) == lo) { matched.push_back(r + L"\\" + fd.cFileName); break; }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        for (auto& gd : matched) {
            n += GcDeletePatternInDir(gd, L"*.log", true);
            n += GcDeletePatternInDir(gd, L"*.dmp", true);
            for (const wchar_t* sub : { L"Logs", L"logs", L"Crashes", L"CrashReports", L"cache", L"Cache", L"Saved\\Logs", L"Saved\\Crashes" }) {
                std::wstring sd = gd + L"\\" + sub;
                if (GcIsDir(sd)) n += GcDeletePatternInDir(sd, L"*", true);
            }
        }
    }
    return n;
}
static int GcCleanGameRegKeys(const std::wstring& steam, const std::vector<std::wstring>& gameExes) {
    int n = 0;
    std::vector<std::wstring> names = GcCollectGameNames(steam, gameExes);
    if (names.empty()) return 0;
    HKEY sw = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &sw) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> del;
    for (DWORD i = 0; i < 1024; i++) {
        wchar_t nm[256]; DWORD nl = 256;
        LONG r = RegEnumKeyExW(sw, i, nm, &nl, nullptr, nullptr, nullptr, nullptr);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        std::wstring lo = CleanLower(nm);
        for (auto& gn : names) if (CleanLower(gn) == lo) { del.push_back(nm); break; }
    }
    RegCloseKey(sw);
    for (auto& d : del) if (RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(L"Software\\") + d).c_str()) == ERROR_SUCCESS) n++;
    return n;
}

// Pre-spoof cleanup: removes previous Steam-account traces, EAC/BattlEye/game logs, other launcher logs/caches,
// crash dumps and Windows recent traces for launchers / anti-cheats / games.
static CleanupResult RunPreSpoofTraceCleanup() {
    CleanupResult r;
    std::wstring steam;
    bool hasSteam = GcDetectSteam(steam);
    const wchar_t* steamProcs[] = { L"steam.exe" };
    bool steamRunning = ProcessRunningAny(steamProcs, 1);
    std::vector<std::wstring> gameExes = hasSteam ? GcCollectGameExeNames(steam) : std::vector<std::wstring>{};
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
        int sd = GcClearDirContents(steam + L"\\dumps");
        if (sd) CleanItem(r, 0, L"Steam crash dumps", sd); else CleanItem(r, 1, L"Steam crash dumps");
        int geac = GcCleanGameEacLogs(steam + L"\\steamapps\\common");
        if (geac) CleanItem(r, 0, L"Game-local EasyAntiCheat / BattlEye / game log and crash files", geac); else CleanItem(r, 1, L"Game-local EasyAntiCheat / BattlEye / game log and crash files");
    } else {
        CleanItem(r, 1, L"Steam account files (Steam not installed)");
    }
    { wchar_t la[MAX_PATH] = L""; if (GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH)) {
        int hc = GcClearDirContents(std::wstring(la) + L"\\Steam\\htmlcache");
        if (hc) CleanItem(r, 0, L"Steam CEF cache (htmlcache)", hc); else CleanItem(r, 1, L"Steam CEF cache (htmlcache)");
      } else CleanItem(r, 1, L"Steam CEF cache (htmlcache)"); }
    int eac = GcCleanSharedEacLogs();
    if (eac) CleanItem(r, 0, L"EasyAntiCheat / BattlEye / Vanguard log and crash files", eac); else CleanItem(r, 1, L"EasyAntiCheat / BattlEye / Vanguard log and crash files");
    int lch = GcCleanLauncherLogs();
    if (lch) CleanItem(r, 0, L"Other launcher log/cache files (Epic, Battle.net, Riot, Ubisoft, EA)", lch); else CleanItem(r, 1, L"Other launcher log/cache files (Epic, Battle.net, Riot, Ubisoft, EA)");
    int cd = GcCleanAllCrashDumps();
    if (cd) CleanItem(r, 0, L"Crash dumps in LocalAppData\\CrashDumps", cd); else CleanItem(r, 1, L"Crash dumps in LocalAppData\\CrashDumps");
    int pf = GcCleanLauncherPrefetch(gameExes);
    if (pf) CleanItem(r, 0, L"Prefetch entries for launchers / anti-cheats / game exes", pf); else CleanItem(r, 1, L"Prefetch entries for launchers / anti-cheats / game exes");
    int ua = GcCleanUserAssistSteam();
    if (ua) CleanItem(r, 0, L"UserAssist entries for launchers / anti-cheats / games", ua); else CleanItem(r, 1, L"UserAssist entries for launchers / anti-cheats / games");
    int mc = GcRegDelHkcu(L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", 0, GC_TRACE_NEEDLES);
    if (mc) CleanItem(r, 0, L"MuiCache entries for launchers / anti-cheats", mc); else CleanItem(r, 1, L"MuiCache entries for launchers / anti-cheats");
    int rm = GcRegDelHkcu(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 2, GC_TRACE_NEEDLES);
    if (rm) CleanItem(r, 0, L"Run dialog history entries (launchers / anti-cheats)", rm); else CleanItem(r, 1, L"Run dialog history entries (launchers / anti-cheats)");
    int lnk = GcCleanAllRecentAndJumpLists();
    if (lnk) CleanItem(r, 0, L"Recent shortcuts and jump lists (all)", lnk); else CleanItem(r, 1, L"Recent shortcuts and jump lists (all)");
    int rdoc = GcCleanRecentDocsReg();
    if (rdoc) CleanItem(r, 0, L"Explorer RecentDocs history", rdoc); else CleanItem(r, 1, L"Explorer RecentDocs history");
    int wer = GcCleanWer(gameExes);
    if (wer) CleanItem(r, 0, L"Windows Error Reporting entries for launchers / anti-cheats / games", wer); else CleanItem(r, 1, L"Windows Error Reporting entries for launchers / anti-cheats / games");
    int gd = GcCleanGameUserData(hasSteam ? steam : L"", gameExes);
    if (gd) CleanItem(r, 0, L"Game log/crash/cache files in Documents / Saved Games / AppData", gd); else CleanItem(r, 1, L"Game log/crash/cache files in Documents / Saved Games / AppData");
    int gr = GcCleanGameRegKeys(hasSteam ? steam : L"", gameExes);
    if (gr) CleanItem(r, 0, L"Game settings keys under HKCU\\Software", gr); else CleanItem(r, 1, L"Game settings keys under HKCU\\Software");
    int sb = GcClearShellBags();
    if (sb) CleanItem(r, 0, L"ShellBags (BagMRU / Bags)", sb); else CleanItem(r, 1, L"ShellBags (BagMRU / Bags)");
    int tl = GcCleanTimeline();
    if (tl) CleanItem(r, 0, L"Windows Timeline cache (ActivitiesCache.db)", tl); else CleanItem(r, 1, L"Windows Timeline cache (ActivitiesCache.db)");
    bool defDir = GcIsDir(L"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory");
    int df = GcCleanDefenderHistory();
    if (df) CleanItem(r, 0, L"Defender scan history files", df); else if (defDir) CleanItem(r, 2, L"Defender scan history (access denied / tamper protected)", 0); else CleanItem(r, 1, L"Defender scan history files");
    int si = GcCleanSearchIndex();
    if (si) CleanItem(r, 0, L"Windows Search index database (WSearch reset)", si); else CleanItem(r, 1, L"Windows Search index database (WSearch reset)");
    bool arpOk = RunHidden(L"netsh interface ip delete arpcache", 15000);
    if (arpOk) CleanItem(r, 0, L"ARP cache flush", 1); else CleanItem(r, 1, L"ARP cache flush");
    bool dnsOk = RunHidden(L"ipconfig /flushdns", 15000);
    if (dnsOk) CleanItem(r, 0, L"DNS cache flush", 1); else CleanItem(r, 1, L"DNS cache flush");
    CleanItem(r, 2, L"Stale Enum\\DISPLAY / Enum\\SCSI entries (not removed safely)", 0);
    CleanItem(r, 2, L"System/Application event logs (not removed safely)", 0);
    CleanItem(r, 2, L"Amcache application store (not removed safely)", 0);
    return r;
}
