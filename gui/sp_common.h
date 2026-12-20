// sp_common.h — strings, registry, NIC enumeration, RNG, DPAPI profile (v2), SMBIOS table helpers.
#pragma once
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WINVER 0x0A00
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <iptypes.h>
#include <ipifcons.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <ctime>
#include <string>
#include <vector>
#include <algorithm>

// ---------------- strings ----------------
static std::string W2U(const std::wstring& w) {
    if (w.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return std::string();
    std::string s; s.resize(need);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], need, nullptr, nullptr);
    return s;
}
static std::wstring U2W(const std::string& s) {
    if (s.empty()) return std::wstring();
    int need = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (need <= 0) return std::wstring();
    std::wstring w; w.resize(need);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], need);
    return w;
}
static std::string TrimSp(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == 0 || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == 0 || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}
static std::string UpperA(std::string s) { for (auto& c : s) c = (char)toupper((unsigned char)c); return s; }
// Serial comparison key: uppercase, separators (space - _ .) removed.
static std::string NormSerial(const std::string& s) {
    std::string o;
    for (unsigned char c : s) { if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == 0 || c == '-' || c == '_' || c == '.') continue; o.push_back((char)toupper(c)); }
    return o;
}
static bool EqUpperTrim(const std::string& a, const std::string& b) { return UpperA(TrimSp(a)) == UpperA(TrimSp(b)); }
static std::wstring HexW(uint64_t v) { wchar_t b[32]; swprintf(b, 32, L"0x%016llX", (unsigned long long)v); return b; }
static std::wstring Ellipsis(const std::wstring& s, size_t maxLen) {
    if (s.size() <= maxLen) return s;
    if (maxLen < 2) return s.substr(0, maxLen);
    return s.substr(0, maxLen - 1) + L"\u2026";
}
static std::wstring JoinW(const std::vector<std::wstring>& v, const std::wstring& sep) {
    std::wstring o; for (size_t i = 0; i < v.size(); i++) { if (i) o += sep; o += v[i]; } return o;
}

// ---------------- crash log: written through to disk so it survives a bugcheck; mirrored to the Desktop ----------------
static void WriteThroughFile(const std::wstring& path, const std::string& data, bool recreate) {
    HANDLE h = CreateFileW(path.c_str(), recreate ? GENERIC_WRITE : FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           recreate ? CREATE_ALWAYS : OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    if (!data.empty()) WriteFile(h, data.data(), (DWORD)data.size(), &wr, nullptr);
    FlushFileBuffers(h);
    CloseHandle(h);
}
static std::wstring DesktopLogPath() {
    wchar_t buf[MAX_PATH] = L"";
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, 0, buf)) && buf[0]) return std::wstring(buf) + L"\\spufme-log.txt";
    wchar_t up[MAX_PATH] = L""; DWORD n = GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH);
    if (n && up[0]) return std::wstring(up, n) + L"\\Desktop\\spufme-log.txt";
    return L"C:\\Users\\Public\\Desktop\\spufme-log.txt";
}
static std::wstring LogStamp() {
    SYSTEMTIME st{}; GetLocalTime(&st); wchar_t b[64];
    swprintf(b, 64, L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}
// logging sinks are defined after the SHA-256 helper and data paths below (redacted output)
static void TraceReset();
static void DeskLogReset();
static void Trace(const wchar_t* fmt, ...);
static void DeskLog(const std::wstring& line);

// ---------------- RNG ----------------
static bool RandFill(void* p, size_t n) {
    if (BCryptGenRandom(nullptr, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) return true;
    uint8_t* b = (uint8_t*)p; for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(rand() ^ (rand() << 8));
    return false;
}
static std::wstring RandHexW(int n, bool upper = true) {
    static const wchar_t* H = L"0123456789ABCDEF"; static const wchar_t* h = L"0123456789abcdef";
    const wchar_t* tbl = upper ? H : h;
    std::vector<uint8_t> r((size_t)n); RandFill(r.data(), r.size());
    std::wstring s; s.resize(n);
    for (int i = 0; i < n; i++) s[i] = tbl[r[i] & 15];
    return s;
}
static std::wstring RandNameSuffix(int nhex) {
    std::vector<uint8_t> r((size_t)nhex); RandFill(r.data(), r.size());
    std::wstring s; s.resize(nhex);
    for (int i = 0; i < nhex; i++) s[i] = L"0123456789ABCDEF"[r[i] & 15];
    return s;
}
static std::wstring RandomGUID(bool braces, bool lower) {
    uint8_t b[16]; RandFill(b, 16);
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80);
    wchar_t buf[64];
    swprintf(buf, 64, L"%s%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X%s",
        braces ? L"{" : L"", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15], braces ? L"}" : L"");
    std::wstring s = buf;
    if (lower) for (auto& c : s) c = towlower(c);
    return s;
}
static std::string MacHex(const uint8_t m[6]) { char b[16]; snprintf(b, 16, "%02X%02X%02X%02X%02X%02X", m[0], m[1], m[2], m[3], m[4], m[5]); return b; }
static bool MacFromHex(const std::string& h, uint8_t m[6]) {
    if (h.size() != 12) return false;
    auto hv = [](char c) -> int { if (c >= '0' && c <= '9') return c - '0'; if (c >= 'A' && c <= 'F') return c - 'A' + 10; if (c >= 'a' && c <= 'f') return c - 'a' + 10; return -1; };
    for (int i = 0; i < 6; i++) { int a = hv(h[i * 2]), b = hv(h[i * 2 + 1]); if (a < 0 || b < 0) return false; m[i] = (uint8_t)((a << 4) | b); }
    return true;
}
// Randomize a string preserving character classes / separators / length.
static std::string RandomizeLike(const std::string& in) {
    static const char* D = "0123456789";
    static const char* HX = "ABCDEF";
    static const char* hx = "abcdef";
    static const char* ULC = "GHIJKLMNOPQRSTUVWXYZ";
    static const char* llc = "ghijklmnopqrstuvwxyz";
    auto pick = [](const char* set, int n, uint8_t r) { return set[r % n]; };
    std::vector<uint8_t> rb(in.size() + 1); RandFill(rb.data(), rb.size());
    std::string out = in;
    for (int attempt = 0; attempt < 8; attempt++) {
        if (attempt) RandFill(rb.data(), rb.size());
        for (size_t i = 0; i < in.size(); i++) {
            char c = in[i]; uint8_t r = rb[i];
            if (c >= '0' && c <= '9') out[i] = pick(D, 10, r);
            else if (c >= 'A' && c <= 'F') out[i] = pick(HX, 6, r);
            else if (c >= 'a' && c <= 'f') out[i] = pick(hx, 6, r);
            else if (c >= 'G' && c <= 'Z') out[i] = pick(ULC, 20, r);
            else if (c >= 'g' && c <= 'z') out[i] = pick(llc, 20, r);
            else out[i] = c;
        }
        if (out != in) break;
    }
    return out;
}
static std::wstring RandMac() {
    uint8_t b[6]; RandFill(b, 6);
    b[0] = (uint8_t)((b[0] & 0xFC) | 0x02); // locally administered, unicast
    wchar_t buf[16]; swprintf(buf, 16, L"%02X%02X%02X%02X%02X%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
    return buf;
}
static bool HasLowerW(const std::wstring& s) { for (auto c : s) if (c >= L'a' && c <= L'z') return true; return false; }

// ---------------- registry ----------------
static bool RegGetStr(const wchar_t* path, const wchar_t* name, std::wstring& out) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    wchar_t buf[1024]; DWORD sz = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)buf, &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    buf[(sz / 2 < 1023) ? (sz / 2) : 1023] = 0; out = buf; return true;
}
static bool RegSetStr(const wchar_t* path, const wchar_t* name, const std::wstring& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegGetDword(const wchar_t* path, const wchar_t* name, DWORD& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD sz = sizeof(v), type = 0; LONG r = RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)&v, &sz);
    RegCloseKey(hk); return r == ERROR_SUCCESS && type == REG_DWORD;
}
static bool RegSetDword(const wchar_t* path, const wchar_t* name, DWORD v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegGetBin(const wchar_t* path, const wchar_t* name, std::vector<uint8_t>& out) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD sz = 0, type = 0;
    if (RegQueryValueExW(hk, name, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || type != REG_BINARY) { RegCloseKey(hk); return false; }
    out.resize(sz);
    LONG r = RegQueryValueExW(hk, name, nullptr, &type, out.data(), &sz);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS) { out.clear(); return false; }
    out.resize(sz); return true;
}
static bool RegSetBin(const wchar_t* path, const wchar_t* name, const std::vector<uint8_t>& v) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_BINARY, v.data(), (DWORD)v.size());
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegDelVal(const wchar_t* path, const wchar_t* name) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegDeleteValueW(hk, name);
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegKeyExists(const wchar_t* path) {
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    RegCloseKey(hk); return true;
}
static const wchar_t* kRegWu = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";
struct NameVal { std::wstring path, name, val; };
struct EdidOrig { std::wstring keyRel; std::vector<uint8_t> orig; };
static const NameVal kWinNameDefs[] = {
    { L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", L"ComputerName", L"" },
    { L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", L"ComputerName", L"" },
    { L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"Hostname", L"" },
    { L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"NV Hostname", L"" },
};
static bool EnablePrivilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp{}; LUID luid; bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        tp.PrivilegeCount = 1; tp.Privileges[0].Luid = luid; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != 0 && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok); return ok;
}
static LONG RegSetStrRet(const wchar_t* path, const wchar_t* name, const std::wstring& v) {
    HKEY hk;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk);
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk); return r;
}
// Take ownership (WRITE_OWNER) then reset the DACL (owner implicitly gets WRITE_DAC):
// Administrators+SYSTEM full control, Users read. Only used after a normal write was refused.
static DWORD ForceKeyWritable(const wchar_t* path) {
    EnablePrivilege(SE_DEBUG_NAME); EnablePrivilege(SE_TAKE_OWNERSHIP_NAME); EnablePrivilege(SE_RESTORE_NAME); EnablePrivilege(SE_BACKUP_NAME);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:PAI(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KR;;;BU)", SDDL_REVISION_1, &sd, nullptr)) return 0xF001;
    LONG r;
    HKEY hk = nullptr;
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, WRITE_OWNER, &hk);
    if (r != ERROR_SUCCESS) { LocalFree(sd); return (DWORD)r; }
    r = RegSetKeySecurity(hk, OWNER_SECURITY_INFORMATION, sd);
    RegCloseKey(hk);
    if (r != ERROR_SUCCESS) { LocalFree(sd); return (DWORD)r; }
    hk = nullptr;
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, WRITE_DAC | READ_CONTROL, &hk);
    if (r == ERROR_SUCCESS) {
        r = RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        RegCloseKey(hk);
    }
    LocalFree(sd);
    return (DWORD)r;
}
static bool SetStrWithFix(const wchar_t* path, const wchar_t* name, const std::wstring& val, DWORD* errOut = nullptr, DWORD* fixOut = nullptr) {
    LONG r = RegSetStrRet(path, name, val);
    DWORD fix = 0;
    if (r != ERROR_SUCCESS) { fix = ForceKeyWritable(path); r = RegSetStrRet(path, name, val); }
    if (errOut) *errOut = (DWORD)r;
    if (fixOut) *fixOut = fix;
    if (r != ERROR_SUCCESS) return false;
    std::wstring got; return RegGetStr(path, name, got) && got == val;
}
static bool DelValWithFix(const wchar_t* path, const wchar_t* name) {
    if (RegDelVal(path, name)) return true;
    ForceKeyWritable(path);
    return RegDelVal(path, name);
}
static LONG RegSetBinRet(const wchar_t* path, const wchar_t* name, const std::vector<uint8_t>& v) {
    HKEY hk;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_SET_VALUE, &hk);
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExW(hk, name, 0, REG_BINARY, v.data(), (DWORD)v.size());
    RegCloseKey(hk); return r;
}
static bool SetBinWithFix(const wchar_t* path, const wchar_t* name, const std::vector<uint8_t>& v, DWORD* errOut = nullptr) {
    LONG r = RegSetBinRet(path, name, v);
    if (r != ERROR_SUCCESS) { ForceKeyWritable(path); r = RegSetBinRet(path, name, v); }
    if (errOut) *errOut = (DWORD)r;
    if (r != ERROR_SUCCESS) return false;
    std::vector<uint8_t> got; return RegGetBin(path, name, got) && got == v;
}
static wchar_t RandNameChar() {
    static const wchar_t* set = L"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    uint8_t r; RandFill(&r, 1); return set[r % 32];
}
// randomize a wide name/string keeping character classes and length
static std::wstring RandomizeNameLike(const std::wstring& in) {
    std::wstring out = in;
    for (int attempt = 0; attempt < 8; attempt++) {
        for (size_t i = 0; i < in.size(); i++) {
            wchar_t c = in[i]; uint8_t r; RandFill(&r, 1);
            if (c >= L'0' && c <= L'9') out[i] = (wchar_t)(L'0' + (r % 10));
            else if (c >= L'A' && c <= L'Z') out[i] = (wchar_t)(L'A' + (r % 26));
            else if (c >= L'a' && c <= L'z') out[i] = (wchar_t)(L'a' + (r % 26));
            else out[i] = c;
        }
        if (out != in) break;
    }
    return out;
}
static std::vector<EdidOrig> EnumEdids() {
    std::vector<EdidOrig> out; HKEY hk;
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    for (DWORD i = 0; ; i++) {
        wchar_t m[256]; DWORD ml = 256;
        if (RegEnumKeyExW(hk, i, m, &ml, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring mpath = std::wstring(base) + L"\\" + m; HKEY hm;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, mpath.c_str(), 0, KEY_READ, &hm) != ERROR_SUCCESS) continue;
        for (DWORD j = 0; ; j++) {
            wchar_t inst[256]; DWORD il = 256;
            if (RegEnumKeyExW(hm, j, inst, &il, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring kp = mpath + L"\\" + inst + L"\\Device Parameters";
            std::vector<uint8_t> v;
            if (RegGetBin(kp.c_str(), L"EDID", v) && v.size() >= 128) out.push_back({ kp, v });
        }
        RegCloseKey(hm);
    }
    RegCloseKey(hk);
    return out;
}
static uint32_t EdidSerial(const std::vector<uint8_t>& d) { uint32_t v = 0; if (d.size() >= 16) memcpy(&v, d.data() + 0x0C, 4); return v; }
// random serial number + serial string descriptor, EDID checksum fixed
static std::vector<uint8_t> PatchEdid(const std::vector<uint8_t>& in) {
    std::vector<uint8_t> d = in;
    if (d.size() < 128) return d;
    uint32_t old = EdidSerial(d); uint32_t ns = old;
    for (int t = 0; t < 16 && ns == old; t++) { uint8_t r[4]; RandFill(r, 4); memcpy(&ns, r, 4); if (ns == 0) ns = 1; }
    memcpy(&d[0x0C], &ns, 4);
    for (int off : { 0x36, 0x48, 0x5A, 0x6C }) {
        if (off + 18 > 128) break;
        if (d[off + 3] == 0xFF) {
            for (int i = 0; i < 13; i++) {
                unsigned char c = d[off + 5 + i];
                if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) d[off + 5 + i] = (unsigned char)RandNameChar();
            }
        }
    }
    uint8_t sum = 0; for (int i = 0; i < 127; i++) sum = (uint8_t)(sum + d[i]);
    d[127] = (uint8_t)((256 - sum) & 0xFF);
    return d;
}
static bool EdidChecksumOk(const std::vector<uint8_t>& d) {
    if (d.size() < 128) return false;
    uint8_t sum = 0; for (int i = 0; i < 128; i++) sum = (uint8_t)(sum + d[i]);
    return sum == 0;
}

// ---------------- process / shell helpers ----------------
static bool RunHidden(const std::wstring& cmdline, DWORD timeoutMs) {
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    std::wstring c = cmdline;
    if (!CreateProcessW(nullptr, &c[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    DWORD w = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (w == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return w == WAIT_OBJECT_0 && code == 0;
}
static int KillProcessByName(const wchar_t* exeName);
static int KillWmiProvidersAndWait() {
    EnablePrivilege(SE_DEBUG_NAME);
    int killed = 0;
    for (int round = 0; round < 16; round++) {
        killed += KillProcessByName(L"wmiprvse.exe");
        bool any = false;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) do { if (_wcsicmp(pe.szExeFile, L"wmiprvse.exe") == 0) { any = true; break; } } while (Process32NextW(snap, &pe));
            CloseHandle(snap);
        }
        if (!any) break;
        Sleep(200);
    }
    return killed;
}
static int KillProcessByName(const wchar_t* exeName) {
    int killed = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (p) { if (TerminateProcess(p, 1)) killed++; CloseHandle(p); }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killed;
}
static bool ProcessRunningAny(const wchar_t* const* names, size_t n, std::wstring* hit = nullptr) {
    bool found = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            for (size_t i = 0; i < n; i++) {
                if (_wcsicmp(pe.szExeFile, names[i]) == 0) { found = true; if (hit) *hit = names[i]; break; }
            }
            if (found) break;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

// ---------------- NIC ----------------
static const wchar_t* kNicBase = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
struct NicInfo { std::wstring key, desc, guid, netAddr, spoofMac; bool hadNetAddr = false; };
static bool IsRealNicDesc(const std::wstring& d) {
    static const wchar_t* skip[] = { L"Kernel Debug", L"Virtual Switch Extension", L"WAN Miniport", L"LightWeight",
        L"Teredo", L"Tunneling", L"Loopback", L"IP-Tunnel", L"PPTP", L"L2TP", L"SSTP", L"IKEv2", L"PPP", L"6LoWPAN", nullptr };
    for (int i = 0; skip[i]; i++) if (d.find(skip[i]) != std::wstring::npos) return false;
    static const wchar_t* keep[] = { L"Ethernet", L"Wi-Fi", L"Wireless", L"802.11", L"Mellanox", L"ConnectX", L"Hyper-V Network",
        L"Hyper-V Virtual Ethernet", L"Azure Network Adapter", L"NetVSC", L"Realtek", L"Intel", L"Broadcom", L"Atheros", L"Marvell", L"Qualcomm",
        L"NVIDIA", L"Killer", L"Rivet", L"Virtio", L"Xen", L"VMware", L"VirtualBox", L"DEC", L"TAP", L"Remote NDIS", L"RNDIS", L"Tether",
        L"USB Ethernet", L"CDC", L"ASIX", L"AX88", L"Mobile", nullptr };
    for (int i = 0; keep[i]; i++) if (d.find(keep[i]) != std::wstring::npos) return true;
    return false;
}
static std::vector<NicInfo> EnumNicKeys(bool realOnly) {
    std::vector<NicInfo> out; HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNicBase, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    wchar_t sub[256]; DWORD idx = 0;
    while (RegEnumKeyW(hk, idx++, sub, 256) == ERROR_SUCCESS) {
        std::wstring path = std::wstring(kNicBase) + L"\\" + sub;
        std::wstring desc;
        if (!RegGetStr(path.c_str(), L"DriverDesc", desc) || desc.empty()) continue;
        if (realOnly && !IsRealNicDesc(desc)) continue;
        NicInfo n; n.key = sub; n.desc = desc;
        RegGetStr(path.c_str(), L"NetCfgInstanceId", n.guid);
        n.hadNetAddr = RegGetStr(path.c_str(), L"NetworkAddress", n.netAddr);
        out.push_back(n);
    }
    RegCloseKey(hk);
    return out;
}
struct LiveNic { std::wstring name, guid, mac; bool up = false; ULONG ifIndex = 0; };
static std::wstring NormMac(const std::wstring& in) {
    std::wstring o; for (auto c : in) { if (c == L':' || c == L'-') continue; o.push_back((wchar_t)towupper(c)); } return o;
}
static std::vector<LiveNic> EnumLiveNics() {
    std::vector<LiveNic> out; ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &sz);
    if (!sz) return out;
    std::vector<BYTE> buf(sz); auto* a0 = (IP_ADAPTER_ADDRESSES*)buf.data();
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, a0, &sz) != NO_ERROR) return out;
    for (auto* a = a0; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        LiveNic l; l.name = a->FriendlyName ? a->FriendlyName : L"";
        l.guid = a->AdapterName ? std::wstring(a->AdapterName, a->AdapterName + strlen(a->AdapterName)) : L"";
        l.ifIndex = a->IfIndex; l.up = a->OperStatus == IfOperStatusUp;
        wchar_t b[8]; for (ULONG i = 0; i < a->PhysicalAddressLength; i++) { swprintf(b, 8, L"%02X", a->PhysicalAddress[i]); l.mac += b; }
        out.push_back(l);
    }
    return out;
}
static bool RestartAdapterByName(const std::wstring& name, DWORD timeoutMs = 12000) {
    std::wstring ps = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Restart-NetAdapter -Name '" + name + L"' -Confirm:$false -ErrorAction SilentlyContinue\"";
    return RunHidden(ps, timeoutMs);
}
static void RestartAdaptersForKeys(const std::vector<std::wstring>& keys, int settleMs, DWORD timeoutMs = 12000) {
    if (keys.empty()) return;
    auto keysNow = EnumNicKeys(false);
    auto live = EnumLiveNics();
    struct Cand { std::wstring name, desc; int prio; };
    std::vector<Cand> cands;
    for (auto& a : live) {
        for (auto& k : keysNow) {
            if (!k.guid.empty() && _wcsicmp(k.guid.c_str(), a.guid.c_str()) == 0) {
                bool want = false; for (auto& wk : keys) if (wk == k.key) want = true;
                if (want) {
                    // virtual functions / accelerators first, Hyper-V synthetic adapter last so its registry MAC override is not reset by a VF bounce
                    int prio = 0;
                    if (k.desc.find(L"Hyper-V Network") != std::wstring::npos) prio = 1;
                    else if (k.desc.find(L"Mellanox") != std::wstring::npos || k.desc.find(L"ConnectX") != std::wstring::npos ||
                             k.desc.find(L"Azure Network") != std::wstring::npos || k.desc.find(L"Virtio") != std::wstring::npos) prio = -1;
                    cands.push_back({ a.name, k.desc, prio });
                }
                break;
            }
        }
    }
    std::stable_sort(cands.begin(), cands.end(), [](const Cand& x, const Cand& y) { return x.prio < y.prio; });
    for (auto& c : cands) { RestartAdapterByName(c.name, timeoutMs); Sleep(800); }
    if (settleMs > 0) Sleep(settleMs);
}

// ---------------- SHA-256 (CNG) ----------------
static bool Sha256(const void* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr; BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    bool ok = BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0 &&
              BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0) == 0 &&
              BCryptFinishHash(hHash, out, 32, 0) == 0;
    if (hHash) BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

// ---------------- profile (DPAPI machine scope) ----------------
static const wchar_t* kRegMg = L"SOFTWARE\\Microsoft\\Cryptography";
static const wchar_t* kRegPi = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
static const wchar_t* kRegHp = L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
static const wchar_t* kRegMi = L"SOFTWARE\\Microsoft\\SQMClient";
static const wchar_t* kRegGpu = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000";
static const wchar_t* kRegTpm = L"SYSTEM\\CurrentControlSet\\Services\\TPM";
static const wchar_t* kRegSmb = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
static const wchar_t* kRegSysInfo = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
// v1.36: EAC persistence traces + raw-hardware consistency mirrors (Dec-2026 EAC teardown)
static const wchar_t* kRegEacWow = L"SOFTWARE\\Wow6432Node\\EasyAntiCheat_EOS";
static const wchar_t* kRegEacWow64 = L"SOFTWARE\\EasyAntiCheat_EOS";
static const wchar_t* kRegEacSvc = L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS";
static const wchar_t* kRegEacAttest = L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation";
static const wchar_t* kRegTpmQuote = L"SYSTEM\\CurrentControlSet\\Services\\Tpm\\PlatformQuoteKeys";
static const wchar_t* kRegScsiMap = L"HARDWARE\\DeviceMap\\Scsi";
static const wchar_t* kTaskName = L"WinDiagHostBoot";
static const wchar_t* kResetTaskName = L"WinDiagHostReset";
static const wchar_t* kJobTaskName = L"WinDiagHostJob";
static const wchar_t* kDataDir = L"C:\\ProgramData\\WinDiagHost";
static const wchar_t* kProfPath = L"C:\\ProgramData\\WinDiagHost\\profile.bin";
static const wchar_t* kHostExe = L"C:\\ProgramData\\WinDiagHost\\host.exe";
static const wchar_t* kLegacyDir = L"C:\\ProgramData\\Spufme";

static void CreateSecureDataDir() {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) { CreateDirectoryW(kDataDir, nullptr); return; }
    SECURITY_ATTRIBUTES sa{ sizeof(sa), sd, FALSE };
    if (GetFileAttributesW(kDataDir) == INVALID_FILE_ATTRIBUTES) CreateDirectoryW(kDataDir, &sa);
    else {
        PACL dacl = nullptr; BOOL present = FALSE, deflt = FALSE;
        if (GetSecurityDescriptorDacl(sd, &present, &dacl, &deflt) && present)
            SetNamedSecurityInfoW((LPWSTR)kDataDir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr);
    }
    LocalFree(sd);
}

// ---------------- logging (redacted sinks: UI keeps full values, disk never does) ----------------
static bool LooksLikeIdToken(const std::wstring& rawTok) {
    std::wstring t;
    for (wchar_t c : rawTok) if (c != L'{' && c != L'}' && c != L'-' && c != L'_') t.push_back(c);
    if (t.size() >= 2 && t[0] == L'0' && (t[1] == L'x' || t[1] == L'X')) t = t.substr(2);
    size_t n = t.size(); if (n < 2) return false;
    bool allDec = true, allHex = true, hasDigit = false, hasAlpha = false;
    for (wchar_t c : t) {
        bool d = c >= L'0' && c <= L'9', a = (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
        if (d) hasDigit = true; if (a) hasAlpha = true;
        if (!d) allDec = false;
        if (!(d || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f'))) allHex = false;
    }
    if (allDec) return n >= 8;
    if (allHex) return n >= 6;
    if (!hasDigit || !hasAlpha || n < 6) return false;
    std::wstring lo; for (wchar_t c : t) lo.push_back((wchar_t)towlower(c));
    static const wchar_t* keep[] = { L"win32_bios", L"win32_baseboard", L"win32_networkadapter", L"win32_computersystemproduct",
        L"smbiosdata", L"digitalproductid", L"lsacfgflags", L"reboot2", nullptr };
    for (int i = 0; keep[i]; i++) if (lo == keep[i]) return false;
    if (lo.rfind(L"physicaldrive", 0) == 0) return false;
    return true;
}
static std::wstring MaskIdToken(const std::wstring& t) {
    std::string u = UpperA(W2U(t)); uint8_t h[32] = {};
    if (!Sha256(u.data(), u.size(), h)) return L"[id]";
    wchar_t b[24]; swprintf(b, 24, L"[id:%02X%02X%02X]", h[0], h[1], h[2]); return b;
}
static std::wstring RedactLogLine(const std::wstring& in) {
    std::wstring out; out.reserve(in.size());
    auto isTok = [](wchar_t c) { return (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') || c == L'_' || c == L'-' || c == L'{' || c == L'}'; };
    for (size_t i = 0; i < in.size();) {
        if (!isTok(in[i])) { out.push_back(in[i++]); continue; }
        size_t j = i; while (j < in.size() && isTok(in[j])) j++;
        std::wstring tok = in.substr(i, j - i);
        out += LooksLikeIdToken(tok) ? MaskIdToken(tok) : tok;
        i = j;
    }
    return out;
}
static void TraceReset() {
    CreateSecureDataDir();
    WriteThroughFile(std::wstring(kDataDir) + L"\\trace.log", W2U(L"spufme trace  build 1.36  " + LogStamp()) + "\r\n", true);
}
static void DeskLogReset() {
    WriteThroughFile(DesktopLogPath(), W2U(L"Spufme run  build 1.36  " + LogStamp()) + "\r\n", true);
}
static void Trace(const wchar_t* fmt, ...) {
    wchar_t buf[1024]; va_list ap; va_start(ap, fmt); vswprintf(buf, 1000, fmt, ap); va_end(ap);
    CreateSecureDataDir();
    WriteThroughFile(std::wstring(kDataDir) + L"\\trace.log", W2U(RedactLogLine(buf)) + "\r\n", false);
}
static void DeskLog(const std::wstring& line) {
    WriteThroughFile(DesktopLogPath(), W2U(RedactLogLine(line)) + "\r\n", false);
}

struct DiskTgt { uint32_t index = 0; std::wstring orig, spoof; };
struct VolTgt { std::wstring drive; uint32_t orig = 0, spoof = 0; };
struct RenameTgt { std::wstring parent, orig, cur; };
struct MntTgt { std::wstring orig, cur; std::vector<uint8_t> data; };
struct GpuTgt {
    std::wstring name; uint32_t bus = 0, vendor = 0, device = 0, subVendor = 0, subSystem = 0, revision = 0;
    uint32_t nSubVendor = 0, nSubSystem = 0, nRevision = 0, hits = 0; bool dxgiChanged = false;
};
struct CpuSmbExtra { std::wstring mfg, ver, asset, part; };

// sp_common.h - moved above Prof (SMBIOS spoof targets)

struct SmbTargets {
    uint8_t uuid[16] = {};
    std::string t1ser, t1sku, t2ser, t4ser;
    std::string t4mfg, t4ver, t4asset, t4part;
    std::string t3ser, t3asset;
    std::vector<std::string> memMfg, memSer, memAsset, memPart;
};

// v1.27: the persistent spoof identity. Minted once by EnsureTargets() and reused by every
// Apply / --boot run until Rotate Identity clears it. Contains no original identifiers.
struct TargetSet {
    bool valid = false;
    uint64_t mintedStamp = 0;
    SmbTargets smb;
    std::wstring machineGuid, productId, hwProfileGuid, machineId, adapterUuid;
    std::wstring susClientId;
    std::vector<uint8_t> digitalProductId;
    std::vector<uint8_t> digitalProductId4;
    std::wstring computerName;
    std::vector<std::string> diskSer;
    std::vector<VolTgt> vols;
    std::vector<GpuTgt> gpus;
    std::vector<std::vector<uint8_t>> edidSpoof;
    std::vector<std::string> macKey, macVal;   // v1.34: adapter GUID -> runtime spoofed MAC (12 hex chars)
};

// v1.35: generic registry value target (telemetry IDs, PnP HardwareInformation values)
struct TelTgt {
    bool hkcu = false;
    std::wstring path, name;
    uint32_t regType = 0;
    int kind = 0;          // 0 string randomize, 1 binary random, 2 dword time, 5 GPU MatchingDeviceId (kept real, ECAM-consistent),
                           // 6 NIC class PermanentAddress (mirrors the runtime MAC target; v1.36)
    bool present = false;
    std::vector<uint8_t> orig, target;
};

struct Prof {
    uint32_t version = 3;
    std::wstring origMachineGuid, origProductId, origHwProfileGuid, origMachineId, origAdapterUuid;
    bool origAdapterUuidPresent = false;
    bool origTpmPresent = false; uint32_t origTpmStart = 0;
    std::vector<uint8_t> origSmbiosReg, origRsmb, origTable;
    std::vector<NicInfo> nics;
    bool applied = false;
    std::string lastUuid;                        // formatted spoofed UUID (SMBIOS order)
    std::string lastUuidHex;                     // 32 hex chars, SMBIOS order bytes
    std::string lastT1Ser, lastT1Sku, lastT2Ser, lastT4Ser;
    std::vector<DiskTgt> lastDisks;
    std::wstring lastMachineGuid, lastProductId, lastHwProfileGuid, lastMachineId, lastAdapterUuid;
    bool lastTpmDisabled = false;
    uint64_t lastStamp = 0;
    // v20 additions (appended at end of stream)
    bool origSusClientIdPresent = false; std::wstring origSusClientId;
    bool origDpPresent = false; std::vector<uint8_t> origDigitalProductId;
    bool origDp4Present = false; std::vector<uint8_t> origDigitalProductId4;
    std::vector<NameVal> origNames;
    std::vector<EdidOrig> edids;
    bool lastSusPresent = false; std::wstring lastSusClientId;
    bool lastDpPresent = false; std::vector<uint8_t> lastDigitalProductId;
    bool lastDp4Present = false; std::vector<uint8_t> lastDigitalProductId4;
    std::wstring lastComputerName;
    std::vector<VolTgt> lastVols;
    std::vector<RenameTgt> usbRenames;
    std::vector<MntTgt> mnts;
    std::vector<GpuTgt> gpus;
    std::wstring lastT4Mfg, lastT4Ver, lastT4Asset, lastT4Part;
    std::vector<uint8_t> lastSmbTable;            // patched SMBIOS table written by the last Apply (verify marker)
    // ---- v1.27 additions (appended at the end of the stream as one optional block) ----
    TargetSet targets;                 // persistent spoof identity
    bool optHideTpm = false;           // hiding the TPM is opt-in, default off
    // ---- v1.29 additions (appended as a second optional block) ----
    bool chwKnown = false;             // ComputerHardwareId block present in the profile
    bool origChwPresent = false; std::wstring origChw;
    std::wstring chwTarget;            // spoofed ComputerHardwareId (part of the saved identity)
    // ---- v1.35 additions ----
    bool telKnown = false;
    std::vector<TelTgt> telTgts;
};
static void PutU32(std::vector<uint8_t>& b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (8 * i))); }
static void PutU64(std::vector<uint8_t>& b, uint64_t v) { for (int i = 0; i < 8; i++) b.push_back((uint8_t)(v >> (8 * i))); }
static void PutWStr(std::vector<uint8_t>& b, const std::wstring& w) { PutU32(b, (uint32_t)w.size()); const uint8_t* p = (const uint8_t*)w.data(); b.insert(b.end(), p, p + w.size() * 2); }
static void PutBytes(std::vector<uint8_t>& b, const std::vector<uint8_t>& v) { PutU32(b, (uint32_t)v.size()); b.insert(b.end(), v.begin(), v.end()); }
static void PutStr(std::vector<uint8_t>& b, const std::string& s) { PutU32(b, (uint32_t)s.size()); b.insert(b.end(), s.begin(), s.end()); }
struct BReader { const std::vector<uint8_t>& b; size_t p = 0; bool ok = true;
    size_t Rem() const { return p <= b.size() ? b.size() - p : 0; }
    uint32_t U32() { if (p + 4 > b.size()) { ok = false; return 0; } uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)b[p + i] << (8 * i); p += 4; return v; }
    uint64_t U64() { if (p + 8 > b.size()) { ok = false; return 0; } uint64_t v = 0; for (int i = 0; i < 8; i++) v |= (uint64_t)b[p + i] << (8 * i); p += 8; return v; }
    std::wstring WStr() { uint32_t n = U32(); if (!ok || p + (size_t)n * 2 > b.size()) { ok = false; return L""; } std::wstring w((const wchar_t*)(b.data() + p), n); p += (size_t)n * 2; return w; }
    std::string Str() { uint32_t n = U32(); if (!ok || p + n > b.size()) { ok = false; return std::string(); } std::string s((const char*)(b.data() + p), n); p += n; return s; }
    std::vector<uint8_t> Bytes() { uint32_t n = U32(); if (!ok || p + n > b.size()) { ok = false; return {}; } std::vector<uint8_t> v(b.begin() + p, b.begin() + p + n); p += n; return v; }
};
// ---- v1.27 target-block helpers ----
static const uint32_t kProfTgtMagic = 0x31544753u;   // 'SGT1'
static const uint32_t kProfTgtEnd   = 0x31444E4Eu;   // 'NED1'
static const uint32_t kProfChwMagic = 0x31574843u;   // 'CHW1'
static const uint32_t kProfChwEnd   = 0x31444E43u;   // 'CND1'
static const uint32_t kProfMacMagic = 0x3143414Du;   // 'MAC1'
static const uint32_t kProfMacEnd   = 0x31444E4Du;   // 'MND1'
static const uint32_t kProfTelMagic = 0x314C4554u;   // 'TEL1'
static const uint32_t kProfTelEnd   = 0x314E4554u;   // 'TNE1'
static void PutStrVec(std::vector<uint8_t>& b, const std::vector<std::string>& v) {
    PutU32(b, (uint32_t)v.size()); for (auto& s : v) PutStr(b, s);
}
static std::vector<std::string> GetStrVec(BReader& r) {
    std::vector<std::string> v; uint32_t n = r.U32();
    if (n > 4096) { r.ok = false; return v; }
    for (uint32_t i = 0; i < n && r.ok; i++) v.push_back(r.Str());
    return v;
}
static void PutGpuTgt(std::vector<uint8_t>& b, const GpuTgt& g) {
    PutWStr(b, g.name);
    PutU32(b, g.bus); PutU32(b, g.vendor); PutU32(b, g.device); PutU32(b, g.subVendor); PutU32(b, g.subSystem); PutU32(b, g.revision);
    PutU32(b, g.nSubVendor); PutU32(b, g.nSubSystem); PutU32(b, g.nRevision); PutU32(b, g.hits); PutU32(b, g.dxgiChanged ? 1 : 0);
}
static GpuTgt GetGpuTgt(BReader& r) {
    GpuTgt g; g.name = r.WStr();
    g.bus = r.U32(); g.vendor = r.U32(); g.device = r.U32(); g.subVendor = r.U32(); g.subSystem = r.U32(); g.revision = r.U32();
    g.nSubVendor = r.U32(); g.nSubSystem = r.U32(); g.nRevision = r.U32(); g.hits = r.U32(); g.dxgiChanged = r.U32() != 0;
    return g;
}
static void PutSmbTargets(std::vector<uint8_t>& b, const SmbTargets& t) {
    PutBytes(b, std::vector<uint8_t>(t.uuid, t.uuid + 16));
    PutStr(b, t.t1ser); PutStr(b, t.t1sku); PutStr(b, t.t2ser); PutStr(b, t.t4ser);
    PutStr(b, t.t4mfg); PutStr(b, t.t4ver); PutStr(b, t.t4asset); PutStr(b, t.t4part);
    PutStr(b, t.t3ser); PutStr(b, t.t3asset);
    PutStrVec(b, t.memMfg); PutStrVec(b, t.memSer); PutStrVec(b, t.memAsset); PutStrVec(b, t.memPart);
}
static SmbTargets GetSmbTargets(BReader& r) {
    SmbTargets t; std::vector<uint8_t> u = r.Bytes();
    if (u.size() == 16) memcpy(t.uuid, u.data(), 16); else r.ok = false;
    t.t1ser = r.Str(); t.t1sku = r.Str(); t.t2ser = r.Str(); t.t4ser = r.Str();
    t.t4mfg = r.Str(); t.t4ver = r.Str(); t.t4asset = r.Str(); t.t4part = r.Str();
    t.t3ser = r.Str(); t.t3asset = r.Str();
    t.memMfg = GetStrVec(r); t.memSer = GetStrVec(r); t.memAsset = GetStrVec(r); t.memPart = GetStrVec(r);
    return t;
}
static void PutTargetSet(std::vector<uint8_t>& b, const TargetSet& t) {
    PutU32(b, t.valid ? 1 : 0); PutU64(b, t.mintedStamp);
    PutSmbTargets(b, t.smb);
    PutWStr(b, t.machineGuid); PutWStr(b, t.productId); PutWStr(b, t.hwProfileGuid); PutWStr(b, t.machineId); PutWStr(b, t.adapterUuid);
    PutWStr(b, t.susClientId); PutBytes(b, t.digitalProductId); PutBytes(b, t.digitalProductId4); PutWStr(b, t.computerName);
    PutU32(b, (uint32_t)t.diskSer.size()); for (auto& s : t.diskSer) PutStr(b, s);
    PutU32(b, (uint32_t)t.vols.size());    for (auto& v : t.vols) { PutWStr(b, v.drive); PutU32(b, v.orig); PutU32(b, v.spoof); }
    PutU32(b, (uint32_t)t.gpus.size());    for (auto& g : t.gpus) PutGpuTgt(b, g);
    PutU32(b, (uint32_t)t.edidSpoof.size()); for (auto& e : t.edidSpoof) PutBytes(b, e);
}
static bool GetTargetSet(BReader& r, TargetSet& t) {
    t = TargetSet{};
    t.valid = r.U32() != 0; t.mintedStamp = r.U64();
    t.smb = GetSmbTargets(r);
    t.machineGuid = r.WStr(); t.productId = r.WStr(); t.hwProfileGuid = r.WStr(); t.machineId = r.WStr(); t.adapterUuid = r.WStr();
    t.susClientId = r.WStr(); t.digitalProductId = r.Bytes(); t.digitalProductId4 = r.Bytes(); t.computerName = r.WStr();
    uint32_t nd = r.U32(); if (nd > 64) { r.ok = false; return false; }
    for (uint32_t i = 0; i < nd && r.ok; i++) t.diskSer.push_back(r.Str());
    uint32_t nv = r.U32(); if (nv > 64) { r.ok = false; return false; }
    for (uint32_t i = 0; i < nv && r.ok; i++) { VolTgt v; v.drive = r.WStr(); v.orig = r.U32(); v.spoof = r.U32(); t.vols.push_back(v); }
    uint32_t ng = r.U32(); if (ng > 16) { r.ok = false; return false; }
    for (uint32_t i = 0; i < ng && r.ok; i++) t.gpus.push_back(GetGpuTgt(r));
    uint32_t ne = r.U32(); if (ne > 64) { r.ok = false; return false; }
    for (uint32_t i = 0; i < ne && r.ok; i++) t.edidSpoof.push_back(r.Bytes());
    return r.ok;
}

static std::vector<uint8_t> SerializeProf(const Prof& pr) {
    std::vector<uint8_t> b; b.push_back('S'); b.push_back('P'); b.push_back('F'); b.push_back('2');
    PutU32(b, pr.version);
    PutWStr(b, pr.origMachineGuid); PutWStr(b, pr.origProductId); PutWStr(b, pr.origHwProfileGuid); PutWStr(b, pr.origMachineId);
    PutWStr(b, pr.origAdapterUuid); PutU32(b, pr.origAdapterUuidPresent ? 1 : 0);
    PutU32(b, pr.origTpmPresent ? 1 : 0); PutU32(b, pr.origTpmStart);
    PutBytes(b, pr.origSmbiosReg); PutBytes(b, pr.origRsmb); PutBytes(b, pr.origTable);
    PutU32(b, (uint32_t)pr.nics.size());
    for (auto& n : pr.nics) { PutWStr(b, n.key); PutWStr(b, n.desc); PutWStr(b, n.guid); PutU32(b, n.hadNetAddr ? 1 : 0); PutWStr(b, n.netAddr); PutWStr(b, n.spoofMac); }
    PutU32(b, pr.applied ? 1 : 0);
    PutStr(b, pr.lastUuid); PutStr(b, pr.lastUuidHex);
    PutStr(b, pr.lastT1Ser); PutStr(b, pr.lastT1Sku); PutStr(b, pr.lastT2Ser); PutStr(b, pr.lastT4Ser);
    PutU32(b, (uint32_t)pr.lastDisks.size());
    for (auto& d : pr.lastDisks) { PutU32(b, d.index); PutWStr(b, d.orig); PutWStr(b, d.spoof); }
    PutWStr(b, pr.lastMachineGuid); PutWStr(b, pr.lastProductId); PutWStr(b, pr.lastHwProfileGuid); PutWStr(b, pr.lastMachineId); PutWStr(b, pr.lastAdapterUuid);
    PutU32(b, pr.lastTpmDisabled ? 1 : 0); PutU64(b, pr.lastStamp);
    PutU32(b, pr.origSusClientIdPresent ? 1 : 0); PutWStr(b, pr.origSusClientId);
    PutU32(b, pr.origDpPresent ? 1 : 0); PutBytes(b, pr.origDigitalProductId);
    PutU32(b, pr.origDp4Present ? 1 : 0); PutBytes(b, pr.origDigitalProductId4);
    PutU32(b, (uint32_t)pr.origNames.size());
    for (auto& n : pr.origNames) { PutWStr(b, n.path); PutWStr(b, n.name); PutWStr(b, n.val); }
    PutU32(b, (uint32_t)pr.edids.size());
    for (auto& e : pr.edids) { PutWStr(b, e.keyRel); PutBytes(b, e.orig); }
    PutU32(b, pr.lastSusPresent ? 1 : 0); PutWStr(b, pr.lastSusClientId);
    PutU32(b, pr.lastDpPresent ? 1 : 0); PutBytes(b, pr.lastDigitalProductId);
    PutU32(b, pr.lastDp4Present ? 1 : 0); PutBytes(b, pr.lastDigitalProductId4);
    PutWStr(b, pr.lastComputerName);
    PutU32(b, (uint32_t)pr.lastVols.size());
    for (auto& v : pr.lastVols) { PutWStr(b, v.drive); PutU32(b, v.orig); PutU32(b, v.spoof); }
    PutU32(b, (uint32_t)pr.usbRenames.size());
    for (auto& u : pr.usbRenames) { PutWStr(b, u.parent); PutWStr(b, u.orig); PutWStr(b, u.cur); }
    PutU32(b, (uint32_t)pr.mnts.size());
    for (auto& m : pr.mnts) { PutWStr(b, m.orig); PutWStr(b, m.cur); PutBytes(b, m.data); }
    PutU32(b, (uint32_t)pr.gpus.size());
    for (auto& g : pr.gpus) {
        PutWStr(b, g.name);
        PutU32(b, g.bus); PutU32(b, g.vendor); PutU32(b, g.device); PutU32(b, g.subVendor); PutU32(b, g.subSystem); PutU32(b, g.revision);
        PutU32(b, g.nSubVendor); PutU32(b, g.nSubSystem); PutU32(b, g.nRevision); PutU32(b, g.hits); PutU32(b, g.dxgiChanged ? 1 : 0);
    }
    PutWStr(b, pr.lastT4Mfg); PutWStr(b, pr.lastT4Ver); PutWStr(b, pr.lastT4Asset); PutWStr(b, pr.lastT4Part);
    PutBytes(b, pr.lastSmbTable);
    // v1.27 optional block (appended; <=1.26 readers stop after lastSmbTable and ignore trailing bytes)
    PutU32(b, kProfTgtMagic);
    PutTargetSet(b, pr.targets);
    PutU32(b, pr.optHideTpm ? 1 : 0);
    PutU32(b, kProfTgtEnd);
    // v1.29 optional block (ComputerHardwareId original + target; ignored by older readers)
    PutU32(b, kProfChwMagic);
    PutU32(b, pr.origChwPresent ? 1 : 0); PutWStr(b, pr.origChw); PutWStr(b, pr.chwTarget);
    PutU32(b, kProfChwEnd);
    // v1.34 optional block (runtime MAC targets; ignored by older readers)
    PutU32(b, kProfMacMagic);
    PutStrVec(b, pr.targets.macKey); PutStrVec(b, pr.targets.macVal);
    PutU32(b, kProfMacEnd);
    // v1.35 optional block: telemetry / PnP registry value targets
    PutU32(b, kProfTelMagic);
    PutU32(b, (uint32_t)pr.telTgts.size());
    for (auto& t : pr.telTgts) {
        PutU32(b, t.hkcu ? 1 : 0); PutWStr(b, t.path); PutWStr(b, t.name);
        PutU32(b, t.regType); PutU32(b, (uint32_t)t.kind); PutU32(b, t.present ? 1 : 0);
        PutBytes(b, t.orig); PutBytes(b, t.target);
    }
    PutU32(b, kProfTelEnd);
    return b;
}
static bool DeserializeProf(const std::vector<uint8_t>& b, Prof& pr) {
    if (b.size() < 8 || b[0] != 'S' || b[1] != 'P' || b[2] != 'F' || b[3] != '2') return false;
    BReader r{ b, 4 };
    pr.version = r.U32();
    pr.origMachineGuid = r.WStr(); pr.origProductId = r.WStr(); pr.origHwProfileGuid = r.WStr(); pr.origMachineId = r.WStr();
    pr.origAdapterUuid = r.WStr(); pr.origAdapterUuidPresent = r.U32() != 0;
    pr.origTpmPresent = r.U32() != 0; pr.origTpmStart = r.U32();
    pr.origSmbiosReg = r.Bytes(); pr.origRsmb = r.Bytes(); pr.origTable = r.Bytes();
    uint32_t nn = r.U32(); pr.nics.clear();
    for (uint32_t i = 0; i < nn && r.ok; i++) {
        NicInfo n; n.key = r.WStr(); n.desc = r.WStr(); n.guid = r.WStr(); n.hadNetAddr = r.U32() != 0; n.netAddr = r.WStr(); n.spoofMac = r.WStr();
        pr.nics.push_back(n);
    }
    pr.applied = r.U32() != 0;
    pr.lastUuid = r.Str(); pr.lastUuidHex = r.Str();
    pr.lastT1Ser = r.Str(); pr.lastT1Sku = r.Str(); pr.lastT2Ser = r.Str(); pr.lastT4Ser = r.Str();
    uint32_t nd = r.U32(); pr.lastDisks.clear();
    for (uint32_t i = 0; i < nd && r.ok; i++) { DiskTgt d; d.index = r.U32(); d.orig = r.WStr(); d.spoof = r.WStr(); pr.lastDisks.push_back(d); }
    pr.lastMachineGuid = r.WStr(); pr.lastProductId = r.WStr(); pr.lastHwProfileGuid = r.WStr(); pr.lastMachineId = r.WStr(); pr.lastAdapterUuid = r.WStr();
    pr.lastTpmDisabled = r.U32() != 0; pr.lastStamp = r.U64();
    pr.origSusClientIdPresent = r.U32() != 0; pr.origSusClientId = r.WStr();
    pr.origDpPresent = r.U32() != 0; pr.origDigitalProductId = r.Bytes();
    pr.origDp4Present = r.U32() != 0; pr.origDigitalProductId4 = r.Bytes();
    uint32_t nn2 = r.U32(); pr.origNames.clear();
    for (uint32_t i = 0; i < nn2 && r.ok; i++) { NameVal n; n.path = r.WStr(); n.name = r.WStr(); n.val = r.WStr(); pr.origNames.push_back(n); }
    uint32_t ne = r.U32(); pr.edids.clear();
    for (uint32_t i = 0; i < ne && r.ok; i++) { EdidOrig e; e.keyRel = r.WStr(); e.orig = r.Bytes(); pr.edids.push_back(e); }
    pr.lastSusPresent = r.U32() != 0; pr.lastSusClientId = r.WStr();
    pr.lastDpPresent = r.U32() != 0; pr.lastDigitalProductId = r.Bytes();
    pr.lastDp4Present = r.U32() != 0; pr.lastDigitalProductId4 = r.Bytes();
    pr.lastComputerName = r.WStr();
    uint32_t nv = r.U32(); pr.lastVols.clear();
    for (uint32_t i = 0; i < nv && r.ok; i++) { VolTgt v; v.drive = r.WStr(); v.orig = r.U32(); v.spoof = r.U32(); pr.lastVols.push_back(v); }
    // fields appended in 1.21 are optional so a 1.20 profile still loads
    if (r.ok && r.Rem() < 4) return true;
    uint32_t nu = r.U32(); pr.usbRenames.clear();
    for (uint32_t i = 0; i < nu && r.ok; i++) { RenameTgt u; u.parent = r.WStr(); u.orig = r.WStr(); u.cur = r.WStr(); pr.usbRenames.push_back(u); }
    uint32_t nm = r.U32(); pr.mnts.clear();
    for (uint32_t i = 0; i < nm && r.ok; i++) { MntTgt m; m.orig = r.WStr(); m.cur = r.WStr(); m.data = r.Bytes(); pr.mnts.push_back(m); }
    if (r.ok && r.Rem() < 4) return true;
    uint32_t ng = r.U32(); pr.gpus.clear();
    for (uint32_t i = 0; i < ng && r.ok; i++) {
        GpuTgt g; g.name = r.WStr();
        g.bus = r.U32(); g.vendor = r.U32(); g.device = r.U32(); g.subVendor = r.U32(); g.subSystem = r.U32(); g.revision = r.U32();
        g.nSubVendor = r.U32(); g.nSubSystem = r.U32(); g.nRevision = r.U32(); g.hits = r.U32(); g.dxgiChanged = r.U32() != 0;
        pr.gpus.push_back(g);
    }
    if (r.ok && r.Rem() < 4) return true;
    pr.lastT4Mfg = r.WStr(); pr.lastT4Ver = r.WStr(); pr.lastT4Asset = r.WStr(); pr.lastT4Part = r.WStr();
    if (r.ok && r.Rem() >= 4) pr.lastSmbTable = r.Bytes();
    // v1.27 optional block. Any problem inside it must NOT invalidate the originals: leave targets
    // invalid (they are re-minted on next use) and finish the parse successfully.
    if (r.ok && r.Rem() >= 4) {
        size_t save = r.p;
        if (r.U32() == kProfTgtMagic) {
            TargetSet ts;
            bool parsed = GetTargetSet(r, ts) && r.ok;
            bool opt = false; bool endOk = false;
            if (parsed) { opt = r.U32() != 0; endOk = r.ok && r.U32() == kProfTgtEnd; }
            if (parsed && endOk) { pr.targets = ts; pr.optHideTpm = opt; }
            else { pr.targets = TargetSet{}; pr.optHideTpm = false; }
            r.ok = true;
        } else {
            r.p = save;
        }
    }
    // v1.29 optional block: ComputerHardwareId original + target (missing in <=1.28 profiles -> chwKnown stays false)
    if (r.ok && r.Rem() >= 4) {
        size_t save = r.p;
        if (r.U32() == kProfChwMagic) {
            bool pres = r.U32() != 0; std::wstring o = r.WStr(); std::wstring t = r.WStr();
            bool endOk = r.ok && r.U32() == kProfChwEnd;
            if (r.ok && endOk) { pr.chwKnown = true; pr.origChwPresent = pres; pr.origChw = o; pr.chwTarget = t; }
            else { pr.chwKnown = false; pr.origChwPresent = false; pr.origChw.clear(); pr.chwTarget.clear(); }
            r.ok = true;
        } else {
            r.p = save;
        }
    }
    // v1.34 optional block: runtime MAC targets
    if (r.ok && r.Rem() >= 4) {
        size_t save = r.p;
        if (r.U32() == kProfMacMagic) {
            std::vector<std::string> mk = GetStrVec(r), mv = GetStrVec(r);
            bool endOk = r.ok && r.U32() == kProfMacEnd;
            if (r.ok && endOk && mk.size() == mv.size()) { pr.targets.macKey = mk; pr.targets.macVal = mv; }
            else { pr.targets.macKey.clear(); pr.targets.macVal.clear(); }
            r.ok = true;
        } else {
            r.p = save;
        }
    }
    // v1.35 optional block: telemetry / PnP registry value targets
    if (r.ok && r.Rem() >= 4) {
        size_t save = r.p;
        if (r.U32() == kProfTelMagic) {
            uint32_t n = r.U32(); std::vector<TelTgt> ts;
            if (n > 256) r.ok = false;
            for (uint32_t i = 0; i < n && r.ok; i++) {
                TelTgt t; t.hkcu = r.U32() != 0; t.path = r.WStr(); t.name = r.WStr();
                t.regType = r.U32(); t.kind = (int)r.U32(); t.present = r.U32() != 0;
                t.orig = r.Bytes(); t.target = r.Bytes();
                ts.push_back(t);
            }
            bool endOk = r.ok && r.U32() == kProfTelEnd;
            if (r.ok && endOk) { pr.telKnown = true; pr.telTgts = ts; }
            else { pr.telKnown = false; pr.telTgts.clear(); }
            r.ok = true; r.p = b.size();
        } else {
            r.p = save;
        }
    }
    return r.ok;
}
static bool DpapiCrypt(bool protect, const std::vector<uint8_t>& in, std::vector<uint8_t>& out) {
    static const char kEntropy[] = "spufme-profile-v2";
    DATA_BLOB ent{ (DWORD)strlen(kEntropy), (BYTE*)kEntropy };
    DATA_BLOB din{ (DWORD)in.size(), (BYTE*)in.data() };
    DATA_BLOB dout{};
    DWORD flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    BOOL ok = protect ? CryptProtectData(&din, L"spufme", &ent, nullptr, nullptr, flags, &dout)
                      : CryptUnprotectData(&din, nullptr, &ent, nullptr, nullptr, flags, &dout);
    if (!ok) return false;
    out.assign(dout.pbData, dout.pbData + dout.cbData);
    LocalFree(dout.pbData);
    return true;
}
static bool FileReadAll(const std::wstring& path, std::vector<uint8_t>& out) {
    FILE* f = _wfopen(path.c_str(), L"rb"); if (!f) return false;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    out.resize(n > 0 ? (size_t)n : 0); size_t rd = out.empty() ? 0 : fread(out.data(), 1, out.size(), f); fclose(f);
    return rd == out.size();
}
static bool FileWriteAll(const std::wstring& path, const std::vector<uint8_t>& v) {
    FILE* f = _wfopen(path.c_str(), L"wb"); if (!f) return false;
    size_t wr = v.empty() ? 0 : fwrite(v.data(), 1, v.size(), f); fclose(f); return wr == v.size();
}
static bool SaveProfile(const Prof& pr) {
    std::vector<uint8_t> raw = SerializeProf(pr), enc;
    if (!DpapiCrypt(true, raw, enc)) return false;
    CreateSecureDataDir();
    bool ok = FileWriteAll(kProfPath, enc);
    SecureZeroMemory(raw.data(), raw.size());
    return ok;
}
static bool LoadProfileFile(const std::wstring& path, Prof& pr) {
    std::vector<uint8_t> enc, raw;
    if (!FileReadAll(path, enc)) return false;
    if (!DpapiCrypt(false, enc, raw)) return false;
    bool ok = DeserializeProf(raw, pr);
    SecureZeroMemory(raw.data(), raw.size());
    return ok;
}
static bool LoadProfile(Prof& pr) { return LoadProfileFile(kProfPath, pr); }

// ---------------- SMBIOS helpers ----------------
struct SmbInfo { bool ok = false; int type1 = -1, type2 = -1, type3 = -1, type4 = -1; std::vector<int> type17; };
static size_t SmbStrOff(const std::vector<uint8_t>& t, size_t strStart, uint8_t idx, size_t& outLen) {
    outLen = 0; if (idx == 0) return (size_t)-1;
    size_t p = strStart; uint8_t cur = 1;
    while (p < t.size()) {
        size_t e = p; while (e < t.size() && t[e] != 0) e++;
        if (cur == idx) { outLen = e - p; return p; }
        cur++; p = e + 1;
        if (p < t.size() && t[p] == 0) break;
    }
    return (size_t)-1;
}
static SmbInfo WalkSmbios(const std::vector<uint8_t>& t) {
    SmbInfo r; size_t off = 0;
    while (off + 4 <= t.size()) {
        uint8_t type = t[off], slen = t[off + 1];
        if (slen < 4) break;
        size_t strStart = off + slen; if (strStart > t.size()) break;
        if (type == 1 && r.type1 < 0) r.type1 = (int)off;
        else if (type == 2 && r.type2 < 0) r.type2 = (int)off;
        else if (type == 3 && r.type3 < 0) r.type3 = (int)off;
        else if (type == 4 && r.type4 < 0) r.type4 = (int)off;
        else if (type == 17 && slen >= 0x15) r.type17.push_back((int)off);
        if (type == 127) { r.ok = true; break; }
        size_t next = strStart;
        while (next + 1 < t.size() && !(t[next] == 0 && t[next + 1] == 0)) next++;
        next += 2; if (next <= off) break; off = next;
    }
    return r;
}
static std::string GuidStr(const uint8_t* u) {
    char b[64];
    snprintf(b, sizeof(b), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        *(const uint32_t*)u, *(const uint16_t*)(u + 4), *(const uint16_t*)(u + 6),
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return b;
}
static std::string HexStr(const uint8_t* p, size_t n) {
    static const char* H = "0123456789ABCDEF"; std::string s; s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { s.push_back(H[p[i] >> 4]); s.push_back(H[p[i] & 15]); }
    return s;
}
static bool HexToBytes(const std::string& h, std::vector<uint8_t>& out) {
    if (h.size() % 2) return false;
    auto hv = [](char c) -> int { if (c >= '0' && c <= '9') return c - '0'; c = (char)toupper((unsigned char)c); if (c >= 'A' && c <= 'F') return c - 'A' + 10; return -1; };
    out.clear();
    for (size_t i = 0; i < h.size(); i += 2) { int a = hv(h[i]), b = hv(h[i + 1]); if (a < 0 || b < 0) return false; out.push_back((uint8_t)((a << 4) | b)); }
    return true;
}
static std::string SmbStr(const std::vector<uint8_t>& t, int off, uint8_t idxField) {
    if (off < 0 || (size_t)off + 2 > t.size()) return "";
    const uint8_t* p = t.data() + off;
    if (idxField >= p[1]) return "";                 // field not present in this structure length
    size_t l = 0, o = SmbStrOff(t, off + p[1], p[idxField], l);
    if (o == (size_t)-1) return "";
    return std::string((const char*)t.data() + o, l);
}
struct SmbVals { bool ok = false; std::string uuid, t1ser, t1sku, t2ser, t4ser, t3ser, t3asset; std::string t4mfg, t4ver, t4asset, t4part; std::vector<std::string> memMfg, memSer, memAsset, memPart; };
static SmbVals ReadSmbVals(const std::vector<uint8_t>& t) {
    SmbVals v; SmbInfo si = WalkSmbios(t); v.ok = si.type1 >= 0;
    if (si.type1 >= 0) {
        const uint8_t* p = t.data() + si.type1; v.uuid = GuidStr(p + 0x08);
        v.t1ser = SmbStr(t, si.type1, 0x07); v.t1sku = SmbStr(t, si.type1, 0x19);
    }
    v.t2ser = SmbStr(t, si.type2, 0x07);
    // Type 4 (Processor Information) per SMBIOS spec: mfg 0x07, version 0x10, serial 0x20, asset 0x21, part 0x22
    v.t4ser = SmbStr(t, si.type4, 0x20); v.t4asset = SmbStr(t, si.type4, 0x21); v.t4part = SmbStr(t, si.type4, 0x22);
    v.t4ver = SmbStr(t, si.type4, 0x10); v.t4mfg = SmbStr(t, si.type4, 0x07);
    if (si.type3 >= 0) { v.t3ser = SmbStr(t, si.type3, 0x07); v.t3asset = SmbStr(t, si.type3, 0x08); }
    for (int off : si.type17) {
        v.memMfg.push_back(SmbStr(t, off, 0x17));
        v.memSer.push_back(SmbStr(t, off, 0x18));
        v.memAsset.push_back(SmbStr(t, off, 0x19));
        v.memPart.push_back(SmbStr(t, off, 0x1A));
    }
    return v;
}
static bool ReadRsmbRaw(std::vector<uint8_t>& raw, std::vector<uint8_t>* table = nullptr) {
    UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz <= 8) return false;
    raw.resize(sz);
    if (GetSystemFirmwareTable('RSMB', 0, raw.data(), sz) != sz) return false;
    if (table) {
        uint32_t len = *(uint32_t*)(raw.data() + 4);
        if (len < 0x30 || 8 + (size_t)len > raw.size()) return false;
        table->assign(raw.begin() + 8, raw.begin() + 8 + len);
    }
    return true;
}
// Two SMBIOS fields referencing the same string-table entry must get one shared replacement, otherwise
// the later write overwrites the earlier one and verification can never match both fields.
static void DedupeSharedTargets(const std::vector<uint8_t>& t, int off, std::vector<std::pair<uint8_t, std::string*>> flds) {
    if (off < 0 || (size_t)off + 2 > t.size()) return;
    const uint8_t* p = t.data() + off; uint8_t slen = p[1];
    for (size_t i = 0; i < flds.size(); i++) {
        if (flds[i].first >= slen) continue;
        uint8_t idx = p[flds[i].first]; if (!idx) continue;
        for (size_t j = i + 1; j < flds.size(); j++) {
            if (flds[j].first >= slen) continue;
            if (p[flds[j].first] == idx) *flds[j].second = *flds[i].second;
        }
    }
}
// Firmware / DIMM placeholder strings. Compared after TrimSp + UpperA.
static bool IsSmbPlaceholder(const std::string& in) {
    std::string t = UpperA(TrimSp(in));
    if (t.empty()) return true;
    static const char* kPh[] = {
        "TO BE FILLED BY O.E.M.", "TO BE FILLED BY O.E.M", "TO BE FILLED BY OEM", "TO BE FILLED IN BY O.E.M.",
        "FILLED BY O.E.M.", "DEFAULT STRING", "DEFAULTSTRING", "NOT SPECIFIED", "NOT AVAILABLE", "NOT APPLICABLE",
        "NONE SPECIFIED", "N/A", "NONE", "NA", "OEM", "O.E.M.", "OEM.", "UNKNOWN",
        "SYSTEM SERIAL NUMBER", "SYSTEM ASSET TAG", "SYSTEM PRODUCT NAME", "SYSTEM VERSION", "SYSTEM MANUFACTURER",
        "BASE BOARD SERIAL NUMBER", "BASEBOARD SERIAL NUMBER", "CHASSIS SERIAL NUMBER", "SERIAL NUMBER",
        "ASSET TAG", "NO ASSET TAG", "NO ASSET",
        "0123456789", "123456789", "12345678", "00000000", "0000000000000000", "-", "--", "0", "1", nullptr };
    for (int i = 0; kPh[i]; i++) if (t == kPh[i]) return true;
    bool same = true; for (char c : t) if (c != t[0]) { same = false; break; }
    return same;
}
static std::string SmbIdTarget(const std::string& orig) {
    if (orig.empty() || IsSmbPlaceholder(orig)) return orig;
    std::string out = orig;
    for (int t = 0; t < 8 && out == orig; t++) out = RandomizeLike(orig);
    return out;
}
static void MakeSmbTargets(const std::vector<uint8_t>& origTable, SmbTargets& tg) {
    RandFill(tg.uuid, 16);
    tg.uuid[7] = (uint8_t)((tg.uuid[7] & 0x0F) | 0x40);  // version 4 (SMBIOS little-endian d3 high byte)
    tg.uuid[8] = (uint8_t)((tg.uuid[8] & 0x3F) | 0x80);  // RFC 4122 variant
    SmbVals v = ReadSmbVals(origTable);
    if (!v.ok) return;
    tg.t1ser = SmbIdTarget(v.t1ser); tg.t1sku = SmbIdTarget(v.t1sku); tg.t2ser = SmbIdTarget(v.t2ser);
    tg.t4ser = SmbIdTarget(v.t4ser); tg.t4asset = SmbIdTarget(v.t4asset);
    tg.t3ser = SmbIdTarget(v.t3ser); tg.t3asset = SmbIdTarget(v.t3asset);
    // vendor / model / version / part strings are NOT identifiers: keep them real so they agree with
    // CPUID (brand/vendor), SPD and DIMM vendor data (the target copy is still verified by ApplySmbTargets)
    tg.t4mfg = v.t4mfg; tg.t4ver = v.t4ver; tg.t4part = v.t4part;
    tg.memMfg = v.memMfg; tg.memPart = v.memPart;
    for (size_t i = 0; i < v.memSer.size(); i++) {
        tg.memSer.push_back(SmbIdTarget(v.memSer[i]));
        tg.memAsset.push_back(SmbIdTarget(v.memAsset[i]));
    }
    SmbInfo si = WalkSmbios(origTable);
    DedupeSharedTargets(origTable, si.type1, { { 0x07, &tg.t1ser }, { 0x19, &tg.t1sku } });
    DedupeSharedTargets(origTable, si.type3, { { 0x07, &tg.t3ser }, { 0x08, &tg.t3asset } });
    DedupeSharedTargets(origTable, si.type4, { { 0x07, &tg.t4mfg }, { 0x10, &tg.t4ver }, { 0x20, &tg.t4ser }, { 0x21, &tg.t4asset }, { 0x22, &tg.t4part } });
    for (size_t i = 0; i < si.type17.size() && i < tg.memSer.size(); i++)
        DedupeSharedTargets(origTable, si.type17[i], { { 0x17, &tg.memMfg[i] }, { 0x18, &tg.memSer[i] }, { 0x19, &tg.memAsset[i] }, { 0x1A, &tg.memPart[i] } });
}
struct SmbApplyRes { bool uuid = false, t1 = true, t1sku = true, t2 = true, t4 = true; int t3 = 0, t17 = 0; };
// Write targets into a SMBIOS table copy (string lengths must match; replaced in place).
static SmbApplyRes ApplySmbTargets(std::vector<uint8_t>& t, const SmbTargets& tg) {
    SmbApplyRes r; SmbInfo si = WalkSmbios(t);
    if (si.type1 < 0) { r.uuid = r.t1 = r.t1sku = r.t2 = r.t4 = false; return r; }
    memcpy(&t[si.type1 + 0x08], tg.uuid, 16); r.uuid = true;
    auto rep = [&](int off, uint8_t idxField, const std::string& want) -> bool {
        if (off < 0 || want.empty()) return true;           // nothing to write
        if ((size_t)off + 2 > t.size() || idxField >= t[off + 1]) return true;   // field not present in this structure version
        uint8_t idx = t[off + idxField]; if (!idx) return false;
        size_t l = 0, o = SmbStrOff(t, off + t[off + 1], idx, l);
        if (o == (size_t)-1 || l != want.size()) return false;
        memcpy(&t[o], want.data(), l); return true;
    };
    r.t1 = rep(si.type1, 0x07, tg.t1ser);
    r.t1sku = rep(si.type1, 0x19, tg.t1sku);
    r.t2 = rep(si.type2, 0x07, tg.t2ser);
    // Type 4 per SMBIOS spec: mfg 0x07, version 0x10, serial 0x20, asset 0x21, part 0x22
    r.t4 = rep(si.type4, 0x20, tg.t4ser) & rep(si.type4, 0x21, tg.t4asset) & rep(si.type4, 0x22, tg.t4part) & rep(si.type4, 0x10, tg.t4ver) & rep(si.type4, 0x07, tg.t4mfg);
    if (si.type3 >= 0) {
        if (rep(si.type3, 0x07, tg.t3ser)) r.t3++; if (rep(si.type3, 0x08, tg.t3asset)) r.t3++;
    }
    for (size_t i = 0; i < si.type17.size() && i < tg.memSer.size(); i++) {
        int off = si.type17[i];
        if (rep(off, 0x17, tg.memMfg[i])) r.t17++; if (rep(off, 0x18, tg.memSer[i])) r.t17++;
        if (rep(off, 0x19, tg.memAsset[i])) r.t17++; if (rep(off, 0x1A, tg.memPart[i])) r.t17++;
    }
    return r;
}
