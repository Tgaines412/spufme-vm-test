// language: C++, file: mactest.cpp, target: Windows x64 (mingw-w64 static, console)
// Step 5 verify: patch NetworkAddress on all real NIC registry keys, restart a non-uplink test adapter,
// read the live OID current MAC (GetAdaptersAddresses), then restore registry + restart so the runner's
// connectivity recovers, and finally emit the buffered log (stdout + beacon + file).
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <winhttp.h>
#include <iphlpapi.h>
#include <iptypes.h>
#include <ipifcons.h>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

static std::vector<std::string> g_lines;
static void Add(const char* fmt, ...) {
    char buf[2048]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    g_lines.push_back(buf);
}
static void Flush(const std::string& beacon, const std::wstring& outPath) {
    FILE* f = outPath.empty() ? nullptr : _wfopen(outPath.c_str(), L"wb");
    for (auto& l : g_lines) {
        fputs(l.c_str(), stdout); fputs("\n", stdout);
        if (f) { fputs(l.c_str(), f); fputs("\n", f); }
    }
    fflush(stdout);
    if (f) fclose(f);
    if (beacon.empty()) return;
    std::wstring w(beacon.begin(), beacon.end());
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = L"", path[1024] = L"";
    uc.lpszHostName = host; uc.dwHostNameLength = 255; uc.lpszUrlPath = path; uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(w.c_str(), (DWORD)w.size(), 0, &uc)) return;
    std::wstring req = path; if (uc.lpszExtraInfo && uc.dwExtraInfoLength) req.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (req.empty()) req = L"/";
    for (auto& line : g_lines) {
        HINTERNET hS = WinHttpOpen(L"mactest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hS) return;
        WinHttpSetTimeouts(hS, 3000, 3000, 3000, 5000);
        HINTERNET hC = WinHttpConnect(hS, host, uc.nPort, 0);
        if (hC) {
            HINTERNET hR = WinHttpOpenRequest(hC, L"POST", req.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
            if (hR) {
                std::string body = "[mac] " + line;
                if (WinHttpSendRequest(hR, L"Content-Type: text/plain; charset=utf-8\r\n", (DWORD)-1L, &body[0], (DWORD)body.size(), (DWORD)body.size(), 0))
                    WinHttpReceiveResponse(hR, nullptr);
                WinHttpCloseHandle(hR);
            }
            WinHttpCloseHandle(hC);
        }
        WinHttpCloseHandle(hS);
    }
}

static std::string S(const std::wstring& w) {
    if (w.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s; if (need > 0) { s.resize(need); WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], need, nullptr, nullptr); }
    return s;
}
static std::wstring RegGetStr(HKEY root, const std::wstring& path, const wchar_t* name) {
    HKEY hk; std::wstring out;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    wchar_t buf[512]; DWORD sz = sizeof(buf), type = 0;
    if (RegQueryValueExW(hk, name, nullptr, &type, (LPBYTE)buf, &sz) == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        buf[(sz / 2 < 511) ? (sz / 2) : 511] = 0; out = buf;
    }
    RegCloseKey(hk);
    return out;
}
static bool RegSetStr(HKEY root, const std::wstring& path, const wchar_t* name, const std::wstring& v) {
    HKEY hk;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}
static bool RegDelVal(HKEY root, const std::wstring& path, const wchar_t* name) {
    HKEY hk;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return false;
    LONG r = RegDeleteValueW(hk, name);
    RegCloseKey(hk); return r == ERROR_SUCCESS;
}

struct NicKey { std::wstring key, desc, guid, netAddr; };
static std::vector<NicKey> EnumNicKeys() {
    std::vector<NicKey> out;
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    wchar_t sub[256]; DWORD idx = 0;
    while (RegEnumKeyW(hk, idx++, sub, 256) == ERROR_SUCCESS) {
        std::wstring path = std::wstring(base) + L"\\" + sub;
        std::wstring desc = RegGetStr(HKEY_LOCAL_MACHINE, path, L"DriverDesc");
        if (desc.empty()) continue;
        NicKey n; n.key = sub; n.desc = desc; n.guid = RegGetStr(HKEY_LOCAL_MACHINE, path, L"NetCfgInstanceId");
        n.netAddr = RegGetStr(HKEY_LOCAL_MACHINE, path, L"NetworkAddress");
        out.push_back(n);
    }
    RegCloseKey(hk);
    return out;
}
static bool IsRealNicDesc(const std::wstring& d) {
    static const wchar_t* skip[] = { L"Kernel Debug", L"Virtual Switch Extension", L"WAN Miniport", L"LightWeight",
        L"Teredo", L"Tunneling", L"Loopback", L"IP-Tunnel", L"PPTP", L"L2TP", L"SSTP", L"IKEv2", L"PPP", L"6LoWPAN", nullptr };
    for (int i = 0; skip[i]; i++) if (d.find(skip[i]) != std::wstring::npos) return false;
    static const wchar_t* keep[] = { L"Ethernet", L"Wi-Fi", L"Wireless", L"802.11", L"Mellanox", L"ConnectX", L"Hyper-V Network",
        L"Hyper-V Virtual Ethernet", L"Azure Network Adapter", L"NetVSC", L"Realtek", L"Intel", L"Broadcom", L"Atheros", L"Marvell", L"Qualcomm",
        L"NVIDIA", L"Killer", L"Rivet", L"Virtio", L"Xen", L"VMware", L"VirtualBox", L"DEC", L"TAP", nullptr };
    for (int i = 0; keep[i]; i++) if (d.find(keep[i]) != std::wstring::npos) return true;
    return false;
}

struct Live { std::wstring name, desc, guid; ULONG ifIndex = 0; ULONG ifType = 0; std::string mac; bool up = false; };
static std::vector<Live> EnumLive() {
    std::vector<Live> out;
    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &sz);
    if (!sz) return out;
    std::vector<BYTE> buf(sz);
    auto* a0 = (IP_ADAPTER_ADDRESSES*)buf.data();
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, a0, &sz) != NO_ERROR) return out;
    for (auto* a = a0; a; a = a->Next) {
        Live l; l.name = a->FriendlyName ? a->FriendlyName : L""; l.desc = a->Description ? a->Description : L"";
        l.guid = a->AdapterName ? std::wstring(a->AdapterName, a->AdapterName + strlen(a->AdapterName)) : L"";
        l.ifIndex = a->IfIndex; l.ifType = (ULONG)a->IfType; l.up = a->OperStatus == IfOperStatusUp;
        char b[4]; for (ULONG i = 0; i < a->PhysicalAddressLength; i++) { snprintf(b, 4, "%02X", a->PhysicalAddress[i]); l.mac += b; }
        out.push_back(l);
    }
    return out;
}
static ULONG DefaultRouteIfIndex() {
    MIB_IPFORWARDROW row{};
    if (GetBestRoute(0, 0, &row) == NO_ERROR) return row.dwForwardIfIndex;
    return 0;
}
static bool RunPS(const std::wstring& cmdline, DWORD timeoutMs) {
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    std::wstring c = cmdline;
    if (!CreateProcessW(nullptr, &c[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    DWORD w = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (w == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return w == WAIT_OBJECT_0;
}
static bool RestartAdapter(const std::wstring& name) {
    std::wstring ps = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Restart-NetAdapter -Name '" + name + L"' -Confirm:$false -ErrorAction SilentlyContinue\"";
    return RunPS(ps, 60000);
}

int wmain(int argc, wchar_t** argv) {
    std::string beacon; std::wstring outPath; bool keep = false; bool testUplink = false;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        auto val = [&](const wchar_t* key) -> std::wstring { std::wstring k = key; if (a.rfind(k, 0) == 0) return a.substr(k.size()); return L""; };
        std::wstring v;
        if (!(v = val(L"--beacon=")).empty()) beacon.assign(v.begin(), v.end());
        else if (!(v = val(L"--out=")).empty()) outPath = v;
        else if (a == L"--keep") keep = true;
        else if (a == L"--test-uplink") testUplink = true;
    }
    wchar_t user[256] = L"?"; DWORD usz = 256; GetUserNameW(user, &usz);
    Add("mactest user=%ls keep=%d", user, keep ? 1 : 0);
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

    ULONG defIdx = DefaultRouteIfIndex();
    auto live0 = EnumLive();
    auto keys0 = EnumNicKeys();
    for (auto& a : live0) Add("LIVE0 name='%s' desc='%s' guid=%s ifIdx=%lu ifType=%d up=%d mac=%s", S(a.name).c_str(), S(a.desc).c_str(), S(a.guid).c_str(), a.ifIndex, (int)a.ifType, a.up ? 1 : 0, a.mac.c_str());
    for (auto& k : keys0) Add("NICKEY key=%s desc='%s' guid=%s netAddr='%s'", S(k.key).c_str(), S(k.desc).c_str(), S(k.guid).c_str(), S(k.netAddr).c_str());

    // patch all real NIC keys
    std::vector<std::pair<std::wstring, std::wstring>> patched; // key, new mac
    int idx = 0;
    for (auto& k : keys0) {
        if (!IsRealNicDesc(k.desc)) { Add("SKIP key=%s desc='%s'", S(k.key).c_str(), S(k.desc).c_str()); continue; }
        wchar_t macw[16]; swprintf(macw, 16, L"02A1B2C3%04X", (unsigned)(idx & 0xFFFF)); idx++;
        std::wstring path = std::wstring(base) + L"\\" + k.key;
        bool ok = RegSetStr(HKEY_LOCAL_MACHINE, path, L"NetworkAddress", macw);
        std::wstring rb = RegGetStr(HKEY_LOCAL_MACHINE, path, L"NetworkAddress");
        Add("PATCH key=%s desc='%s' set=%ls readback=%ls => %s", S(k.key).c_str(), S(k.desc).c_str(), macw, rb.c_str(), rb == macw ? "PASS" : "FAIL");
        patched.push_back({ k.key, macw });
    }
    // pick non-uplink live adapters with a patched key
    struct Test { std::wstring name; std::wstring key; std::string orig, exp; };
    std::vector<Test> tests;
    for (auto& a : live0) {
        if (!a.up) continue;
        if (a.ifType != IF_TYPE_ETHERNET_CSMACD && a.ifType != IF_TYPE_IEEE80211) continue;
        if (defIdx && a.ifIndex == defIdx && !testUplink) { Add("UPLINK-SKIP name='%s' ifIdx=%lu", S(a.name).c_str(), a.ifIndex); continue; }
        for (auto& k : keys0) if (!k.guid.empty() && _wcsicmp(k.guid.c_str(), a.guid.c_str()) == 0) {
            for (auto& p : patched) if (p.first == k.key) { tests.push_back({ a.name, k.key, a.mac, S(p.second) }); }
            break;
        }
    }
    for (auto& t : tests) {
        Add("TEST adapter='%s' key=%s orig=%s expected=%s -> restarting", S(t.name).c_str(), S(t.key).c_str(), t.orig.c_str(), t.exp.c_str());
        RestartAdapter(t.name);
        Sleep(8000);
        auto lv = EnumLive();
        for (auto& a : lv) if (a.name == t.name) {
            Add("LIVE-CURRENT adapter='%s' current=%s expected=%s up=%d => %s", S(a.name).c_str(), a.mac.c_str(), t.exp.c_str(), a.up ? 1 : 0, a.mac == t.exp ? "PASS" : "FAIL");
        }
    }
    // restore: delete NetworkAddress + restart again so connectivity recovers
    if (!keep) {
        for (auto& p : patched) {
            std::wstring path = std::wstring(base) + L"\\" + p.first;
            bool ok = RegDelVal(HKEY_LOCAL_MACHINE, path, L"NetworkAddress");
            Add("RESTORE key=%s delNetworkAddress=%d", S(p.first).c_str(), ok ? 1 : 0);
        }
        for (auto& t : tests) { RestartAdapter(t.name); Sleep(2000); }
        Sleep(8000);
        auto lv = EnumLive();
        for (auto& t : tests) for (auto& a : lv) if (a.name == t.name)
            Add("LIVE-RESTORED adapter='%s' current=%s orig=%s up=%d => %s", S(a.name).c_str(), a.mac.c_str(), t.orig.c_str(), a.up ? 1 : 0, a.mac == t.orig ? "PASS" : "FAIL");
    }
    Add("mactest done");
    Flush(beacon, outPath);
    return 0;
}
