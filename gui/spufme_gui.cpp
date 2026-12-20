// spufme_gui.cpp — Spufme single-window GUI (dark, DPI aware) + headless boot mode.
#include "sp_actions.h"
#include "sp_probe.h"
#include "sp_drvtest.h"
#include "sp_audit.h"
#include <shellapi.h>

// ---------------- control IDs ----------------
#define ID_APPLY 1001
#define ID_VERIFY 1002
#define ID_REVERT 1003
#define ID_BOOT 1004
#define ID_EXIT 1005
#define ID_DETAILS 1006
#define ID_LOG 1007
#define ID_ACK 1008
#define ID_NEWID 1009
#define ID_CHECK 2050
#define ID_TITLE 2001
#define ID_SUBTITLE 2002
#define ID_PILL0 2010
#define ID_BANNER 2020
#define ID_SUMMARY 2030
#define ID_PANEL 2040
#define ID_ROW_BASE 2100
#define ID_DETAILS_EDIT 2200
#define ID_LOG_EDIT 2201

// ---------------- worker -> UI messages ----------------
#define WM_APP_LAYER (WM_APP + 1)
#define WM_APP_DETAIL (WM_APP + 2)
#define WM_APP_LOG (WM_APP + 3)
#define WM_APP_SUMMARY (WM_APP + 4)
#define WM_APP_BANNER (WM_APP + 5)
#define WM_APP_BOOTSTATE (WM_APP + 6)
#define WM_APP_DONE (WM_APP + 7)
#define WM_APP_OFFER_REPAIR (WM_APP + 8)
#define WM_APP_CHECK (WM_APP + 9)

// ---------------- colors ----------------
static const COLORREF C_BG = RGB(13, 15, 20);
static const COLORREF C_ROW = RGB(23, 27, 35);
static const COLORREF C_ROW_FLASH = RGB(28, 48, 84);
static const COLORREF C_TEXT = RGB(232, 236, 242);
static const COLORREF C_MUTED = RGB(139, 148, 163);
static const COLORREF C_GREEN = RGB(74, 200, 100);
static const COLORREF C_RED = RGB(248, 92, 84);
static const COLORREF C_GREY = RGB(122, 130, 144);
static const COLORREF C_AMBER = RGB(214, 160, 48);
static const COLORREF C_ACCENT = RGB(37, 99, 235);
static const COLORREF C_ACCENT_HI = RGB(59, 130, 246);
static const COLORREF C_ACCENT_PR = RGB(29, 78, 216);
static const COLORREF C_ACCENT_DIS = RGB(43, 56, 82);
static const COLORREF C_BTN = RGB(33, 38, 49);
static const COLORREF C_BTN_PR = RGB(24, 28, 37);
static const COLORREF C_BTN_BORDER = RGB(62, 70, 86);
static const COLORREF C_BTN_TEXT = RGB(224, 230, 238);
static const COLORREF C_BANNER_BG = RGB(127, 29, 29);
static const COLORREF C_BANNER_FG = RGB(254, 226, 226);
static const COLORREF C_EDIT_BG = RGB(9, 11, 15);
static const COLORREF C_EDIT_FG = RGB(201, 209, 217);
static const COLORREF C_LINK = RGB(125, 170, 255);
static const COLORREF C_PANEL = RGB(19, 23, 30);
static const COLORREF C_PANEL_BORDER = RGB(48, 57, 72);
static const COLORREF C_CHECK_BG = RGB(15, 40, 27);
static const COLORREF C_CHECK_FG = RGB(206, 244, 216);

static const wchar_t* kBannerText = L"Setup incomplete or kernel layer unavailable \u2014 follow the steps above and check Details before launching a game.";
static bool VbsOn();
static const wchar_t* kPanelText =
    L"BEFORE YOU CLICK APPLY SPOOF\r\n"
    L"     \u2022  Close games and anti-cheat launchers.\r\n"
    L"     \u2022  Memory integrity, VBS / Hyper-V, Secure Boot and the Microsoft Vulnerable Driver Blocklist can stay ON.\r\n"
    L"     \u2022  Smart App Control \u2014 turn OFF:  Windows Security \u2192 App & browser control \u2192 Smart App Control\r\n"
    L"     \u2022  Leftovers from an older Spufme build (test signing / code-integrity policy override) are restored when the app starts (restart required).\r\n"
    L"     \u2022  Do not launch protected games while a spoof is active.";
static const wchar_t* kGameProcs[] = {
    L"EasyAntiCheat.exe", L"EasyAntiCheat_EOS.exe", L"BEService.exe", L"BEService_x64.exe", L"vgc.exe", L"vgtray.exe",
    L"FaceitClient.exe", L"FACEIT.exe", L"start_protected_game.exe", L"RiotClientServices.exe", L"RiotClientUx.exe", L"BattlEye.exe", L"BEService_x64.exe", L"GameMon.des", L"GameGuard.des", L"xigncode.exe", L"PnkBstrA.exe", L"PnkBstrB.exe",
    L"r5apex.exe", L"r5apex_dx12.exe", L"valorant.exe", L"VALORANT-Win64-Shipping.exe", L"cs2.exe", L"FortniteClient-Win64-Shipping.exe",
    L"FortniteClient-Win64-Shipping_EAC.exe", L"RustClient.exe", L"TslGame.exe", L"GTA5.exe", L"RDR2.exe", L"destiny2.exe",
    L"cod.exe", L"ModernWarfare.exe", L"DeadByDaylight-Win64-Shipping.exe", L"EscapeFromTarkov.exe", L"ArenaBreakout-Win64-Shipping.exe",
    L"TheFinals.exe", L"MarvelRivals.exe", L"Overwatch.exe", L"PUBG_Steam.exe", L"TarkovArena.exe", L"DeltaForceClient-Win64-Shipping.exe",
    L"WutheringWaves.exe"
};

static HINSTANCE g_inst = nullptr;
static HWND g_hwnd = nullptr;
static int g_dpi = 96;
static int S(int v) { return MulDiv(v, g_dpi, 96); }

static HFONT g_fTitle, g_fSub, g_fPill, g_fBtn, g_fBtnBig, g_fBtnSmall, g_fSummary, g_fRowBadge, g_fRowName, g_fRowVal, g_fEdit, g_fPanel, g_fCheck;
static HBRUSH g_brBg, g_brRow, g_brRowFlash, g_brEdit, g_brBanner, g_brPanel, g_brCheck;

static HWND g_title, g_sub, g_pill[4], g_banner, g_check, g_summary, g_panel, g_btnAck;
static HWND g_btnApply, g_btnVerify, g_btnRevert, g_btnNewId, g_btnBoot, g_btnExit, g_btnDetails, g_btnLog;
static HWND g_editDetails, g_editLog;
static HWND g_rowBadge[L_COUNT], g_rowName[L_COUNT], g_rowPrev[L_COUNT];
static RECT g_rcRow[L_COUNT];
static int g_rowSt[L_COUNT];
static std::wstring g_rowPv[L_COUNT];
static uint64_t g_rowFlash[L_COUNT];
static int g_pillSt[4] = { 1, 1, 1, 1 };

struct PreflightState {
    bool admin = false, sac = false, pol = false, game = false;                 // blocking
    bool hvci = false, vbs = false, blocklist = false;                          // informational only (never blocking)
    bool Pass() const { return admin && !game; }                               // Apply allowed after the instructions are acknowledged
    bool KernelClean() const { return !sac && !pol; }                          // HVCI / VBS / blocklist / Secure Boot may stay ON
} g_pf;

static bool g_busy = false, g_bannerKernel = false, g_bannerShown = false, g_detailsVis = true, g_logVis = true, g_bootInstalled = false, g_firstTick = true;
static bool g_ack = false, g_runStarted = false;
static COLORREF g_summaryColor = C_MUTED;
static std::wstring g_summaryText;
static int g_pendTick = 0;
static bool g_checkVis = false; static std::wstring g_checkText; static bool g_trayOn = false;
static bool g_noStealth = false;

// ---------------- small helpers ----------------
static COLORREF BadgeColor(int st) {
    switch (st) { case ST_PASS: return C_GREEN; case ST_FAIL: return C_RED; case ST_NA: return C_GREY; default: return C_AMBER; }
}
static void SetCtlText(HWND h, const std::wstring& t) {
    if (!h) return;
    wchar_t cur[512]; int n = GetWindowTextW(h, cur, 512); std::wstring cs(cur, n < 0 ? 0 : n);
    if (cs == t) return;
    SetWindowTextW(h, t.c_str());
}
static void AppendEdit(HWND edit, const std::wstring& line) {
    int len = GetWindowTextLengthW(edit);
    std::wstring ins = (len > 0 ? L"\r\n" : L"") + line;
    SendMessageW(edit, EM_SETREADONLY, FALSE, 0);
    SendMessageW(edit, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(edit, EM_REPLACESEL, FALSE, (LPARAM)ins.c_str());
    SendMessageW(edit, EM_SETREADONLY, TRUE, 0);
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
}
static void ClearEdit(HWND edit) { SetWindowTextW(edit, L""); }

// ---------------- fonts / brushes ----------------
static HFONT MakeFont(int px, int weight, const wchar_t* face) {
    return CreateFontW(-MulDiv(px, g_dpi, 96), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}
static void CreateFonts() {
    if (g_fTitle) DeleteObject(g_fTitle); if (g_fSub) DeleteObject(g_fSub); if (g_fPill) DeleteObject(g_fPill);
    if (g_fBtn) DeleteObject(g_fBtn); if (g_fBtnBig) DeleteObject(g_fBtnBig); if (g_fBtnSmall) DeleteObject(g_fBtnSmall);
    if (g_fSummary) DeleteObject(g_fSummary); if (g_fRowBadge) DeleteObject(g_fRowBadge); if (g_fRowName) DeleteObject(g_fRowName);
    if (g_fRowVal) DeleteObject(g_fRowVal); if (g_fEdit) DeleteObject(g_fEdit); if (g_fPanel) DeleteObject(g_fPanel); if (g_fCheck) DeleteObject(g_fCheck);
    g_fTitle = MakeFont(24, FW_SEMIBOLD, L"Segoe UI");
    g_fSub = MakeFont(11, FW_NORMAL, L"Segoe UI");
    g_fPill = MakeFont(11, FW_SEMIBOLD, L"Segoe UI Symbol");
    g_fBtnBig = MakeFont(15, FW_SEMIBOLD, L"Segoe UI");
    g_fBtn = MakeFont(11, FW_SEMIBOLD, L"Segoe UI");
    g_fBtnSmall = MakeFont(10, FW_SEMIBOLD, L"Segoe UI");
    g_fSummary = MakeFont(14, FW_SEMIBOLD, L"Segoe UI");
    g_fRowBadge = MakeFont(11, FW_BOLD, L"Segoe UI");
    g_fRowName = MakeFont(11, FW_SEMIBOLD, L"Segoe UI");
    g_fRowVal = MakeFont(10, FW_NORMAL, L"Segoe UI");
    g_fEdit = MakeFont(10, FW_NORMAL, L"Consolas");
    g_fPanel = MakeFont(10, FW_NORMAL, L"Segoe UI");
    g_fCheck = MakeFont(11, FW_SEMIBOLD, L"Segoe UI");
}
static void CreateBrushes() {
    g_brBg = CreateSolidBrush(C_BG); g_brRow = CreateSolidBrush(C_ROW); g_brRowFlash = CreateSolidBrush(C_ROW_FLASH);
    g_brEdit = CreateSolidBrush(C_EDIT_BG); g_brBanner = CreateSolidBrush(C_BANNER_BG); g_brPanel = CreateSolidBrush(C_PANEL); g_brCheck = CreateSolidBrush(C_CHECK_BG);
}
static void ApplyFonts() {
    SendMessageW(g_title, WM_SETFONT, (WPARAM)g_fTitle, TRUE);
    SendMessageW(g_sub, WM_SETFONT, (WPARAM)g_fSub, TRUE);
    for (int i = 0; i < 4; i++) SendMessageW(g_pill[i], WM_SETFONT, (WPARAM)g_fPill, TRUE);
    SendMessageW(g_banner, WM_SETFONT, (WPARAM)g_fPill, TRUE);
    SendMessageW(g_panel, WM_SETFONT, (WPARAM)g_fPanel, TRUE);
    SendMessageW(g_check, WM_SETFONT, (WPARAM)g_fCheck, TRUE);
    SendMessageW(g_btnAck, WM_SETFONT, (WPARAM)g_fBtn, TRUE);
    SendMessageW(g_summary, WM_SETFONT, (WPARAM)g_fSummary, TRUE);
    SendMessageW(g_btnApply, WM_SETFONT, (WPARAM)g_fBtnBig, TRUE);
    SendMessageW(g_btnVerify, WM_SETFONT, (WPARAM)g_fBtn, TRUE);
    SendMessageW(g_btnRevert, WM_SETFONT, (WPARAM)g_fBtn, TRUE);
    SendMessageW(g_btnNewId, WM_SETFONT, (WPARAM)g_fBtn, TRUE);
    SendMessageW(g_btnBoot, WM_SETFONT, (WPARAM)g_fBtn, TRUE);
    SendMessageW(g_btnExit, WM_SETFONT, (WPARAM)g_fBtn, TRUE);
    SendMessageW(g_btnDetails, WM_SETFONT, (WPARAM)g_fBtnSmall, TRUE);
    SendMessageW(g_btnLog, WM_SETFONT, (WPARAM)g_fBtnSmall, TRUE);
    SendMessageW(g_editDetails, WM_SETFONT, (WPARAM)g_fEdit, TRUE);
    SendMessageW(g_editLog, WM_SETFONT, (WPARAM)g_fEdit, TRUE);
    for (int i = 0; i < L_COUNT; i++) {
        SendMessageW(g_rowBadge[i], WM_SETFONT, (WPARAM)g_fRowBadge, TRUE);
        SendMessageW(g_rowName[i], WM_SETFONT, (WPARAM)g_fRowName, TRUE);
        SendMessageW(g_rowPrev[i], WM_SETFONT, (WPARAM)g_fRowVal, TRUE);
    }
}

// ---------------- controls ----------------
static HWND MkStatic(HWND parent, int id, const wchar_t* text, DWORD style) {
    return CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE | style, 0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
}
static HWND MkButton(HWND parent, int id, const wchar_t* text) {
    return CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
}
static void CreateControls(HWND hwnd) {
    g_title = MkStatic(hwnd, ID_TITLE, L"Spufme", SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX);
    g_sub = MkStatic(hwnd, ID_SUBTITLE, L"Hardware identity spoofer  \u00B7  build 1.36", SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX);
    const wchar_t* pl[4] = { L"Admin \u2717", L"System Policy \u2717", L"Smart App Control \u2717", L"Game / AC closed \u2717" };
    for (int i = 0; i < 4; i++) g_pill[i] = MkStatic(hwnd, ID_PILL0 + i, pl[i], SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX);
    g_banner = MkStatic(hwnd, ID_BANNER, kBannerText, SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX);
    ShowWindow(g_banner, SW_HIDE);
    g_panel = MkStatic(hwnd, ID_PANEL, kPanelText, SS_LEFT | SS_NOPREFIX | WS_BORDER);
    g_check = MkStatic(hwnd, ID_CHECK, L"", SS_LEFT | SS_NOPREFIX | WS_BORDER);
    ShowWindow(g_check, SW_HIDE);
    g_btnAck = MkButton(hwnd, ID_ACK, L"I have read the steps and closed games / anti-cheat");
    g_btnApply = MkButton(hwnd, ID_APPLY, L"Apply Spoof");
    g_btnVerify = MkButton(hwnd, ID_VERIFY, L"Verify");
    g_btnRevert = MkButton(hwnd, ID_REVERT, L"Revert");
    g_btnNewId = MkButton(hwnd, ID_NEWID, L"Rotate Identity");
    g_btnBoot = MkButton(hwnd, ID_BOOT, L"Install Boot Task");
    g_btnExit = MkButton(hwnd, ID_EXIT, L"Exit");
    g_btnDetails = MkButton(hwnd, ID_DETAILS, L"Details \u25B2");
    g_btnLog = MkButton(hwnd, ID_LOG, L"Log \u25B2");
    g_summary = MkStatic(hwnd, ID_SUMMARY, L"Starting\u2026", SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX);
    for (int i = 0; i < L_COUNT; i++) {
        g_rowBadge[i] = MkStatic(hwnd, ID_ROW_BASE + i * 3 + 0, L"pending", SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX);
        g_rowName[i] = MkStatic(hwnd, ID_ROW_BASE + i * 3 + 1, kLayerNames[i], SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX);
        g_rowPrev[i] = MkStatic(hwnd, ID_ROW_BASE + i * 3 + 2, L"", SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS);
    }
    g_editDetails = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL, 0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)ID_DETAILS_EDIT, g_inst, nullptr);
    g_editLog = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL, 0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)ID_LOG_EDIT, g_inst, nullptr);
}

// ---------------- layout ----------------
static void Layout() {
    if (!g_hwnd) return;
    RECT rc; GetClientRect(g_hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    int pad = S(20), y = S(14);
    MoveWindow(g_title, pad, y, S(190), S(32), TRUE);
    MoveWindow(g_sub, pad + S(124), y + S(12), W - pad * 2 - S(124), S(20), TRUE);
    y += S(38);
    int gap = S(8), pw = (W - 2 * pad - 3 * gap) / 4, ph = S(30);
    if (pw < 10) pw = 10;
    for (int i = 0; i < 4; i++) MoveWindow(g_pill[i], pad + i * (pw + gap), y, pw, ph, TRUE);
    y += ph + S(10);
    bool showBanner = g_pf.sac || g_pf.pol || g_bannerKernel;
    g_bannerShown = showBanner;
    if (showBanner) {
        MoveWindow(g_banner, pad, y, W - 2 * pad, S(30), TRUE);
        ShowWindow(g_banner, SW_SHOWNA);
        y += S(30) + S(10);
    } else ShowWindow(g_banner, SW_HIDE);
    bool showCheck = g_checkVis && !g_checkText.empty();
    if (showCheck) {
        int chkH = S(88);
        MoveWindow(g_check, pad, y, W - 2 * pad, chkH, TRUE);
        ShowWindow(g_check, SW_SHOWNA);
        y += chkH + S(6);
    } else ShowWindow(g_check, SW_HIDE);
    MoveWindow(g_panel, pad, y, W - 2 * pad, S(128), TRUE);
    y += S(128) + S(6);
    MoveWindow(g_btnAck, pad, y, W - 2 * pad, S(30), TRUE);
    y += S(30) + S(10);
    int bh = S(48), by = y;
    int applyW = S(220), b2w = S(104), newW = S(116), bootW = S(180), exitW = S(86), b2h = S(38), b2y = by + (bh - b2h) / 2;
    int x = pad;
    MoveWindow(g_btnApply, x, by, applyW, bh, TRUE); x += applyW + S(12);
    MoveWindow(g_btnVerify, x, b2y, b2w, b2h, TRUE); x += b2w + S(8);
    MoveWindow(g_btnRevert, x, b2y, b2w, b2h, TRUE); x += b2w + S(8);
    MoveWindow(g_btnNewId, x, b2y, newW, b2h, TRUE); x += newW + S(8);
    MoveWindow(g_btnBoot, x, b2y, bootW, b2h, TRUE); x += bootW + S(8);
    MoveWindow(g_btnExit, x, b2y, exitW, b2h, TRUE);
    y += bh + S(12);
    MoveWindow(g_summary, pad, y, W - 2 * pad, S(26), TRUE);
    y += S(26) + S(8);
    int rowStep = S(31), rowH = S(29);
    for (int i = 0; i < L_COUNT; i++) {
        int ry = y + i * rowStep;
        g_rcRow[i] = { pad, ry, W - pad, ry + rowH };
        int rp = S(10);
        int bx = pad + rp, nx = bx + S(92), px = nx + S(184);
        int prw = (W - pad - rp) - px; if (prw < 10) prw = 10;
        MoveWindow(g_rowBadge[i], bx, ry, S(86), rowH, TRUE);
        MoveWindow(g_rowName[i], nx, ry, S(178), rowH, TRUE);
        MoveWindow(g_rowPrev[i], px, ry, prw, rowH, TRUE);
    }
    y += L_COUNT * rowStep + S(8);
    int lh = S(20);
    MoveWindow(g_btnDetails, pad, y, S(88), lh, TRUE);
    MoveWindow(g_btnLog, pad + S(92), y, S(66), lh, TRUE);
    y += lh + S(4);
    SetWindowTextW(g_btnDetails, g_detailsVis ? L"Details \u25B2" : L"Details \u25BC");
    SetWindowTextW(g_btnLog, g_logVis ? L"Log \u25B2" : L"Log \u25BC");
    int bottom = H - S(12);
    int avail = bottom - y; if (avail < 0) avail = 0;
    if (g_detailsVis && g_logVis) {
        int dh = (avail - S(6)) * 55 / 100; int lgh = avail - S(6) - dh;
        MoveWindow(g_editDetails, pad, y, W - 2 * pad, dh, TRUE); ShowWindow(g_editDetails, SW_SHOWNA);
        MoveWindow(g_editLog, pad, y + dh + S(6), W - 2 * pad, lgh, TRUE); ShowWindow(g_editLog, SW_SHOWNA);
    } else if (g_detailsVis) {
        MoveWindow(g_editDetails, pad, y, W - 2 * pad, avail, TRUE); ShowWindow(g_editDetails, SW_SHOWNA);
        ShowWindow(g_editLog, SW_HIDE);
    } else if (g_logVis) {
        ShowWindow(g_editDetails, SW_HIDE);
        MoveWindow(g_editLog, pad, y, W - 2 * pad, avail, TRUE); ShowWindow(g_editLog, SW_SHOWNA);
    } else {
        ShowWindow(g_editDetails, SW_HIDE);
        ShowWindow(g_editLog, SW_HIDE);
    }
    InvalidateRect(g_hwnd, nullptr, TRUE);
}

static void HideChecklist() {
    if (!g_checkVis && g_checkText.empty()) return;
    g_checkVis = false; g_checkText.clear();
    if (g_check) { SetWindowTextW(g_check, L""); ShowWindow(g_check, SW_HIDE); }
    Layout();
}

static void ShowSpoofToast() {
    NOTIFYICONDATAW nid{}; nid.cbSize = sizeof(nid); nid.hWnd = g_hwnd; nid.uID = 0x571;
    nid.uFlags = NIF_ICON | NIF_INFO; nid.hIcon = LoadIconW(nullptr, IDI_INFORMATION);
    lstrcpynW(nid.szTip, L"Spufme", 64);
    lstrcpynW(nid.szInfoTitle, L"Spufme \u2014 spoof complete", 64);
    lstrcpynW(nid.szInfo, L"Use a NEW game account \u00B7 Turn VPN ON before launching", 256);
    nid.dwInfoFlags = NIIF_INFO;
    if (Shell_NotifyIconW(NIM_ADD, &nid)) { g_trayOn = true; nid.uFlags = NIF_INFO; Shell_NotifyIconW(NIM_MODIFY, &nid); SetTimer(g_hwnd, 2, 10000, nullptr); }
}
static void RemoveSpoofToast() {
    if (!g_trayOn) return;
    NOTIFYICONDATAW nid{}; nid.cbSize = sizeof(nid); nid.hWnd = g_hwnd; nid.uID = 0x571;
    Shell_NotifyIconW(NIM_DELETE, &nid); g_trayOn = false; if (g_hwnd) KillTimer(g_hwnd, 2);
}

// ---------------- preflight ----------------
static bool IsAdminToken() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{}; DWORD n = 0;
    bool r = GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &n) && el.TokenIsElevated;
    CloseHandle(tok); return r;
}
static bool HvciOn() {
    DWORD v = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled", v) && v == 1) return true;
    return false;
}
static bool SecureBootOn() {
    DWORD v = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", v)) return v == 1;
    return false;
}
static bool VbsOn() {
    DWORD v = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"EnableVirtualizationBasedSecurity", v) && v == 1) return true;
    DWORD cg = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LsaCfgFlags", cg) && cg != 0) return true;   // Credential Guard
    return false;
}
static bool BlocklistOn() {
    DWORD v = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config", L"VulnerableDriverBlocklistEnable", v)) return v != 0;
    return false;
}
static bool SacOn() {
    DWORD v = 0;
    if (RegGetDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", L"VerifiedAndReputablePolicyState", v)) return v == 1 || v == 2;
    return false;
}
// True when an earlier build's test-signing / cross-certificate policy override is still active.
static bool PolicyOverridePresent() {
    DWORD a = GetFileAttributesW(L"C:\\Windows\\System32\\CodeIntegrity\\CIPolicies\\Reserved\\{8F9CB695-5D48-48D6-A329-7202B44607E3}.cip");
    DWORD b = GetFileAttributesW(L"C:\\Windows\\System32\\CodeIntegrity\\CIPolicies\\Reserved\\{8F9CB695-5D48-48D6-A329-7202B44607E3}.cip.bak");
    std::wstring so; RegGetStr(L"SYSTEM\\CurrentControlSet\\Control", L"SystemStartOptions", so);
    bool tsOn = so.find(L"TESTSIGNING") != std::wstring::npos;
    return ((a == INVALID_FILE_ATTRIBUTES) && (b != INVALID_FILE_ATTRIBUTES)) || tsOn;
}
static bool AcServiceRunning() {
    static const wchar_t* kSvc[] = { L"EasyAntiCheat", L"EasyAntiCheat_EOS", L"BEDaisy", L"BEService", L"vgk", L"Vanguard" };
    SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!sc) return false;
    bool run = false;
    for (auto n : kSvc) {
        SC_HANDLE sv = OpenServiceW(sc, n, SERVICE_QUERY_STATUS);
        if (!sv) continue;
        SERVICE_STATUS st{};
        if (QueryServiceStatus(sv, &st) && st.dwCurrentState == SERVICE_RUNNING) run = true;
        CloseServiceHandle(sv);
        if (run) break;
    }
    CloseServiceHandle(sc);
    return run;
}
static bool GameRunning() { return ProcessRunningAny(kGameProcs, sizeof(kGameProcs) / sizeof(kGameProcs[0])) || AcServiceRunning(); }
static bool AutoSetDword(const wchar_t* path, const wchar_t* name, DWORD val) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &hk, nullptr) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&val, sizeof(val));
    RegCloseKey(hk);
    DWORD back = 0xFFFFFFFF;
    return r == ERROR_SUCCESS && RegGetDword(path, name, back) && back == val;
}
// Startup helper (default path): ONLY repairs leftovers from earlier builds' cross-signed-driver workaround:
// restores a moved code-integrity policy file and turns test signing off. It never disables Memory integrity /
// VBS / Credential Guard / the Vulnerable Driver Blocklist and never changes bcdedit hypervisorlaunchtype.
// Secure Boot may stay ON. Smart App Control cannot be changed programmatically -> manual instruction only.
// Skipped with SPUFME_RESOLVE=1 / SPUFME_NO_AUTOFIX=1 (automated tests).
static bool AutoPrepareProtections() {
    wchar_t ev[16] = L"";
    if (GetEnvironmentVariableW(L"SPUFME_RESOLVE", ev, 16) && ev[0] == L'1') return false;
    if (GetEnvironmentVariableW(L"SPUFME_NO_AUTOFIX", ev, 16) && ev[0] == L'1') return false;
    if (!IsAdminToken()) return false;
    const wchar_t* kBlockPolicy = L"C:\\Windows\\System32\\CodeIntegrity\\CIPolicies\\Reserved\\{8F9CB695-5D48-48D6-A329-7202B44607E3}.cip";
    std::wstring bak = std::wstring(kBlockPolicy) + L".bak";
    bool polOk = GetFileAttributesW(kBlockPolicy) != INVALID_FILE_ATTRIBUTES;
    bool polBak = GetFileAttributesW(bak.c_str()) != INVALID_FILE_ATTRIBUTES;
    std::wstring so; bool tsOn = RegGetStr(L"SYSTEM\\CurrentControlSet\\Control", L"SystemStartOptions", so) && so.find(L"TESTSIGNING") != std::wstring::npos;
    bool policyRestore = (!polOk && polBak) || tsOn;
    if (!policyRestore) return false;                       // nothing to repair -> never ask, never restart
    std::wstring msg = L"Spufme found driver-workaround leftovers from an older build that weaken Windows security:\n\n";
    if (!polOk && polBak) msg += L"  \u2022 Restore the Windows code-integrity policy file the older build renamed\n";
    if (tsOn)             msg += L"  \u2022 Turn test signing off\n";
    msg += L"\nMemory integrity, VBS, Secure Boot and the driver blocklist are NOT changed.\n"
           L"Restore the Windows defaults now? Windows will restart afterwards.\n\n"
           L"Yes  =  restore and restart Windows\nNo   =  leave everything as it is";
    if (MessageBoxW(nullptr, msg.c_str(), L"Spufme \u2014 restore Windows defaults", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON1) != IDYES) return false;
    std::wstring log = L"prepare: ";
    if (!polOk && polBak) {
        EnablePrivilege(SE_TAKE_OWNERSHIP_NAME); EnablePrivilege(SE_RESTORE_NAME); EnablePrivilege(SE_BACKUP_NAME);
        if (!MoveFileExW(bak.c_str(), kBlockPolicy, MOVEFILE_REPLACE_EXISTING)) RunHidden(L"cmd.exe /c move /Y \"" + bak + L"\" \"" + std::wstring(kBlockPolicy) + L"\"", 15000);
        bool restored = GetFileAttributesW(kBlockPolicy) != INVALID_FILE_ATTRIBUTES;
        log += restored ? L"policy=restored " : L"policy=restore-FAILED ";
    }
    if (tsOn) { bool t = RunHidden(L"bcdedit.exe /set testsigning off", 15000); log += t ? L"testsign=off " : L"testsign=FAILED "; }
    DeskLog(log);                                           // redacted, no CRLF needed
    MessageBoxW(nullptr, L"The Windows defaults were restored.\n\nWindows will restart in 10 seconds.", L"Spufme \u2014 restarting Windows", MB_OK | MB_ICONINFORMATION);
    RunHidden(L"shutdown.exe /r /t 10 /c \"Spufme: restarting to apply restored settings\"", 15000);
    return true;
}

// Optional fallback, offered ONLY after the WHQL helper failed to start with a code that indicates
// driver-policy blocking. Never runs automatically at startup.
static bool OfferProtectionOverridesForDriverBlock(DWORD code) {
    if (code != 4551 && code != 577 && code != 1275) return false;      // ERROR_DRIVER_BLOCKED / ERROR_IMAGE_INVALID_SIGNATURE / ERROR_DRIVER_FAILED_PRIOR_UNLOAD
    if (!IsAdminToken()) return false;
    wchar_t ev[16] = L"";
    if (GetEnvironmentVariableW(L"SPUFME_NO_AUTOFIX", ev, 16) && ev[0] == L'1') return false;
    bool hvci = HvciOn(), vbs = VbsOn(), blk = BlocklistOn();
    if (!hvci && !vbs && !blk) return false;
    std::wstring msg = L"The kernel helper could not be started (code " + std::to_wstring(code) + L").\n\n"
        L"On most systems this is not caused by Memory integrity or the driver blocklist. Optionally Spufme can turn off:\n";
    if (hvci || vbs) msg += L"  \u2022 Memory integrity / VBS / Credential Guard (and hypervisor launch)\n";
    if (blk) msg += L"  \u2022 Microsoft Vulnerable Driver Blocklist\n";
    msg += L"\nThis weakens Windows security and requires a restart. Continue?\n\nYes = change and restart Windows\nNo  = keep settings";
    if (MessageBoxW(nullptr, msg.c_str(), L"Spufme \u2014 driver blocked", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
    std::wstring log = L"fallback: ";
    if (hvci) { bool ok = AutoSetDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", L"Enabled", 0); log += ok ? L"hvci=off " : L"hvci=FAILED "; }
    if (vbs) {
        bool a = AutoSetDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"EnableVirtualizationBasedSecurity", 0);
        AutoSetDword(L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LsaCfgFlags", 0);
        RunHidden(L"bcdedit.exe /set hypervisorlaunchtype off", 15000);
        log += a ? L"vbs=off " : L"vbs=FAILED ";
    }
    if (blk) { bool ok = AutoSetDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config", L"VulnerableDriverBlocklistEnable", 0); log += ok ? L"blocklist=off " : L"blocklist=FAILED "; }
    DeskLog(log);
    MessageBoxW(nullptr, L"The settings were changed.\n\nWindows will restart in 10 seconds. Start Spufme again afterwards.", L"Spufme \u2014 restarting Windows", MB_OK | MB_ICONINFORMATION);
    RunHidden(L"shutdown.exe /r /t 10 /c \"Spufme: restarting to apply changed settings\"", 15000);
    return true;
}

// One-time migration from the <=1.26 install layout (folder/task/exe names). Copies the profile first;
// never deletes the legacy profile if the copy did not succeed.
static void MigrateLegacyInstall() {
    bool legacyDir = GetFileAttributesW(kLegacyDir) != INVALID_FILE_ATTRIBUTES;
    if (!legacyDir) return;
    std::wstring oldProf = std::wstring(kLegacyDir) + L"\\profile.bin";
    bool copied = false;
    if (GetFileAttributesW(oldProf.c_str()) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(kProfPath) == INVALID_FILE_ATTRIBUTES) {
        CreateSecureDataDir(); copied = CopyFileW(oldProf.c_str(), kProfPath, FALSE) != 0;
    }
    bool hadBoot  = RunHidden(L"schtasks.exe /Query /TN SpufmeBoot", 15000);
    bool hadReset = RunHidden(L"schtasks.exe /Query /TN SpufmeReset", 15000);
    RunHidden(L"schtasks.exe /Delete /TN SpufmeBoot /F", 15000);
    RunHidden(L"schtasks.exe /Delete /TN SpufmeReset /F", 15000);
    if (hadBoot || hadReset || copied || GetFileAttributesW(std::wstring(kLegacyDir).c_str()) != INVALID_FILE_ATTRIBUTES) {
        for (const wchar_t* f : { L"\\spufme.exe", L"\\boot.cmd", L"\\reset.cmd", L"\\boot.log", L"\\reset.log", L"\\trace.log", L"\\sysjob.txt", L"\\sysjob.cmd", L"\\sysjob.log", L"\\sysjob.done", L"\\sysjob.result" })
            DeleteFileW((std::wstring(kLegacyDir) + f).c_str());
        if (copied) DeleteFileW(oldProf.c_str());
        RemoveDirectoryW(kLegacyDir);
        if (hadBoot)  InstallBootTask();
        if (hadReset) InstallResetTask();
    }
}

static void SetSummary(const std::wstring& t);
static std::wstring IdleSummary() {
    if (!g_pf.admin) return L"Run as administrator";
    if (g_pf.game) return L"Game / anti-cheat running \u2014 close it first";
    if (!g_ack) return L"Read the steps above, then tick the box to enable Apply Spoof";
    if (!g_pf.KernelClean()) return L"Smart App Control or an old code-integrity override is still active \u2014 see steps above";
    return L"Ready \u2014 click Apply Spoof";
}
static void UpdateButtons() {
    EnableWindow(g_btnApply, (!g_busy && g_pf.Pass() && g_ack) ? TRUE : FALSE);
    EnableWindow(g_btnVerify, !g_busy);
    EnableWindow(g_btnRevert, !g_busy);
    EnableWindow(g_btnNewId, (!g_busy && g_pf.Pass() && g_ack) ? TRUE : FALSE);
    EnableWindow(g_btnBoot, !g_busy);
    EnableWindow(g_btnExit, !g_busy);
    if (g_btnApply) InvalidateRect(g_btnApply, nullptr, TRUE);
}
static void RefreshPreflight() {
    PreflightState p; p.admin = IsAdminToken(); p.sac = SacOn(); p.pol = PolicyOverridePresent(); p.game = GameRunning();
    p.hvci = HvciOn(); p.vbs = VbsOn(); p.blocklist = BlocklistOn();
    bool changed = p.admin != g_pf.admin || p.sac != g_pf.sac || p.pol != g_pf.pol || p.game != g_pf.game;
    g_pf = p;
    int st[4] = { p.admin ? 0 : 1, p.pol ? 1 : 0, p.sac ? 1 : 0, p.game ? 1 : 0 };
    const wchar_t* labels[4] = { L"Admin", L"System Policy", L"Smart App Control", L"Game / AC closed" };
    for (int i = 0; i < 4; i++) {
        g_pillSt[i] = st[i];
        SetCtlText(g_pill[i], std::wstring(labels[i]) + (st[i] == 0 ? L" \u2713" : L" \u2717"));
        InvalidateRect(g_pill[i], nullptr, TRUE);
    }
    if (changed) {
        UpdateButtons();
        bool want = g_pf.sac || g_pf.pol || g_bannerKernel;
        if (want != g_bannerShown) Layout();
        if (!g_runStarted && !g_busy) SetSummary(IdleSummary());
    }
}

// ---------------- summary / rows ----------------
static void SetSummary(const std::wstring& t) {
    g_summaryText = t;
    COLORREF c = C_TEXT;
    if (t.find(L"All layers PASS") != std::wstring::npos || t.find(L"Reverted") != std::wstring::npos) c = C_GREEN;
    else if (t.find(L"failed") != std::wstring::npos) c = C_RED;
    else if (t.find(L"Applying") != std::wstring::npos || t.find(L"Verifying") != std::wstring::npos || t.find(L"Reverting") != std::wstring::npos ||
             t.find(L"Installing") != std::wstring::npos || t.find(L"Removing") != std::wstring::npos) c = C_AMBER;
    else if (t.find(L"Ready") != std::wstring::npos) c = C_MUTED;
    g_summaryColor = c;
    SetCtlText(g_summary, t);
    InvalidateRect(g_summary, nullptr, TRUE);
}
static void SetRow(int idx, LStatus st, const std::wstring& preview) {
    if (idx < 0 || idx >= L_COUNT) return;
    g_rowSt[idx] = st; g_rowPv[idx] = preview;
    g_rowFlash[idx] = GetTickCount64() + 650;
    static const wchar_t* names[] = { L"pending", L"PASS", L"FAIL", L"N/A" };
    SetCtlText(g_rowBadge[idx], names[st]);
    SetCtlText(g_rowPrev[idx], preview);
    InvalidateRect(g_hwnd, &g_rcRow[idx], FALSE);
    InvalidateRect(g_rowBadge[idx], nullptr, TRUE);
    InvalidateRect(g_rowName[idx], nullptr, TRUE);
    InvalidateRect(g_rowPrev[idx], nullptr, TRUE);
}
static void ResetRowsPending() {
    for (int i = 0; i < L_COUNT; i++) {
        g_rowSt[i] = ST_PENDING; g_rowPv[i].clear(); g_rowFlash[i] = 0;
        SetCtlText(g_rowBadge[i], L"pending");
        SetCtlText(g_rowPrev[i], L"");
        InvalidateRect(g_hwnd, &g_rcRow[i], FALSE);
        InvalidateRect(g_rowBadge[i], nullptr, TRUE);
        InvalidateRect(g_rowPrev[i], nullptr, TRUE);
    }
}

// ---------------- worker plumbing ----------------
struct LayerMsg { int idx; LStatus st; std::wstring preview; };
struct DetailMsg { std::wstring line; bool clear; };
struct DoneMsg { int kind; int failed; bool kernelUnavailable; DWORD code = 0; };

struct GuiSink : UiSink {
    void OnLayer(int idx, LStatus st, const std::wstring& preview) override {
        static const wchar_t* names[] = { L"pending", L"PASS", L"FAIL", L"N/A" };
        DeskLog(std::wstring(L"LAYER   ") + kLayerNames[idx] + L" = " + names[st] + (preview.empty() ? L"" : L"  [" + preview + L"]"));
        auto* m = new LayerMsg{ idx, st, preview }; PostMessageW(g_hwnd, WM_APP_LAYER, 0, (LPARAM)m);
    }
    void OnDetail(const std::wstring& line, bool clear) override {
        if (!clear && !line.empty()) DeskLog(L"DETAIL  " + line);
        auto* m = new DetailMsg{ line, clear }; PostMessageW(g_hwnd, WM_APP_DETAIL, 0, (LPARAM)m);
    }
    void OnLog(const std::wstring& line) override {
        DeskLog(L"LOG     " + line);
        auto* s = new std::wstring(line); PostMessageW(g_hwnd, WM_APP_LOG, 0, (LPARAM)s);
    }
    void OnSummary(const std::wstring& text) override {
        DeskLog(L"SUMMARY " + text);
        auto* s = new std::wstring(text); PostMessageW(g_hwnd, WM_APP_SUMMARY, 0, (LPARAM)s);
    }
    void OnBanner(bool show) override { PostMessageW(g_hwnd, WM_APP_BANNER, show ? 1 : 0, 0); }
    void OnChecklist(const std::wstring& text) override {
        std::wstring cur;
        for (size_t i = 0; i <= text.size(); i++) {
            if (i == text.size() || text[i] == L'\n') { if (!cur.empty() && cur.back() == L'\r') cur.pop_back(); if (!cur.empty()) DeskLog(L"CHECK   " + cur); cur.clear(); }
            else cur.push_back(text[i]);
        }
        auto* s = new std::wstring(text); PostMessageW(g_hwnd, WM_APP_CHECK, 0, (LPARAM)s);
    }
};
static GuiSink g_sink;

static DWORD WINAPI ApplyThreadProc(LPVOID) {
    ApplyResult r = DoApply(&g_sink, false);
    PostMessageW(g_hwnd, WM_APP_BOOTSTATE, BootTaskInstalled() ? 1 : 0, 0);
    PostMessageW(g_hwnd, WM_APP_DONE, 1, (LPARAM)new DoneMsg{ 1, r.failed, r.kernelUnavailable, r.kernelUnavailable ? r.code : 0 });
    return 0;
}
static DWORD WINAPI VerifyThreadProc(LPVOID) {
    int f = DoVerify(&g_sink);
    PostMessageW(g_hwnd, WM_APP_DONE, 2, (LPARAM)new DoneMsg{ 2, f, false, 0 });
    return 0;
}
static DWORD WINAPI RevertThreadProc(LPVOID) {
    int f = DoRevert(&g_sink);
    PostMessageW(g_hwnd, WM_APP_BOOTSTATE, BootTaskInstalled() ? 1 : 0, 0);
    PostMessageW(g_hwnd, WM_APP_DONE, 3, (LPARAM)new DoneMsg{ 3, f, false, 0 });
    return 0;
}
static DWORD WINAPI RotateThreadProc(LPVOID) {
    RotateResult rr = DoRotateIdentity(&g_sink, true);
    PostMessageW(g_hwnd, WM_APP_BOOTSTATE, BootTaskInstalled() ? 1 : 0, 0);
    PostMessageW(g_hwnd, WM_APP_DONE, 5, (LPARAM)new DoneMsg{ 5, rr.failed, rr.kernelUnavailable, 0 });
    return 0;
}
static DWORD WINAPI BootThreadProc(LPVOID lp) {
    bool install = lp != nullptr;
    PostMessageW(g_hwnd, WM_APP_SUMMARY, 0, (LPARAM)new std::wstring(install ? L"Installing boot task\u2026" : L"Removing boot task\u2026"));
    bool ok = install ? InstallBootTask() : UninstallBootTask();
    std::wstring l = ok ? (install ? L"boot task installed" : L"boot task removed") : (install ? L"boot task install failed" : L"boot task removal failed");
    PostMessageW(g_hwnd, WM_APP_LOG, 0, (LPARAM)new std::wstring(l));
    PostMessageW(g_hwnd, WM_APP_BOOTSTATE, BootTaskInstalled() ? 1 : 0, 0);
    std::wstring s = install ? (ok ? L"Boot task installed" : L"Boot task install failed") : (ok ? L"Boot task removed" : L"Boot task removal failed");
    PostMessageW(g_hwnd, WM_APP_SUMMARY, 0, (LPARAM)new std::wstring(s));
    PostMessageW(g_hwnd, WM_APP_DONE, 4, (LPARAM)new DoneMsg{ 4, ok ? 0 : 1, false, 0 });
    return 0;
}
static void StartWorker(LPTHREAD_START_ROUTINE proc, LPVOID arg) {
    if (g_busy) return;
    g_busy = true; UpdateButtons();
    HANDLE t = CreateThread(nullptr, 0, proc, arg, 0, nullptr);
    if (t) CloseHandle(t); else { g_busy = false; UpdateButtons(); }
}

// ---------------- window procedure ----------------
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        { wchar_t ev[16] = L""; if (GetEnvironmentVariableW(L"SPUFME_NO_STEALTH", ev, 16) && ev[0] == L'1') g_noStealth = true; }
        typedef UINT (WINAPI* pGetDpiForWindow)(HWND);
        auto gdw = (pGetDpiForWindow)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow");
        if (gdw) { int d = (int)gdw(hwnd); if (d >= 72) g_dpi = d; }
        CreateBrushes(); CreateFonts(); CreateControls(hwnd); ApplyFonts();
        BOOL dark = TRUE; HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
        if (dwm) { typedef HRESULT(WINAPI* pDwm)(HWND, DWORD, LPCVOID, DWORD); auto fn = (pDwm)GetProcAddress(dwm, "DwmSetWindowAttribute"); if (fn) { if (FAILED(fn(hwnd, 20, &dark, sizeof(dark)))) fn(hwnd, 19, &dark, sizeof(dark)); } }
        for (int i = 0; i < L_COUNT; i++) { g_rowSt[i] = ST_PENDING; g_rowFlash[i] = 0; }
        SetWindowTextW(g_editDetails, L"Apply to see exactly what changed (before \u2192 after).");
        RefreshPreflight();
        SetSummary(IdleSummary());
        UpdateButtons();
        Layout();
        SetTimer(hwnd, 1, 80, nullptr);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(hwnd, &ps);
        RECT rc; GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, g_brBg);
        for (int i = 0; i < L_COUNT; i++) {
            RECT r = g_rcRow[i];
            if (r.right <= r.left || r.bottom <= r.top) continue;
            bool flash = g_rowFlash[i] > GetTickCount64();
            FillRect(dc, &r, flash ? g_brRowFlash : g_brRow);
            RECT sb{ r.left, r.top, r.left + S(3), r.bottom };
            COLORREF c = C_GREY;
            if (g_rowSt[i] == ST_PASS) c = C_GREEN; else if (g_rowSt[i] == ST_FAIL) c = C_RED; else if (g_rowSt[i] == ST_PENDING) c = C_AMBER;
            HBRUSH bb = CreateSolidBrush(c); FillRect(dc, &sb, bb); DeleteObject(bb);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wParam; HWND h = (HWND)lParam;
        if (h == g_editDetails || h == g_editLog) {
            SetBkMode(dc, OPAQUE); SetBkColor(dc, C_EDIT_BG); SetTextColor(dc, C_EDIT_FG); return (LRESULT)g_brEdit;
        }
        if (h == g_banner) { SetBkMode(dc, OPAQUE); SetBkColor(dc, C_BANNER_BG); SetTextColor(dc, C_BANNER_FG); return (LRESULT)g_brBanner; }
        if (h == g_panel) { SetBkMode(dc, OPAQUE); SetBkColor(dc, C_PANEL); SetTextColor(dc, C_TEXT); return (LRESULT)g_brPanel; }
        if (h == g_check) { SetBkMode(dc, OPAQUE); SetBkColor(dc, C_CHECK_BG); SetTextColor(dc, C_CHECK_FG); return (LRESULT)g_brCheck; }
        SetBkMode(dc, OPAQUE); SetBkColor(dc, C_BG);
        if (h == g_title) { SetTextColor(dc, C_TEXT); return (LRESULT)g_brBg; }
        if (h == g_sub) { SetTextColor(dc, C_MUTED); return (LRESULT)g_brBg; }
        if (h == g_summary) { SetTextColor(dc, g_summaryColor); return (LRESULT)g_brBg; }
        for (int i = 0; i < 4; i++) if (h == g_pill[i]) { SetTextColor(dc, g_pillSt[i] == 0 ? C_GREEN : C_RED); return (LRESULT)g_brBg; }
        for (int i = 0; i < L_COUNT; i++) {
            if (h == g_rowBadge[i]) { bool fl = g_rowFlash[i] > GetTickCount64(); SetBkColor(dc, fl ? C_ROW_FLASH : C_ROW); SetTextColor(dc, BadgeColor(g_rowSt[i])); return (LRESULT)(fl ? g_brRowFlash : g_brRow); }
            if (h == g_rowName[i]) { bool fl = g_rowFlash[i] > GetTickCount64(); SetBkColor(dc, fl ? C_ROW_FLASH : C_ROW); SetTextColor(dc, C_TEXT); return (LRESULT)(fl ? g_brRowFlash : g_brRow); }
            if (h == g_rowPrev[i]) { bool fl = g_rowFlash[i] > GetTickCount64(); SetBkColor(dc, fl ? C_ROW_FLASH : C_ROW); SetTextColor(dc, C_MUTED); return (LRESULT)(fl ? g_brRowFlash : g_brRow); }
        }
        SetTextColor(dc, C_TEXT); return (LRESULT)g_brBg;
    }
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT d = (LPDRAWITEMSTRUCT)lParam; if (!d) break;
        int id = (int)d->CtlID; HDC dc = d->hDC; RECT r = d->rcItem;
        wchar_t txt[128] = L""; GetWindowTextW(d->hwndItem, txt, 128);
        bool dis = (d->itemState & ODS_DISABLED) != 0, pr = (d->itemState & ODS_SELECTED) != 0;
        if (id == ID_DETAILS || id == ID_LOG) {
            FillRect(dc, &r, g_brBg);
            SetBkMode(dc, TRANSPARENT); SetTextColor(dc, dis ? C_GREY : C_LINK);
            HFONT old = (HFONT)SelectObject(dc, g_fBtnSmall);
            DrawTextW(dc, txt, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            SelectObject(dc, old);
            return TRUE;
        }
        if (id == ID_ACK) {
            FillRect(dc, &r, g_brPanel);
            int bx = r.left + S(12), bs = S(16), by = r.top + (r.bottom - r.top - bs) / 2;
            RECT box{ bx, by, bx + bs, by + bs };
            HBRUSH bb = CreateSolidBrush(g_ack ? C_GREEN : C_BTN); FillRect(dc, &box, bb); DeleteObject(bb);
            HBRUSH bd = CreateSolidBrush(g_ack ? C_GREEN : C_BTN_BORDER); FrameRect(dc, &box, bd); DeleteObject(bd);
            if (g_ack) {
                HPEN pen = CreatePen(PS_SOLID, S(2), C_BG); HPEN oldp = (HPEN)SelectObject(dc, pen);
                MoveToEx(dc, bx + S(3), by + S(8), nullptr); LineTo(dc, bx + S(7), by + S(12)); LineTo(dc, bx + S(13), by + S(4));
                SelectObject(dc, oldp); DeleteObject(pen);
            }
            RECT tr = r; tr.left = bx + bs + S(10);
            SetBkMode(dc, TRANSPARENT); SetTextColor(dc, g_ack ? C_GREEN : C_TEXT);
            HFONT old = (HFONT)SelectObject(dc, g_fBtn);
            DrawTextW(dc, txt, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            SelectObject(dc, old);
            return TRUE;
        }
        bool primary = (id == ID_APPLY);
        COLORREF bg = primary ? (dis ? C_ACCENT_DIS : (pr ? C_ACCENT_PR : C_ACCENT_HI)) : (dis ? C_BTN_PR : (pr ? C_BTN_PR : C_BTN));
        HBRUSH br = CreateSolidBrush(bg); FillRect(dc, &r, br); DeleteObject(br);
        if (!primary) { HBRUSH bd = CreateSolidBrush(C_BTN_BORDER); FrameRect(dc, &r, bd); DeleteObject(bd); }
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, primary ? (dis ? RGB(150, 165, 195) : RGB(255, 255, 255)) : (dis ? C_GREY : C_BTN_TEXT));
        HFONT old = (HFONT)SelectObject(dc, primary ? g_fBtnBig : g_fBtn);
        DrawTextW(dc, txt, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(dc, old);
        return TRUE;
    }
    case WM_COMMAND: {
        if (HIWORD(wParam) == BN_CLICKED) {
            int id = LOWORD(wParam);
            if (id == ID_ACK) { if (!g_busy) { g_ack = !g_ack; InvalidateRect(g_btnAck, nullptr, TRUE); UpdateButtons(); if (!g_runStarted) SetSummary(IdleSummary()); } }
            else if (id == ID_APPLY) { if (!g_busy && g_pf.Pass() && g_ack) { HideChecklist(); g_runStarted = true; ResetRowsPending(); g_bannerKernel = false; SetSummary(L"Applying spoof\u2026"); StartWorker(ApplyThreadProc, nullptr); } }
            else if (id == ID_VERIFY) { if (!g_busy) { HideChecklist(); StartWorker(VerifyThreadProc, nullptr); } }
            else if (id == ID_REVERT) { if (!g_busy) { HideChecklist(); StartWorker(RevertThreadProc, nullptr); } }
            else if (id == ID_NEWID) {
                if (!g_busy && g_pf.Pass() && g_ack) {
                    if (MessageBoxW(hwnd, L"Generate a new hardware identity?\r\n\r\nIf a spoof is active, the current values are restored first and the new identity is then applied. The previous identity cannot be recovered.", L"Spufme \u2014 rotate identity", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES) {
                        HideChecklist(); g_runStarted = true; ResetRowsPending(); g_bannerKernel = false;
                        SetSummary(L"Rotating identity\u2026");
                        StartWorker(RotateThreadProc, nullptr);
                    }
                }
            }
            else if (id == ID_BOOT) { if (!g_busy) StartWorker(BootThreadProc, g_bootInstalled ? nullptr : (LPVOID)1); }
            else if (id == ID_EXIT) { if (!g_busy) PostMessageW(hwnd, WM_CLOSE, 0, 0); }
            else if (id == ID_DETAILS) { g_detailsVis = !g_detailsVis; Layout(); }
            else if (id == ID_LOG) { g_logVis = !g_logVis; Layout(); }
        }
        return 0;
    }
    case WM_TIMER: {
        if (wParam == 2) { RemoveSpoofToast(); return 0; }
        if (wParam == 3) { KillTimer(hwnd, 3); RunStealthTeardown(); PostMessageW(hwnd, WM_CLOSE, 0, 0); return 0; }
        if (wParam == 1) {
            if (g_firstTick) { g_firstTick = false; g_bootInstalled = BootTaskInstalled(); PostMessageW(hwnd, WM_APP_BOOTSTATE, g_bootInstalled ? 1 : 0, 0); }
            g_pendTick++;
            static const wchar_t* kDots[4] = { L"pending", L"pending.", L"pending..", L"pending\u2026" };
            uint64_t now = GetTickCount64();
            for (int i = 0; i < L_COUNT; i++) {
                if (g_rowSt[i] == ST_PENDING) SetCtlText(g_rowBadge[i], kDots[(g_pendTick / 6) & 3]);
                if (g_rowFlash[i] && g_rowFlash[i] <= now) {
                    g_rowFlash[i] = 0;
                    InvalidateRect(hwnd, &g_rcRow[i], FALSE);
                    InvalidateRect(g_rowBadge[i], nullptr, TRUE);
                    InvalidateRect(g_rowName[i], nullptr, TRUE);
                    InvalidateRect(g_rowPrev[i], nullptr, TRUE);
                }
            }
            if ((g_pendTick % 24) == 0) RefreshPreflight();
        }
        return 0;
    }
    case WM_APP_LAYER: {
        LayerMsg* m = (LayerMsg*)lParam;
        if (m) { SetRow(m->idx, m->st, m->preview); delete m; }
        return 0;
    }
    case WM_APP_DETAIL: {
        DetailMsg* m = (DetailMsg*)lParam;
        if (m) { if (m->clear) ClearEdit(g_editDetails); else if (!m->line.empty()) AppendEdit(g_editDetails, m->line); delete m; }
        return 0;
    }
    case WM_APP_LOG: {
        std::wstring* s = (std::wstring*)lParam;
        if (s) { AppendEdit(g_editLog, *s); delete s; }
        return 0;
    }
    case WM_APP_SUMMARY: {
        std::wstring* s = (std::wstring*)lParam;
        if (s) { SetSummary(*s); delete s; }
        return 0;
    }
    case WM_APP_BANNER: {
        g_bannerKernel = wParam != 0;
        bool want = g_pf.sac || g_pf.pol || g_bannerKernel;
        if (want != g_bannerShown) Layout();
        return 0;
    }
    case WM_APP_BOOTSTATE: {
        g_bootInstalled = wParam != 0;
        SetCtlText(g_btnBoot, g_bootInstalled ? L"Uninstall Boot Task" : L"Install Boot Task");
        InvalidateRect(g_btnBoot, nullptr, TRUE);
        return 0;
    }
    case WM_APP_CHECK: {
        std::wstring* s = (std::wstring*)lParam;
        if (s) { g_checkText = *s; delete s; }
        g_checkVis = !g_checkText.empty();
        if (g_check) SetWindowTextW(g_check, g_checkText.c_str());
        bool fg = (GetForegroundWindow() == hwnd);
        Layout();
        if (g_checkVis && !fg) ShowSpoofToast();
        return 0;
    }
    case WM_APP_DONE: {
        DoneMsg* d = (DoneMsg*)lParam; int kind = 0, failed = 0; bool ku = false; DWORD code = 0;
        if (d) { kind = d->kind; failed = d->failed; ku = d->kernelUnavailable; code = d->code; delete d; }
        g_busy = false;
        if (kind == 1 || kind == 5) g_bannerKernel = ku;
        UpdateButtons();
        bool want = g_pf.sac || g_pf.pol || g_bannerKernel;
        if (want != g_bannerShown) Layout();
        RefreshPreflight();
        if (kind == 1 && ku && code) PostMessageW(hwnd, WM_APP_OFFER_REPAIR, (WPARAM)code, 0);
        if (kind == 1 && failed == 0 && !ku && !g_noStealth) {
            SetSummary(L"Stealth applied \u2014 closing Spufme\u2026");
            SetTimer(hwnd, 3, 2200, nullptr);
        }
        return 0;
    }
    case WM_APP_OFFER_REPAIR:
        OfferProtectionOverridesForDriverBlock((DWORD)wParam);
        return 0;
    case WM_DPICHANGED: {
        int d = HIWORD(wParam); if (d >= 72) g_dpi = d;
        CreateFonts(); ApplyFonts();
        RECT* pr = (RECT*)lParam;
        if (pr) SetWindowPos(hwnd, nullptr, pr->left, pr->top, pr->right - pr->left, pr->bottom - pr->top, SWP_NOZORDER | SWP_NOACTIVATE);
        Layout(); InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
    }
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)lParam;
        mm->ptMinTrackSize.x = S(920); mm->ptMinTrackSize.y = S(960);
        return 0;
    }
    case WM_CLOSE:
        if (g_busy) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        RemoveSpoofToast();
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------- headless boot mode ----------------
static int RunHeadless() {
    HeadlessSink hs;
    hs.Out(L"spufme boot run");
    ApplyResult r = DoApply(&hs, true);
    return r.failed == 0 ? 0 : 2;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool boot = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--boot") == 0;
    bool restoreOnce = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--restore-once") == 0;
    bool sysJob = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--sysjob") == 0;
    bool gpuInfo = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--gpuinfo") == 0;
    bool gpuCount = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--gpucount") == 0;
    bool physTest = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--phystest") == 0;
    bool hookTest = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--hooktest") == 0;
    bool kCheck = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--kcheck") == 0;
    bool sivProbe = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--sivprobe") == 0;
    bool drvTest = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--drvtest") == 0;
    bool auditCli = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--audit") == 0;
    bool cleanupCli = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--cleanup") == 0;
    bool precleanCli = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--preclean") == 0;
    bool stealthCli = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--stealth") == 0;
    bool macProbeCli = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--macprobe") == 0;
    bool rotate = argc >= 2 && argv[1] && _wcsicmp(argv[1], L"--rotate") == 0;
    bool rotateApply = rotate && argc >= 3 && argv[2] && _wcsicmp(argv[2], L"--apply") == 0;
    bool tpmHide = argc >= 3 && argv[1] && _wcsicmp(argv[1], L"--tpm-hide") == 0;
    bool tpmOn = tpmHide && argv[2] && _wcsicmp(argv[2], L"on") == 0;
    std::wstring drvPath = (drvTest && argc >= 3 && argv[2]) ? argv[2] : L"";
    std::wstring drvDev = (drvTest && argc >= 4 && argv[3]) ? argv[3] : L"";
    if (argv) LocalFree(argv);
    ParseSkipEnv();
    if (tpmHide) {
        HeadlessSink hs; Prof pr; bool created = false;
        if (!EnsureProfile(pr, created)) { hs.Out(L"profile unavailable"); return 1; }
        pr.optHideTpm = tpmOn;
        if (!tpmOn && pr.origTpmPresent && pr.origTpmStart != 0) {
            DWORD cur = 0; if (RegGetDword(kRegTpm, L"Start", cur) && cur != pr.origTpmStart) RegSetDword(kRegTpm, L"Start", pr.origTpmStart);
        }
        bool ok = SaveProfile(pr);
        hs.Out(std::wstring(L"tpm hide ") + (tpmOn ? L"enabled" : L"disabled") + (ok ? L"" : L" (save failed)"));
        return ok ? 0 : 2;
    }
    if (precleanCli) {
        CleanupResult r = RunPreSpoofTraceCleanup();
        std::wstring o = L"spufme pre-spoof cleanup\r\n";
        for (auto& l : r.lines) o += L"  " + l + L"\r\n";
        o += L"PRECLEAN cleaned=" + std::to_wstring(r.cleaned) + L" absent=" + std::to_wstring(r.absent) + L" skipped=" + std::to_wstring(r.skipped) + L"\r\n";
        std::string s = W2U(o); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
        if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
        return 0;
    }
    if (cleanupCli) {
        CleanupResult r = RunPostSpoofCleanup(false);
        std::wstring o = L"spufme cleanup\r\n";
        for (auto& l : r.lines) o += L"  " + l + L"\r\n";
        o += r.SummaryLine() + L"\r\n";
        std::string s = W2U(o); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
        if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
        return 0;
    }
    if (macProbeCli) {
        std::wstring o = L"spufme macprobe (read-only)\r\n";
        std::vector<MacAdapter> mas = EnumMacAdapters();
        if (mas.empty()) o += L"no physical adapter found (virtual/cloud adapters are filtered out)\r\n";
        KernelCompat kc = CheckKernelCompat(); KernelLayer kl; bool up = kc.ok && kl.Load();
        bool baseOk = up && kl.ResolveBase(kc.prof);
        if (!mas.empty()) {
            if (up) o += std::wstring(L"kernel layer ok base=") + (baseOk ? L"resolved" : L"unresolved") + L"\r\n";
            else o += L"kernel layer unavailable code=" + std::to_wstring(kc.ok ? kl.lastCode : 0xE100) + L"\r\n";
        }
        for (auto& a : mas) {
            uint8_t c2[6] = {}, p2[6] = {};
            bool cOk = NdisQueryMacOid(a.guid, 0x01010102u, c2), pOk = NdisQueryMacOid(a.guid, 0x01010101u, p2);
            o += L"adapter: " + a.desc + L"\r\n  guid=" + a.guid + L"\r\n";
            o += L"  cur(getadapters)=" + MacToW(a.cur) + L" | OID current=" + (cOk ? MacToW(c2) : std::wstring(L"(query failed)")) +
                 L" | OID permanent=" + (pOk ? MacToW(p2) : std::wstring(L"(query failed)")) + L"\r\n";
            if (baseOk) {
                uint8_t orig[6]; memcpy(orig, a.cur, 6); std::wstring why;
                std::vector<uint64_t> hits = kl.ScanMacHits(orig, 4096, why);
                o += L"  RAM 6-byte matches=" + std::to_wstring(hits.size()) + (why.empty() ? L"" : L" why=" + why);
                if (!hits.empty()) { wchar_t hb[64]; swprintf(hb, 64, L" first=0x%llX", (unsigned long long)hits[0]); o += hb; }
                o += L"\r\n";
            } else o += L"  RAM scan skipped (kernel layer/base unavailable)\r\n";
        }
        if (up) kl.Unload();
        std::string s = W2U(o); HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
        if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
        return 0;
    }
    if (stealthCli) {
        HeadlessSink hs;
        ApplyResult r = DoApply(&hs, false, false);
        StealthResult sr = RunStealthTeardown();
        hs.Out(L"STEALTH applied_failed=" + std::to_wstring(r.failed) + L" removed=" + std::to_wstring(sr.removed));
        for (auto& l : sr.lines) hs.Out(L"STEALTH " + l);
        hs.Out(std::wstring(L"STEALTH profile_kept=") + (GetFileAttributesW(kProfPath) != INVALID_FILE_ATTRIBUTES ? L"1" : L"0"));
        return r.failed == 0 ? 0 : 2;
    }
    if (auditCli) return RunAuditCli();
    if (drvTest) return RunDrvTestCli(drvPath, drvDev);
    if (sivProbe) return RunSivProbeCli();
    if (gpuCount) return RunGpuCountCli();
    if (gpuInfo) return RunGpuInfoCli();
    if (physTest) return RunPhysTestCli();
    if (hookTest) {
        std::string s = "HOOKTEST disabled (physical-only kernel layer)\r\n";
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD wr = 0;
        if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, s.data(), (DWORD)s.size(), &wr, nullptr);
        return 0;
    }
    if (kCheck) return RunKCheckCli();
    if (boot) return RunHeadless();
    if (rotate) {
        HeadlessSink hs; hs.Out(L"spufme rotate identity");
        RotateResult rr = DoRotateIdentity(&hs, rotateApply, false);
        return rr.failed == 0 ? 0 : 2;
    }
    if (restoreOnce) return RunRestoreOnce();
    if (sysJob) return RunSysJobHelper();
    MigrateLegacyInstall();
    if (AutoPrepareProtections()) return 0;
    g_inst = hInst;
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL(WINAPI* pSetCtx)(HANDLE);
    auto setCtx = (pSetCtx)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    if (setCtx) setCtx((HANDLE)-4);
    typedef UINT(WINAPI* pGetDpiForSystem)(void);
    auto gds = (pGetDpiForSystem)GetProcAddress(u32, "GetDpiForSystem");
    g_dpi = gds ? (int)gds() : 96; if (g_dpi < 72) g_dpi = 96;
    WNDCLASSEXW wc{}; wc.cbSize = sizeof(wc); wc.style = CS_HREDRAW | CS_VREDRAW; wc.lpfnWndProc = WndProc; wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW); wc.hbrBackground = nullptr; wc.lpszClassName = L"SpufmeWnd";
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION); wc.hIconSm = wc.hIcon;
    if (!RegisterClassExW(&wc)) return 1;
    g_hwnd = CreateWindowExW(0, L"SpufmeWnd", L"Spufme", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                             MulDiv(1000, g_dpi, 96), MulDiv(1080, g_dpi, 96), nullptr, nullptr, hInst, nullptr);
    if (!g_hwnd) return 1;
    ShowWindow(g_hwnd, nCmdShow); UpdateWindow(g_hwnd);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}
