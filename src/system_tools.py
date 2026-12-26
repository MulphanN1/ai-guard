"""Системные утилиты Windows: поиск программ, ярлыки, автозапуск, хоткей Ctrl+Alt+K, DWM dark titlebar."""
from __future__ import annotations

import ctypes
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import threading
import webbrowser
import winreg
from ctypes import wintypes as wt
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from config_manager import CRASH_LOG_PATH
import elevation

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
_PROCESS_QUERY_INFORMATION = 0x0400
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_ASSIGN_PRIMARY = 0x0001
_TOKEN_DUPLICATE = 0x0002
_TOKEN_QUERY = 0x0008
_MAXIMUM_ALLOWED = 0x02000000
_SECURITY_IMPERSONATION = 2
_TOKEN_PRIMARY = 1
_TOKEN_ELEVATION_CLASS = 20
_STARTF_USESHOWWINDOW = 0x00000001
_SW_SHOWNORMAL = 1


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD),
        ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD),
        ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


def _is_token_elevated(advapi32, token_handle: int) -> Optional[bool]:
    val = wt.DWORD(0)
    ret_len = wt.DWORD(0)
    ok = advapi32.GetTokenInformation(
        wt.HANDLE(token_handle),
        _TOKEN_ELEVATION_CLASS,
        ctypes.byref(val),
        ctypes.sizeof(val),
        ctypes.byref(ret_len),
    )
    if not ok:
        return None
    return bool(val.value)


def _launch_via_shell_token(argv: List[str], cwd: Optional[str] = None) -> bool:
    """Запускает процесс от обычного (Medium IL) токена explorer.exe через CreateProcessWithTokenW."""
    if sys.platform != "win32" or not argv:
        return False

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    user32.GetShellWindow.restype = wt.HWND
    user32.GetShellWindow.argtypes = []
    user32.GetWindowThreadProcessId.restype = wt.DWORD
    user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]

    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.CloseHandle.restype = wt.BOOL
    kernel32.CloseHandle.argtypes = [wt.HANDLE]

    advapi32.OpenProcessToken.restype = wt.BOOL
    advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    advapi32.GetTokenInformation.restype = wt.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
    ]
    advapi32.DuplicateTokenEx.restype = wt.BOOL
    advapi32.DuplicateTokenEx.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(wt.HANDLE),
    ]
    advapi32.CreateProcessWithTokenW.restype = wt.BOOL
    advapi32.CreateProcessWithTokenW.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.LPCWSTR,
        wt.LPWSTR,
        wt.DWORD,
        ctypes.c_void_p,
        wt.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]

    hwnd = user32.GetShellWindow()
    if not hwnd:
        return False
    shell_pid = wt.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(shell_pid))
    if not shell_pid.value:
        return False

    h_proc = None
    h_tok = None
    h_primary = None
    pi = _PROCESS_INFORMATION()
    try:
        h_proc = kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION, False, shell_pid.value)
        if not h_proc:
            h_proc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, shell_pid.value)
        if not h_proc:
            return False

        tok_tmp = wt.HANDLE()
        if not advapi32.OpenProcessToken(h_proc, _TOKEN_DUPLICATE | _TOKEN_QUERY | _TOKEN_ASSIGN_PRIMARY, ctypes.byref(tok_tmp)):
            if not advapi32.OpenProcessToken(h_proc, _TOKEN_DUPLICATE | _TOKEN_QUERY, ctypes.byref(tok_tmp)):
                return False
        h_tok = tok_tmp

        if _is_token_elevated(advapi32, h_tok.value) is True:
            return False

        primary_tmp = wt.HANDLE()
        if not advapi32.DuplicateTokenEx(
            h_tok,
            _MAXIMUM_ALLOWED,
            None,
            _SECURITY_IMPERSONATION,
            _TOKEN_PRIMARY,
            ctypes.byref(primary_tmp),
        ):
            return False
        h_primary = primary_tmp

        exe_cand = argv[0]
        app_name = exe_cand if os.path.isfile(exe_cand) else None
        work_dir = cwd or (os.path.dirname(os.path.abspath(exe_cand)) if app_name else None)
        cmd_buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(_STARTUPINFOW)
        si.lpDesktop = "winsta0\\default"
        si.dwFlags = _STARTF_USESHOWWINDOW
        si.wShowWindow = _SW_SHOWNORMAL

        ok = advapi32.CreateProcessWithTokenW(
            h_primary,
            0,
            app_name,
            cmd_buf,
            CREATE_NEW_PROCESS_GROUP,
            None,
            work_dir,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        return bool(ok)
    except Exception:
        return False
    finally:
        for h in (pi.hThread, pi.hProcess, h_primary, h_tok, h_proc):
            if h:
                try:
                    kernel32.CloseHandle(h)
                except Exception:
                    pass


def _launch_via_explorer_com(target: str, args_str: str = "", cwd: str = "") -> bool:
    """Fallback без seclogon: вызывает ShellExecute внутри процесса explorer.exe (Medium IL, вне Job)."""
    if sys.platform != "win32" or not target:
        return False
    env = dict(os.environ)
    env["AIG_SH_TGT"] = target
    env["AIG_SH_ARG"] = args_str
    env["AIG_SH_DIR"] = cwd
    ps_cmd = (
        "$sh = New-Object -ComObject Shell.Application; "
        "$sw = $sh.Windows(); "
        "$hwnd = 0; "
        "$desk = $sw.FindWindowSW(0, $null, 8, [ref]$hwnd, 1); "
        "if (-not $desk) { exit 2 }; "
        "$desk.Document.Application.ShellExecute($env:AIG_SH_TGT, $env:AIG_SH_ARG, $env:AIG_SH_DIR, 'open', 1)"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_cmd],
            env=env,
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=10,
        )
        return res.returncode == 0
    except Exception:
        return False


def launch_unelevated(argv: List[str], cwd: Optional[str] = None) -> str:
    """Запускает приложение без прав администратора, чтобы не ломать UIPI/хоткеи и не тащить в Job задачи."""
    if not argv:
        raise ValueError("Empty command argv")
    if sys.platform != "win32" or not elevation.is_admin():
        subprocess.Popen(argv, cwd=cwd, close_fds=True)
        return "direct"

    if _launch_via_shell_token(argv, cwd=cwd):
        return "token"

    args_str = subprocess.list2cmdline(argv[1:]) if len(argv) > 1 else ""
    work_dir = cwd or (os.path.dirname(os.path.abspath(argv[0])) if os.path.isfile(argv[0]) else "")
    if _launch_via_explorer_com(argv[0], args_str=args_str, cwd=work_dir):
        return "shell_com"

    subprocess.Popen(argv, cwd=cwd, close_fds=True)
    return "fallback_elevated"


def open_url_unelevated(url: str) -> str:
    """Открывает URL в браузере по умолчанию без наследования прав администратора."""
    if sys.platform == "win32" and elevation.is_admin():
        if _launch_via_explorer_com(url):
            return "shell_com"
    webbrowser.open(url)
    return "direct"

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_NOREPEAT = 0x4000
WM_HOTKEY = 0x0312
WM_QUIT = 0x0012
VK_K = 0x4B
HOTKEY_ID = 0xC1A5

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19
DWMWA_CAPTION_COLOR = 35
DWMWA_BORDER_COLOR = 34

CSIDL_DESKTOPDIRECTORY = 16
CSIDL_PROGRAMS = 2

WEBVIEW2_DOWNLOAD_URL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"


def get_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_resource_path(rel_path: str) -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        p = os.path.join(getattr(sys, "_MEIPASS"), rel_path)
        if os.path.exists(p):
            return p
    return os.path.join(get_base_dir(), rel_path)


def get_special_folder(csidl: int, fallback: str) -> str:
    try:
        buf = ctypes.create_unicode_buffer(wt.MAX_PATH)
        if ctypes.windll.shell32.SHGetFolderPathW(0, csidl, 0, 0, buf) == 0 and buf.value:
            return buf.value
    except Exception:
        pass
    return fallback


def get_desktop_dir() -> str:
    return get_special_folder(CSIDL_DESKTOPDIRECTORY, os.path.join(os.path.expanduser("~"), "Desktop"))


def get_programs_dir() -> str:
    return get_special_folder(
        CSIDL_PROGRAMS,
        os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs"),
    )


def enable_dark_titlebar(hwnd: int) -> None:
    if not hwnd:
        return
    try:
        dwmapi = ctypes.windll.dwmapi
        hwnd_w = wt.HWND(int(hwnd))
        dark = ctypes.c_int(1)
        rc = dwmapi.DwmSetWindowAttribute(
            hwnd_w, DWMWA_USE_IMMERSIVE_DARK_MODE, ctypes.byref(dark), ctypes.sizeof(dark)
        )
        if rc != 0:
            dwmapi.DwmSetWindowAttribute(
                hwnd_w, DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, ctypes.byref(dark), ctypes.sizeof(dark)
            )
        # COLORREF = 0x00BBGGRR -> #121317 = 0x171312 = 1512210
        caption = ctypes.c_int(0x00171312)
        border = ctypes.c_int(0x0034302F)
        dwmapi.DwmSetWindowAttribute(hwnd_w, DWMWA_CAPTION_COLOR, ctypes.byref(caption), ctypes.sizeof(caption))
        dwmapi.DwmSetWindowAttribute(hwnd_w, DWMWA_BORDER_COLOR, ctypes.byref(border), ctypes.sizeof(border))
        ctypes.windll.user32.SetWindowPos(hwnd_w, 0, 0, 0, 0, 0, 0x0002 | 0x0001 | 0x0004 | 0x0020)
    except Exception:
        pass


def clear_webview_cache_if_ui_changed(webview_data_dir: str, ui_dir: str, app_version: str) -> None:
    try:
        parts = [f"v={app_version}"]
        for fn in ("index.html", "styles.css", "app.js"):
            fp = os.path.join(ui_dir, fn)
            if os.path.exists(fp):
                st = os.stat(fp)
                parts.append(f"{fn}:{st.st_size}:{int(st.st_mtime)}")
        sig = "|".join(parts)

        sig_file = os.path.join(webview_data_dir, ".ui_cache_sig")
        old_sig = ""
        if os.path.exists(sig_file):
            with open(sig_file, "r", encoding="utf-8", errors="replace") as f:
                old_sig = f.read().strip()

        if old_sig != sig:
            for sub in (
                os.path.join(webview_data_dir, "EBWebView", "Default", "Cache"),
                os.path.join(webview_data_dir, "EBWebView", "Default", "Code Cache"),
            ):
                if os.path.isdir(sub):
                    shutil.rmtree(sub, ignore_errors=True)
            os.makedirs(webview_data_dir, exist_ok=True)
            with open(sig_file, "w", encoding="utf-8") as f:
                f.write(sig)
    except Exception:
        pass


def force_foreground_window(hwnd: int) -> None:
    if not hwnd:
        return
    try:
        u32 = ctypes.windll.user32
        h = wt.HWND(int(hwnd))
        if u32.IsIconic(h):
            u32.ShowWindow(h, 9)  # SW_RESTORE
        else:
            u32.ShowWindow(h, 5)  # SW_SHOW
        u32.SetWindowPos(h, wt.HWND(-1), 0, 0, 0, 0, 0x0002 | 0x0001 | 0x0040)
        u32.SetWindowPos(h, wt.HWND(-2), 0, 0, 0, 0, 0x0002 | 0x0001 | 0x0040)
        u32.SetForegroundWindow(h)
    except Exception:
        pass


def write_crash_log(text: str) -> None:
    try:
        os.makedirs(os.path.dirname(CRASH_LOG_PATH), exist_ok=True)
        old = ""
        if os.path.exists(CRASH_LOG_PATH):
            with open(CRASH_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
                old = f.read()[-24000:]
        ts = datetime.now().isoformat(timespec="seconds")
        with open(CRASH_LOG_PATH, "w", encoding="utf-8") as f:
            f.write(old + f"\n=== {ts} ===\n{text.rstrip()}\n")
    except Exception:
        pass


def check_webview2_runtime() -> Dict[str, Any]:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full") as k:
            rel, _ = winreg.QueryValueEx(k, "Release")
            if int(rel) < 394802:
                return {"ok": False, "reason": "Требуется .NET Framework 4.6.2 или выше."}
    except Exception:
        pass

    guids = (
        "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "{2CD8A007-E189-409D-A2C8-9AF4EF3C72AA}",
        "{0D50BFEC-CD6A-4F9A-964C-C7416E3ACB10}",
        "{65C35B14-6C1D-4122-AC46-7148CC9D6497}",
    )
    is_x86 = platform.machine().lower() == "x86"
    roots = [
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\\"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\\"),
    ]
    if not is_x86:
        roots.append((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\\"))

    for hive, base in roots:
        for g in guids:
            try:
                with winreg.OpenKey(hive, base.rstrip("\\") + "\\" + g) as k:
                    pv, _ = winreg.QueryValueEx(k, "pv")
                    pv_s = str(pv).strip()
                    if pv_s and pv_s != "0.0.0.0":
                        return {"ok": True, "version": pv_s}
            except Exception:
                continue

    return {"ok": False, "reason": "На этом ПК не установлен компонент Microsoft Edge WebView2 Runtime."}


class GlobalHotkeyListener:
    def __init__(self, callback: Callable[[], None]) -> None:
        self._callback = callback
        self._thread: Optional[threading.Thread] = None
        self._thread_id: int = 0
        self._registered = False
        self._ready_evt = threading.Event()
        self._lock = threading.Lock()

    @property
    def is_registered(self) -> bool:
        return self._registered

    def start(self) -> bool:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return self._registered
            self._ready_evt.clear()
            self._thread = threading.Thread(target=self._run, daemon=True, name="HotkeyThread")
            self._thread.start()
        self._ready_evt.wait(timeout=2.0)
        return self._registered

    def _run(self) -> None:
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        self._thread_id = int(k32.GetCurrentThreadId())
        self._registered = bool(u32.RegisterHotKey(0, HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_K))
        self._ready_evt.set()
        if not self._registered:
            return
        try:
            msg = wt.MSG()
            while u32.GetMessageW(ctypes.byref(msg), 0, 0, 0) != 0:
                if msg.message == WM_HOTKEY and msg.wParam == HOTKEY_ID:
                    threading.Thread(target=self._callback, daemon=True).start()
                u32.TranslateMessage(ctypes.byref(msg))
                u32.DispatchMessageW(ctypes.byref(msg))
        finally:
            try:
                u32.UnregisterHotKey(0, HOTKEY_ID)
            except Exception:
                pass
            self._registered = False

    def stop(self) -> None:
        with self._lock:
            tid = self._thread_id
            th = self._thread
        if tid:
            try:
                ctypes.windll.user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)
            except Exception:
                pass
        if th and th.is_alive():
            th.join(timeout=1.5)


def find_chrome_exe() -> str:
    candidates = [
        os.path.join(os.environ.get("ProgramFiles", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", ""), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return shutil.which("chrome") or ""


def find_claude_desktop_exe() -> str:
    la = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        os.path.join(la, "AnthropicClaude", "claude.exe"),
        os.path.join(la, "Programs", "claude-desktop", "Claude.exe"),
        os.path.join(la, "Programs", "Claude", "Claude.exe"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return ""


def find_antigravity_exe() -> str:
    la = os.environ.get("LOCALAPPDATA", "")
    pf = os.environ.get("ProgramFiles", "")
    candidates = [
        os.path.join(la, "Programs", "antigravity", "Antigravity.exe"),
        os.path.join(la, "Programs", "Antigravity", "Antigravity.exe"),
        os.path.join(pf, "Antigravity", "Antigravity.exe"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return shutil.which("Antigravity") or ""


def find_antigravity_language_server_exe() -> str:
    la = os.environ.get("LOCALAPPDATA", "")
    pf = os.environ.get("ProgramFiles", "")
    candidates = [
        os.path.join(la, "Programs", "antigravity", "resources", "bin", "language_server.exe"),
        os.path.join(la, "Programs", "antigravity", "resources", "bin", "language_server_windows_x64.exe"),
        os.path.join(pf, "Antigravity", "resources", "bin", "language_server.exe"),
        os.path.join(pf, "Antigravity", "resources", "bin", "language_server_windows_x64.exe"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return ""


def find_agy_cli_exe() -> str:
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, ".gemini", "bin", "agy.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "agy", "agy.exe"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return shutil.which("agy") or ""


def find_vpn_client() -> Dict[str, str]:
    pf = os.environ.get("ProgramFiles", "")
    pf86 = os.environ.get("ProgramFiles(x86)", "")
    la = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        ("Happ VPN", os.path.join(pf, "FlyFrogLLC", "Happ", "Happ.exe")),
        ("Happ VPN", os.path.join(la, "Programs", "Happ", "Happ.exe")),
        ("Hiddify", os.path.join(pf, "Hiddify", "Hiddify.exe")),
        ("Hiddify", os.path.join(la, "Programs", "Hiddify", "Hiddify.exe")),
        ("AmneziaVPN", os.path.join(pf, "AmneziaVPN", "AmneziaVPN.exe")),
        ("AmneziaWG", os.path.join(pf, "AmneziaWG", "amneziawg.exe")),
        ("Clash Verge", os.path.join(pf, "Clash Verge", "clash-verge.exe")),
        ("Clash Verge", os.path.join(la, "Programs", "Clash Verge", "clash-verge.exe")),
        ("FlClash", os.path.join(pf, "FlClash", "FlClash.exe")),
        ("WireGuard", os.path.join(pf, "WireGuard", "wireguard.exe")),
        ("Outline VPN", os.path.join(pf86, "Outline", "Outline.exe")),
        ("Outline VPN", os.path.join(pf, "Outline", "Outline.exe")),
        ("Cloudflare WARP", os.path.join(pf, "Cloudflare", "Cloudflare WARP", "Cloudflare WARP.exe")),
        ("Proton VPN", os.path.join(pf, "Proton", "VPN", "ProtonVPN.Launcher.exe")),
        ("AdGuard VPN", os.path.join(pf, "AdGuardVpn", "AdguardVpn.exe")),
        ("Mullvad VPN", os.path.join(pf, "Mullvad VPN", "Mullvad VPN.exe")),
        ("Windscribe", os.path.join(pf, "Windscribe", "Windscribe.exe")),
        ("Tailscale", os.path.join(pf, "Tailscale", "tailscale-ipn.exe")),
        ("Karing", os.path.join(pf, "Karing", "karing.exe")),
        ("v2rayN", os.path.join(pf, "v2rayN", "v2rayN.exe")),
        ("NekoBox", os.path.join(pf, "nekoray", "nekobox.exe")),
        ("OpenVPN GUI", os.path.join(pf, "OpenVPN", "bin", "openvpn-gui.exe")),
    ]
    for name, path in candidates:
        if path and os.path.isfile(path):
            return {"name": name, "path": path}
    return {}


def find_happ_exe() -> str:
    vc = find_vpn_client()
    return vc["path"] if vc.get("name") == "Happ VPN" else ""


def list_chrome_profiles() -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    ls = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data", "Local State")
    if os.path.isfile(ls):
        try:
            with open(ls, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            cache = ((data.get("profile") or {}).get("info_cache")) or {}
            for pid, info in cache.items():
                name = (info or {}).get("name") or pid
                label = f"{name} ({pid})" if name != pid else pid
                out.append({"id": pid, "label": label})
        except Exception:
            pass
    if not out:
        out.append({"id": "Default", "label": "Default"})
    return out


def detect_installed_apps() -> Dict[str, Any]:
    vc = find_vpn_client()
    return {
        "chrome_path": find_chrome_exe(),
        "claude_desktop_path": find_claude_desktop_exe(),
        "antigravity_path": find_antigravity_exe(),
        "language_server_path": find_antigravity_language_server_exe(),
        "agy_cli_path": find_agy_cli_exe(),
        "vpn_client": vc,
        "happ_path": vc.get("path", "") if vc.get("name") == "Happ VPN" else "",
        "chrome_profiles": list_chrome_profiles(),
        "is_frozen": bool(getattr(sys, "frozen", False)),
        "app_dir": get_base_dir(),
    }


def launch_google_target(cfg: Dict[str, Any]) -> Dict[str, Any]:
    target = cfg.get("google_launch_target") or "antigravity_2"
    try:
        if target in ("antigravity_2", "antigravity_ide", "antigravity"):
            label = "Google Antigravity IDE" if target == "antigravity_ide" else "Google Antigravity 2.0"
            exe = find_antigravity_exe()
            if not exe:
                return {"ok": False, "message": f"{label} не найден на этом ПК. Выбери Gemini в Chrome в Настройках."}
            launch_unelevated([exe])
            return {"ok": True, "message": f"Запущен {label}"}

        url = "https://aistudio.google.com" if target == "aistudio_chrome" else "https://gemini.google.com"
        chrome = find_chrome_exe()
        prof = cfg.get("google_chrome_profile") or cfg.get("chrome_profile") or "Default"
        if chrome:
            launch_unelevated([chrome, f"--profile-directory={prof}", url])
            return {"ok": True, "message": f"Открыт {url} в Chrome (профиль {prof})"}
        open_url_unelevated(url)
        return {"ok": True, "message": f"Открыт {url} в браузере по умолчанию"}
    except Exception as e:
        return {"ok": False, "message": f"Ошибка запуска Google/Antigravity: {e}"}


def launch_claude(cfg: Dict[str, Any]) -> Dict[str, Any]:
    target = cfg.get("launch_target") or "chrome"
    url = (cfg.get("launch_url") or "https://claude.ai").strip()
    if not url.startswith(("http://", "https://")):
        url = "https://claude.ai"
    try:
        if target == "claude_desktop":
            exe = find_claude_desktop_exe()
            if not exe:
                return {"ok": False, "message": "Claude Desktop не установлен на этом ПК. Выбери Chrome в Настройках."}
            launch_unelevated([exe])
            return {"ok": True, "message": "Запущен Claude Desktop"}

        if target == "custom":
            cmd_str = (cfg.get("custom_launch_cmd") or "").strip()
            if not cmd_str:
                return {"ok": False, "message": "Не указана команда запуска в Настройках."}
            # Безопасный запуск без shell=True
            parts = shlex.split(cmd_str, posix=False)
            if not parts:
                return {"ok": False, "message": "Некорректная команда запуска."}
            launch_unelevated([p.strip('"') for p in parts])
            return {"ok": True, "message": "Выполнена команда запуска"}

        chrome = find_chrome_exe()
        prof = cfg.get("chrome_profile") or "Default"
        if chrome:
            launch_unelevated([chrome, f"--profile-directory={prof}", url])
            return {"ok": True, "message": f"Открыт {url} в Chrome (профиль {prof})"}
        open_url_unelevated(url)
        return {"ok": True, "message": f"Открыт {url} в браузере по умолчанию"}
    except Exception as e:
        return {"ok": False, "message": f"Ошибка запуска: {e}"}


def launch_vpn_client() -> Dict[str, Any]:
    vc = find_vpn_client()
    if not vc or not vc.get("path"):
        return {"ok": False, "message": "Установленный VPN-клиент не найден автоматически. Запусти VPN вручную."}
    try:
        subprocess.Popen([vc["path"]], close_fds=True)
        return {"ok": True, "message": f"Запущен {vc['name']}"}
    except Exception as e:
        return {"ok": False, "message": f"Не удалось запустить {vc['name']}: {e}"}


def launch_happ() -> Dict[str, Any]:
    return launch_vpn_client()


def open_external_url(url: str) -> Dict[str, Any]:
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        return {"ok": False, "message": "Недопустимый URL"}
    try:
        open_url_unelevated(url)
        return {"ok": True, "message": f"Открыт {url}"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def open_app_folder() -> Dict[str, Any]:
    try:
        os.startfile(get_base_dir())
        return {"ok": True, "message": "Открыта папка программы"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def _expected_autostart_cmd() -> str:
    if getattr(sys, "frozen", False):
        return f'"{os.path.abspath(sys.executable)}" --tray'
    py = os.path.abspath(sys.executable).replace("python.exe", "pythonw.exe")
    main_py = os.path.join(get_base_dir(), "src", "main.py")
    return f'"{py}" "{main_py}" --tray'


def get_autostart_info() -> Dict[str, Any]:
    st = elevation.get_admin_task_status()
    if st.get("installed") and st.get("autostart_task_enabled"):
        return {
            "enabled": True,
            "value": "Task:AIGuard_Tray",
            "stale": not bool(st.get("target_matches")),
            "mode": "task_admin",
        }
    expected = _expected_autostart_cmd().lower()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            for name in ("AIGuard", "ClaudeGuard"):
                try:
                    val, _ = winreg.QueryValueEx(k, name)
                    s = str(val).strip()
                    if s:
                        return {
                            "enabled": True,
                            "value": s,
                            "stale": (name != "AIGuard") or (s.lower() != expected),
                            "mode": "registry",
                        }
                except FileNotFoundError:
                    continue
    except Exception:
        pass
    return {"enabled": False, "value": "", "stale": False, "mode": "none"}


def get_autostart() -> bool:
    return bool(get_autostart_info().get("enabled"))


def _clear_registry_autostart() -> None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        ) as k:
            for name in ("ClaudeGuard", "AIGuard"):
                try:
                    winreg.DeleteValue(k, name)
                except FileNotFoundError:
                    pass
    except Exception:
        pass


def set_autostart(enabled: bool) -> Dict[str, Any]:
    want = bool(enabled)
    st = elevation.get_admin_task_status()
    # Если установлены задачи Планировщика — автозапуск идёт через AIGuard_Tray (с правами админа и без UAC!)
    if st.get("installed"):
        _clear_registry_autostart()
        res = elevation.install_admin_tasks(enable_autostart=want)
        if res.get("ok"):
            return {
                "ok": True,
                "message": "Автозапуск в трей с правами админа (без UAC) включён" if want else "Автозапуск отключён",
            }
        return {"ok": False, "message": res.get("message", "Ошибка настройки задачи автозапуска")}

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        ) as k:
            try:
                winreg.DeleteValue(k, "ClaudeGuard")
            except FileNotFoundError:
                pass
            if want:
                winreg.SetValueEx(k, "AIGuard", 0, winreg.REG_SZ, _expected_autostart_cmd())
                return {"ok": True, "message": "Автозапуск AI Guard в трей включён"}
            try:
                winreg.DeleteValue(k, "AIGuard")
            except FileNotFoundError:
                pass
            return {"ok": True, "message": "Автозапуск отключён"}
    except Exception as e:
        return {"ok": False, "message": f"Ошибка автозапуска: {e}"}


def install_shortcuts(include_desktop_kill: bool = False) -> Dict[str, Any]:
    """Создаёт 2 ярлыка на Рабочем столе: Простой и Расширенный (+ оффлайн Ctrl+Alt+K в Пуск)."""
    base = get_base_dir()
    ico = get_resource_path(os.path.join("assets", "app_icon.ico"))
    if not os.path.exists(ico):
        ico = os.path.join(base, "_internal", "assets", "app_icon.ico")

    if getattr(sys, "frozen", False):
        target = os.path.abspath(sys.executable)
        work_dir = os.path.dirname(target)
        arg_simple = "--simple"
        arg_pro = "--advanced"
        arg_kill = "--kill"
    else:
        py = os.path.abspath(sys.executable).replace("python.exe", "pythonw.exe")
        if not os.path.isfile(py):
            py = os.path.abspath(sys.executable)
        main_py = os.path.join(base, "src", "main.py")
        target = py
        work_dir = base
        arg_simple = f'"{main_py}" --simple'
        arg_pro = f'"{main_py}" --advanced'
        arg_kill = f'"{main_py}" --kill'

    def ps_q(s: str) -> str:
        return s.replace("'", "''")

    t_q = ps_q(target)
    wd_q = ps_q(work_dir)
    ico_q = ps_q(ico)

    desk_kill_block = ""
    if include_desktop_kill:
        desk_kill_block = f"""
$tmpKD = Join-Path $desk 'aig_tmp_kill_d.lnk'
$scKD = $wsh.CreateShortcut($tmpKD)
$scKD.TargetPath = '{t_q}'
$scKD.Arguments = '{ps_q(arg_kill)}'
$scKD.WorkingDirectory = '{wd_q}'
$scKD.Hotkey = ''
$scKD.IconLocation = '{ico_q},0'
$scKD.Description = 'Instant kill Chrome, Claude and Antigravity 2.0'
$scKD.Save()
Move-Item -LiteralPath $tmpKD -Destination (Join-Path $desk 'Экстренно закрыть AI.lnk') -Force
"""

    ps = f"""
$ErrorActionPreference = 'Stop'
$wsh = New-Object -ComObject WScript.Shell
$desk = [Environment]::GetFolderPath('Desktop')
$prog = [Environment]::GetFolderPath('Programs')

# Удаляем старые одиночные ярлыки v4/v5
foreach ($old in @(
    (Join-Path $desk 'Claude Guard.lnk'),
    (Join-Path $desk 'AI Guard.lnk'),
    (Join-Path $prog 'Claude Guard.lnk'),
    (Join-Path $prog 'AI Guard.lnk'),
    (Join-Path $prog 'Экстренно закрыть Claude.lnk')
)) {{
    if (Test-Path -LiteralPath $old) {{ Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }}
}}

function Save-UnicodeShortcut([string]$finalPath, [string]$tmpName, [string]$target, [string]$argsStr, [string]$wd, [string]$ico, [string]$desc, [string]$hotkey = '') {{
    $tmpPath = Join-Path ([System.IO.Path]::GetDirectoryName($finalPath)) $tmpName
    if (Test-Path -LiteralPath $tmpPath) {{ Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue }}
    $sc = $wsh.CreateShortcut($tmpPath)
    $sc.TargetPath = $target
    $sc.Arguments = $argsStr
    $sc.WorkingDirectory = $wd
    $sc.IconLocation = "$ico,0"
    $sc.Description = $desc
    if ($hotkey) {{ $sc.Hotkey = $hotkey }}
    $sc.Save()
    Move-Item -LiteralPath $tmpPath -Destination $finalPath -Force
}}

Save-UnicodeShortcut (Join-Path $desk 'AI Guard (Простой).lnk') '_aig_tmp_s.lnk' '{t_q}' '{ps_q(arg_simple)}' '{wd_q}' '{ico_q}' 'AI Guard v6.0 - Simple auto-heal mode'
Save-UnicodeShortcut (Join-Path $desk 'AI Guard (Расширенный).lnk') '_aig_tmp_p.lnk' '{t_q}' '{ps_q(arg_pro)}' '{wd_q}' '{ico_q}' 'AI Guard v6.0 - Advanced diagnostics mode'
Save-UnicodeShortcut (Join-Path $prog 'AI Guard (Простой).lnk') '_aig_tmp_ps.lnk' '{t_q}' '{ps_q(arg_simple)}' '{wd_q}' '{ico_q}' 'AI Guard v6.0 - Simple auto-heal mode'
Save-UnicodeShortcut (Join-Path $prog 'AI Guard (Расширенный).lnk') '_aig_tmp_pp.lnk' '{t_q}' '{ps_q(arg_pro)}' '{wd_q}' '{ico_q}' 'AI Guard v6.0 - Advanced mode'
Save-UnicodeShortcut (Join-Path $prog 'Экстренно закрыть AI.lnk') '_aig_tmp_pk.lnk' '{t_q}' '{ps_q(arg_kill)}' '{wd_q}' '{ico_q}' 'Instant kill Chrome, Claude, Antigravity (Ctrl+Alt+K)' 'Ctrl+Alt+K'
{desk_kill_block}
"""
    try:
        res = elevation.run_ps_plain(ps, timeout=15)
        if res.returncode == 0:
            return {
                "ok": True,
                "message": "Созданы ярлыки «AI Guard (Простой)» и «AI Guard (Расширенный)» на Рабочем столе и в Пуске (+ Ctrl+Alt+K).",
            }
        err = (res.stderr or res.stdout or "").strip()
        return {"ok": False, "message": f"Ошибка создания ярлыков: {err}"}
    except Exception as e:
        return {"ok": False, "message": f"Ошибка создания ярлыков: {e}"}


def run_selftest(hotkey_active: bool = False) -> Dict[str, Any]:
    desk = get_desktop_dir()
    prog = get_programs_dir()
    items: List[Dict[str, Any]] = []

    is_frozen = bool(getattr(sys, "frozen", False))
    items.append({
        "name": "Исполняемый модуль",
        "ok": True,
        "detail": sys.executable if is_frozen else "Режим исходников Python",
    })

    adm = elevation.get_admin_task_status()
    items.append({
        "name": "Права администратора (без UAC)",
        "ok": bool(adm.get("is_admin") or adm.get("installed")),
        "detail": (
            "Запущен с правами админа" + (" · задачи Планировщика установлены" if adm.get("installed") else "")
            if adm.get("is_admin")
            else ("Задачи установлены (при старте через ярлык будет админ без UAC)" if adm.get("installed") else "Обычный режим — нажми «Включить права админа (без UAC)»")
        ),
    })

    wv = check_webview2_runtime()
    items.append({
        "name": "Microsoft Edge WebView2 Runtime",
        "ok": bool(wv.get("ok")),
        "detail": f"Установлен ({wv.get('version', 'OK')})" if wv.get("ok") else str(wv.get("reason", "Не найден")),
    })

    s_simple = os.path.exists(os.path.join(desk, "AI Guard (Простой).lnk"))
    s_pro = os.path.exists(os.path.join(desk, "AI Guard (Расширенный).lnk"))
    items.append({
        "name": "Ярлыки «Простой» и «Расширенный»",
        "ok": s_simple and s_pro,
        "detail": "Оба ярлыка на Рабочем столе" if (s_simple and s_pro) else "Нажми «Обновить ярлыки»",
    })

    k_lnk = os.path.exists(os.path.join(prog, "Экстренно закрыть AI.lnk"))
    items.append({
        "name": "Оффлайн-ярлык Ctrl+Alt+K (Пуск)",
        "ok": k_lnk,
        "detail": "Готов (сработает даже при закрытой программе)" if k_lnk else "Не установлен",
    })

    items.append({
        "name": "Живой глобальный хоткей Ctrl+Alt+K",
        "ok": bool(hotkey_active),
        "detail": "Активен через Win32 RegisterHotKey (<10 мс)" if hotkey_active else "Отключён или занят другим приложением",
    })

    au = get_autostart_info()
    items.append({
        "name": "Автозапуск с Windows",
        "ok": not bool(au.get("stale")),
        "detail": (
            "Указывает на старый путь — переключи тумблер автозапуска"
            if au.get("stale")
            else ("Включён (админ без UAC)" if au.get("mode") == "task_admin" else ("Включён и актуален" if au.get("enabled") else "Отключён (по желанию)"))
        ),
    })

    ch = find_chrome_exe()
    cl = find_claude_desktop_exe()
    items.append({
        "name": "Браузер / Claude Desktop",
        "ok": bool(ch or cl),
        "detail": ", ".join(x for x in (ch, cl) if x) or "Ни Chrome, ни Claude Desktop не найдены",
    })

    ag = find_antigravity_exe()
    agy = find_agy_cli_exe()
    items.append({
        "name": "Google Antigravity 2.0 / agy CLI",
        "ok": bool(ag or agy),
        "detail": ", ".join(x for x in (ag, agy) if x) or "Не установлены (можно открывать Gemini в Chrome)",
    })

    try:
        from firewall_killswitch import get_firewall_status
        fw = get_firewall_status(use_cache=True)
        items.append({
            "name": "Сетевой Firewall Kill-Switch",
            "ok": bool(fw.get("active")),
            "detail": (
                f"Активен ({fw.get('rule_count', 0)} правил, прямой выход без VPN заблокирован)"
                if fw.get("active")
                else "Выключен (включается в 1 клик во вкладке «Процессы»)"
            ),
        })
    except Exception:
        pass

    vc = find_vpn_client()
    items.append({
        "name": "Установленный VPN-клиент",
        "ok": bool(vc),
        "detail": f"{vc['name']} ({vc['path']})" if vc else "Автоматически не найден (поддерживается любой VPN)",
    })

    return {"all_ok": all(i["ok"] for i in items), "items": items}
