"""Нативный Win32 трей без pystray + фикс UIPI (ChangeWindowMessageFilterEx)."""
from __future__ import annotations

import ctypes
import threading
from ctypes import wintypes as wt
from typing import Callable, Optional

TRAY_CLASS_NAME = "AIGuard_TrayMsgWnd_v6"
SHOW_MSG_NAME = "AIGuard_ShowExisting_v6"
SWITCH_SIMPLE_MSG_NAME = "AIGuard_SwitchSimple_v6"
SWITCH_PRO_MSG_NAME = "AIGuard_SwitchPro_v6"

MSGFLT_ALLOW = 1

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_SETTINGCHANGE = 0x001A
WM_ENDSESSION = 0x0016
WM_TIMER = 0x0113
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_USER = 0x0400
WM_TRAY = WM_USER + 20

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010

NIIF_INFO = 0x00000001
NIIF_WARNING = 0x00000002
NIIF_ERROR = 0x00000003

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
LR_DEFAULTSIZE = 0x00000040
IDI_APPLICATION = 32512

MF_STRING = 0x0000
MF_SEPARATOR = 0x0800
TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080
TPM_RETURNCMD = 0x0100

CMD_SHOW_SIMPLE = 1001
CMD_SHOW_PRO = 1002
CMD_CHECK = 1003
CMD_KILL = 1004
CMD_EXIT = 1005

user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_longlong, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.UINT),
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
        ("hIconSm", wt.HICON),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("hWnd", wt.HWND),
        ("uID", wt.UINT),
        ("uFlags", wt.UINT),
        ("uCallbackMessage", wt.UINT),
        ("hIcon", wt.HICON),
        ("szTip", wt.WCHAR * 128),
        ("dwState", wt.DWORD),
        ("dwStateMask", wt.DWORD),
        ("szInfo", wt.WCHAR * 256),
        ("uVersion", wt.UINT),
        ("szInfoTitle", wt.WCHAR * 64),
        ("dwInfoFlags", wt.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", wt.HICON),
    ]


user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.DefWindowProcW.restype = ctypes.c_longlong
user32.RegisterWindowMessageW.argtypes = [wt.LPCWSTR]
user32.RegisterWindowMessageW.restype = wt.UINT
user32.FindWindowW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
user32.FindWindowW.restype = wt.HWND
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostMessageW.restype = wt.BOOL
shell32.Shell_NotifyIconW.argtypes = [wt.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
shell32.Shell_NotifyIconW.restype = wt.BOOL

WM_SHOW_EXISTING = user32.RegisterWindowMessageW(SHOW_MSG_NAME)
WM_SWITCH_SIMPLE = user32.RegisterWindowMessageW(SWITCH_SIMPLE_MSG_NAME)
WM_SWITCH_PRO = user32.RegisterWindowMessageW(SWITCH_PRO_MSG_NAME)
WM_TASKBAR_CREATED = user32.RegisterWindowMessageW("TaskbarCreated")


def _allow_uipi_message(hwnd: int, msg_id: int) -> None:
    """Разрешает обычному (не-админ) процессу отправлять сообщение админскому окну."""
    if not hwnd or not msg_id:
        return
    try:
        user32.ChangeWindowMessageFilterEx(wt.HWND(int(hwnd)), wt.UINT(int(msg_id)), wt.DWORD(MSGFLT_ALLOW), None)
    except Exception:
        pass


def signal_existing_instance(mode: Optional[str] = None) -> bool:
    """Будит уже работающий экземпляр (в т.ч. админский) и при необходимости переключает режим."""
    hwnd = user32.FindWindowW(TRAY_CLASS_NAME, None)
    if not hwnd:
        return False
    if mode == "simple":
        msg = WM_SWITCH_SIMPLE
    elif mode in ("advanced", "pro"):
        msg = WM_SWITCH_PRO
    else:
        msg = WM_SHOW_EXISTING
    return bool(user32.PostMessageW(hwnd, msg, 0, 0))


class NativeTrayIcon:
    def __init__(
        self,
        ico_path: str,
        tooltip: str,
        on_show: Callable[[Optional[str]], None],
        on_check: Callable[[], None],
        on_kill: Callable[[], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._ico_path = ico_path
        self._tooltip = tooltip[:127]
        self._on_show = on_show
        self._on_check = on_check
        self._on_kill = on_kill
        self._on_exit = on_exit

        self._hwnd: int = 0
        self._hicon: int = 0
        self._icon_added = False
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._wndproc_ref: Optional[WNDPROC] = None

    @property
    def is_icon_added(self) -> bool:
        return self._icon_added

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self._icon_added
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="TrayThread")
        self._thread.start()
        self._ready.wait(timeout=3.0)
        return self._icon_added

    def _load_icon(self) -> int:
        if self._ico_path:
            h = user32.LoadImageW(0, self._ico_path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
            if h:
                return int(h)
        return int(user32.LoadIconW(0, ctypes.cast(IDI_APPLICATION, wt.LPCWSTR)))

    def _make_nid(self, flags: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = wt.HWND(self._hwnd)
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_TRAY
        nid.hIcon = wt.HICON(self._hicon)
        nid.szTip = self._tooltip
        return nid

    def _add_icon(self) -> bool:
        nid = self._make_nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        ok = bool(shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        self._icon_added = ok
        return ok

    def _delete_icon(self) -> None:
        if self._hwnd:
            nid = self._make_nid(0)
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
        self._icon_added = False

    def update_tooltip(self, tooltip: str) -> None:
        self._tooltip = (tooltip or "AI Guard")[:127]
        if self._hwnd and self._icon_added:
            nid = self._make_nid(NIF_TIP)
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def notify(self, message: str, title: str = "AI Guard", level: str = "info") -> None:
        if not (self._hwnd and self._icon_added):
            return
        flags = NIIF_INFO
        if level == "warn":
            flags = NIIF_WARNING
        elif level == "error":
            flags = NIIF_ERROR
        nid = self._make_nid(NIF_INFO)
        nid.szInfoTitle = (title or "AI Guard")[:63]
        nid.szInfo = (message or "")[:255]
        nid.dwInfoFlags = flags
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _show_menu(self) -> None:
        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            user32.AppendMenuW(hmenu, MF_STRING, CMD_SHOW_SIMPLE, "Открыть (Простой режим)")
            user32.AppendMenuW(hmenu, MF_STRING, CMD_SHOW_PRO, "Открыть (Расширенный)")
            user32.AppendMenuW(hmenu, MF_STRING, CMD_CHECK, "Проверить сейчас")
            user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, MF_STRING, CMD_KILL, "Экстренно закрыть (Ctrl+Alt+K)")
            user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, MF_STRING, CMD_EXIT, "Выход полностью")

            pt = wt.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(wt.HWND(self._hwnd))
            cmd = user32.TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                wt.HWND(self._hwnd),
                None,
            )
            user32.PostMessageW(wt.HWND(self._hwnd), 0, 0, 0)
            if cmd == CMD_SHOW_SIMPLE:
                threading.Thread(target=self._on_show, args=("simple",), daemon=True).start()
            elif cmd == CMD_SHOW_PRO:
                threading.Thread(target=self._on_show, args=("advanced",), daemon=True).start()
            elif cmd == CMD_CHECK:
                threading.Thread(target=self._on_check, daemon=True).start()
            elif cmd == CMD_KILL:
                threading.Thread(target=self._on_kill, daemon=True).start()
            elif cmd == CMD_EXIT:
                threading.Thread(target=self._on_exit, daemon=True).start()
        finally:
            user32.DestroyMenu(hmenu)

    def _proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        if msg == WM_TRAY:
            evt = lparam & 0xFFFF
            if evt in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                threading.Thread(target=self._on_show, args=(None,), daemon=True).start()
            elif evt == WM_RBUTTONUP:
                self._show_menu()
            return 0
        if msg == WM_SHOW_EXISTING:
            threading.Thread(target=self._on_show, args=(None,), daemon=True).start()
            return 0
        if msg == WM_SWITCH_SIMPLE:
            threading.Thread(target=self._on_show, args=("simple",), daemon=True).start()
            return 0
        if msg == WM_SWITCH_PRO:
            threading.Thread(target=self._on_show, args=("advanced",), daemon=True).start()
            return 0
        if msg == WM_TASKBAR_CREATED:
            self._add_icon()
            return 0
        if msg == WM_DESTROY:
            self._delete_icon()
            user32.PostQuitMessage(0)
            return 0
        return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _run(self) -> None:
        hinst = kernel32.GetModuleHandleW(None)
        self._wndproc_ref = WNDPROC(self._proc)
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = TRAY_CLASS_NAME
        user32.RegisterClassExW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(
            0, TRAY_CLASS_NAME, TRAY_CLASS_NAME, 0, 0, 0, 0, 0, 0, 0, hinst, None
        )
        self._hwnd = int(hwnd or 0)
        if not self._hwnd:
            self._ready.set()
            return

        # Фикс UIPI: не-админские ярлыки могут разбудить и переключить режим админского процесса!
        _allow_uipi_message(self._hwnd, WM_SHOW_EXISTING)
        _allow_uipi_message(self._hwnd, WM_SWITCH_SIMPLE)
        _allow_uipi_message(self._hwnd, WM_SWITCH_PRO)

        self._hicon = self._load_icon()
        self._add_icon()
        self._ready.set()

        msg = wt.MSG()
        while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def stop(self) -> None:
        hwnd = self._hwnd
        if hwnd:
            user32.PostMessageW(wt.HWND(hwnd), WM_CLOSE, 0, 0)
            try:
                user32.PostMessageW(wt.HWND(hwnd), WM_DESTROY, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
