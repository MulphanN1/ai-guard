"""Фоновый Tunnel Watchdog с проверкой реального маршрута 0.0.0.0/0 (Win32 iphlpapi).

Исправляет слепоту v5.3 на Radmin VPN и Teredo Tunneling Pseudo-Interface.
"""
from __future__ import annotations

import ctypes
import socket
import struct
import threading
import time
from ctypes import wintypes as wt
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import psutil

# Игнорируем псевдо-адаптеры и локальные игровые VPN, которые всегда Up на ПК.
IGNORED_ADAPTER_KEYWORDS: Tuple[str, ...] = (
    "radmin",
    "teredo",
    "isatap",
    "6to4",
    "iphttps",
    "loopback",
    "vethernet",
    "hyper-v",
    "wsl",
    "vmware",
    "virtualbox",
    "bluetooth",
    "hamachi",
    "npcap",
    "wfp",
    "wi-fi direct",
    "kernel debug",
    "wan miniport",
)

# Строгие ключевые слова реальных VPN/TUN интерфейсов.
VPN_ADAPTER_KEYWORDS: Tuple[str, ...] = (
    "happ",
    "xray",
    "wintun",
    "wireguard",
    "sing-box",
    "singbox",
    "clash",
    "flclash",
    "mihomo",
    "hiddify",
    "amnezia",
    "warp",
    "cloudflare",
    "openvpn",
    "nekoray",
    "nekobox",
    "v2ray",
    "vless",
    "hysteria",
    "shadowsocks",
    "trojan",
    "throne",
    "karing",
    "tailscale",
    "zerotier",
    "mullvad",
    "proton",
    "adguard",
    "windscribe",
    "outline",
    "nordlynx",
    "surfshark",
    "tap-windows",
    "tap0",
    "tun0",
    "tun2",
    "utun",
    "wg0",
    "wg-",
)


def is_ignored_adapter(name: str) -> bool:
    low = (name or "").lower()
    return any(kw in low for kw in IGNORED_ADAPTER_KEYWORDS)


def is_vpn_adapter_name(name: str) -> bool:
    """True только для реального VPN/TUN-адаптера (Radmin VPN и Teredo отсеиваются)."""
    low = (name or "").lower().strip()
    if not low or is_ignored_adapter(low):
        return False
    if any(kw in low for kw in VPN_ADAPTER_KEYWORDS):
        return True
    # Слово 'vpn' засчитываем только после отсечения Radmin VPN / игнорируемых.
    return "vpn" in low


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", wt.DWORD),
        ("dwForwardMask", wt.DWORD),
        ("dwForwardPolicy", wt.DWORD),
        ("dwForwardNextHop", wt.DWORD),
        ("dwForwardIfIndex", wt.DWORD),
        ("dwForwardType", wt.DWORD),
        ("dwForwardProto", wt.DWORD),
        ("dwForwardAge", wt.DWORD),
        ("dwForwardNextHopAS", wt.DWORD),
        ("dwForwardMetric1", wt.DWORD),
        ("dwForwardMetric2", wt.DWORD),
        ("dwForwardMetric3", wt.DWORD),
        ("dwForwardMetric4", wt.DWORD),
        ("dwForwardMetric5", wt.DWORD),
    ]


class _NET_LUID(ctypes.Structure):
    _fields_ = [("Value", ctypes.c_uint64)]


def get_default_route_interface(probe_ip: str = "1.1.1.1") -> Dict[str, Any]:
    """Определяет реальный интерфейс маршрута по умолчанию через iphlpapi.dll (<1 мс)."""
    fallback = {"if_index": 0, "alias": "", "next_hop": "", "is_vpn": False}
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        dest_bytes = socket.inet_aton(probe_ip)
        dest_addr = struct.unpack("<I", dest_bytes)[0]

        row = _MIB_IPFORWARDROW()
        ret = iphlpapi.GetBestRoute(wt.DWORD(dest_addr), wt.DWORD(0), ctypes.byref(row))
        if ret != 0:
            return fallback

        if_index = int(row.dwForwardIfIndex)
        next_hop = socket.inet_ntoa(struct.pack("<I", int(row.dwForwardNextHop)))

        luid = _NET_LUID()
        alias = ""
        if iphlpapi.ConvertInterfaceIndexToLuid(wt.DWORD(if_index), ctypes.byref(luid)) == 0:
            buf = ctypes.create_unicode_buffer(256)
            if iphlpapi.ConvertInterfaceLuidToAlias(ctypes.byref(luid), buf, 256) == 0:
                alias = buf.value.strip()

        return {
            "if_index": if_index,
            "alias": alias,
            "next_hop": next_hop,
            "is_vpn": is_vpn_adapter_name(alias),
        }
    except Exception:
        return fallback


def detect_vpn_state() -> Dict[str, Any]:
    """Возвращает полный срез состояния VPN: реальные адаптеры, игнор и маршрут 1.1.1.1."""
    adapters: List[str] = []
    ignored: List[str] = []
    try:
        stats = psutil.net_if_stats()
        for iface, st in stats.items():
            if not getattr(st, "isup", False):
                continue
            if is_ignored_adapter(iface):
                low = iface.lower()
                if "radmin" in low or "teredo" in low or "hamachi" in low:
                    ignored.append(iface)
                continue
            if is_vpn_adapter_name(iface):
                adapters.append(iface)
    except Exception:
        pass

    route = get_default_route_interface("1.1.1.1")
    route_iface = route.get("alias", "")
    routed_via_vpn = bool(route.get("is_vpn", False))

    # На некоторых сборках Windows/Wintun psutil.net_if_stats() пропускает happ-xray,
    # а iphlpapi GetBestRoute видит его надёжно! Добавляем в список активных.
    if routed_via_vpn and route_iface and route_iface not in adapters:
        adapters.insert(0, route_iface)

    active = routed_via_vpn or bool(adapters)
    return {
        "adapters": adapters,
        "ignored_adapters": ignored,
        "route_iface": route_iface,
        "route_next_hop": route.get("next_hop", ""),
        "routed_via_vpn": routed_via_vpn,
        "active": active,
    }


def detect_active_vpn_adapters() -> List[str]:
    """Обратно совместимая обёртка: возвращает только реальные VPN-адаптеры."""
    return detect_vpn_state()["adapters"]


class TunnelWatchdog:
    """Следит за реальным маршрутом VPN (0.0.0.0/0) и адаптерами (~0% CPU).

    Реакция при обрыве ~1.0 с (2 тика × 0.5 с).
    Не обманывается постоянно активными Radmin VPN / Teredo.
    """

    def __init__(
        self,
        on_vpn_drop: Callable[[List[str]], None],
        on_state_change: Optional[Callable[[Dict[str, Any]], None]] = None,
        poll_interval: float = 0.5,
    ) -> None:
        self._on_vpn_drop = on_vpn_drop
        self._on_state_change = on_state_change
        self._poll_interval = max(0.35, float(poll_interval))
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._enabled = False
        self._state = "disabled"  # disabled | waiting | armed | triggered
        self._last_adapters: List[str] = []
        self._armed_adapters: Set[str] = set()
        self._armed_route_iface: str = ""
        self._route_iface: str = ""
        self._routed_via_vpn: bool = False
        self._ignored_adapters: List[str] = []
        self._drop_strikes = 0
        self._last_trigger_ts = ""
        self._paused_until = 0.0

    def _snapshot_locked(self) -> Dict[str, Any]:
        return {
            "enabled": self._enabled,
            "state": self._state,
            "adapters": list(self._last_adapters),
            "route_iface": self._route_iface,
            "routed_via_vpn": self._routed_via_vpn,
            "ignored_adapters": list(self._ignored_adapters),
            "last_trigger_ts": self._last_trigger_ts,
        }

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return self._snapshot_locked()

    def pause_briefly(self, seconds: float = 5.0) -> None:
        with self._lock:
            self._paused_until = max(self._paused_until, time.monotonic() + max(1.0, float(seconds)))
            self._drop_strikes = 0

    def set_enabled(self, enabled: bool) -> None:
        want = bool(enabled)
        notify_st: Optional[Dict[str, Any]] = None
        if want:
            vpn = detect_vpn_state()
            with self._lock:
                self._enabled = True
                self._last_adapters = vpn["adapters"]
                self._ignored_adapters = vpn["ignored_adapters"]
                self._route_iface = vpn["route_iface"]
                self._routed_via_vpn = vpn["routed_via_vpn"]
                self._drop_strikes = 0
                if vpn["active"]:
                    self._state = "armed"
                    self._armed_adapters = set(vpn["adapters"])
                    self._armed_route_iface = vpn["route_iface"] if vpn["routed_via_vpn"] else ""
                else:
                    self._state = "waiting"
                    self._armed_adapters = set()
                    self._armed_route_iface = ""
                notify_st = self._snapshot_locked()
            self._ensure_thread()
        else:
            with self._lock:
                self._enabled = False
                self._state = "disabled"
                self._drop_strikes = 0
                self._armed_adapters = set()
                self._armed_route_iface = ""
                notify_st = self._snapshot_locked()

        if notify_st and self._on_state_change:
            try:
                self._on_state_change(notify_st)
            except Exception:
                pass

    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_evt.clear()
            self._thread = threading.Thread(target=self._run, daemon=True, name="TunnelWatchdog")
            self._thread.start()

    def stop(self) -> None:
        self._stop_evt.set()
        with self._lock:
            self._enabled = False
            self._state = "disabled"
            th = self._thread
        if th and th.is_alive():
            th.join(timeout=2.0)

    def _tick_once(self) -> None:
        vpn = detect_vpn_state()
        fire_drop = False
        dropped_names: List[str] = []
        notify_st: Optional[Dict[str, Any]] = None

        with self._lock:
            if not self._enabled:
                return
            if time.monotonic() < self._paused_until:
                return

            prev_state = self._state
            cur_adapters = vpn["adapters"]
            cur_set = set(cur_adapters)
            self._ignored_adapters = vpn["ignored_adapters"]
            self._route_iface = vpn["route_iface"]
            self._routed_via_vpn = vpn["routed_via_vpn"]

            if prev_state in ("waiting", "triggered"):
                if vpn["active"]:
                    self._state = "armed"
                    self._last_adapters = cur_adapters
                    self._armed_adapters = cur_set
                    self._armed_route_iface = vpn["route_iface"] if vpn["routed_via_vpn"] else ""
                    self._drop_strikes = 0
                    notify_st = self._snapshot_locked()
            elif prev_state == "armed":
                # Условие падения:
                # 1) Маршрут 1.1.1.1 был через VPN, но слетел на не-VPN адаптер;
                # 2) Пропал конкретный адаптер, за которым мы следили;
                # 3) Все реальные VPN-адаптеры исчезли.
                route_dropped = bool(self._armed_route_iface) and (
                    not vpn["routed_via_vpn"]
                    or vpn["route_iface"] != self._armed_route_iface
                )
                missing_armed = [a for a in sorted(self._armed_adapters) if a not in cur_set]
                all_gone = not vpn["active"]

                if route_dropped or missing_armed or all_gone:
                    self._drop_strikes += 1
                    if self._drop_strikes >= 2:
                        self._state = "triggered"
                        self._last_trigger_ts = time.strftime("%H:%M:%S")
                        self._drop_strikes = 0
                        if missing_armed:
                            dropped_names = missing_armed
                        elif self._armed_route_iface:
                            dropped_names = [self._armed_route_iface]
                        else:
                            dropped_names = list(self._last_adapters) or ["VPN"]
                        self._last_adapters = cur_adapters
                        self._armed_adapters = set()
                        self._armed_route_iface = ""
                        fire_drop = True
                        notify_st = self._snapshot_locked()
                else:
                    self._drop_strikes = 0
                    self._last_adapters = cur_adapters
                    # Если маршрут только что появился поверх адаптера — закрепим его.
                    if vpn["routed_via_vpn"] and vpn["route_iface"] and not self._armed_route_iface:
                        self._armed_route_iface = vpn["route_iface"]

        if notify_st and self._on_state_change:
            try:
                self._on_state_change(notify_st)
            except Exception:
                pass
        if fire_drop and self._on_vpn_drop:
            try:
                self._on_vpn_drop(dropped_names)
            except Exception:
                pass

    def _run(self) -> None:
        while not self._stop_evt.wait(self._poll_interval):
            try:
                self._tick_once()
            except Exception:
                pass
