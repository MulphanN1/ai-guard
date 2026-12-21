"""Сканирование и экстренное закрытие защищаемых процессов + очистка кэша DNS."""
from __future__ import annotations

import ctypes
import subprocess
import time
from typing import Any, Dict, List, Set

import psutil

CREATE_NO_WINDOW = 0x08000000

CHROME_IMAGES: Set[str] = {"chrome.exe", "chrome_proxy.exe"}
CLAUDE_IMAGES: Set[str] = {"claude.exe"}
ANTIGRAVITY_IMAGES: Set[str] = {
    "antigravity.exe",
    "language_server.exe",
    "language_server_windows_x64.exe",
    "agy.exe",
}

EXT_BROWSER_IMAGES: Dict[str, str] = {
    "msedge.exe": "Microsoft Edge",
    "brave.exe": "Brave Browser",
    "firefox.exe": "Mozilla Firefox",
    "browser.exe": "Яндекс.Браузер",
    "opera.exe": "Opera",
    "vivaldi.exe": "Vivaldi",
    "arc.exe": "Arc Browser",
    "zen.exe": "Zen Browser",
    "chromium.exe": "Chromium",
    "librewolf.exe": "LibreWolf",
    "waterfox.exe": "Waterfox",
    "thorium.exe": "Thorium",
}

VPN_IMAGES: Dict[str, str] = {
    "happ.exe": "Happ VPN",
    "happd.exe": "Happ Daemon",
    "tun2proxy-bin.exe": "Happ TUN2Proxy",
    "xray.exe": "Xray Core",
    "sing-box.exe": "Sing-Box TUN",
    "sing-box-core.exe": "Sing-Box Core",
    "hiddify.exe": "Hiddify",
    "hiddifycli.exe": "Hiddify CLI",
    "v2rayn.exe": "v2rayN",
    "v2ray.exe": "V2Ray Core",
    "clash-verge.exe": "Clash Verge",
    "clash-nyanpasu.exe": "Clash Nyanpasu",
    "flclash.exe": "FlClash",
    "mihomo.exe": "Mihomo Core",
    "clash.exe": "Clash",
    "amneziavpn.exe": "AmneziaVPN",
    "amneziawg.exe": "AmneziaWG",
    "amneziawg-service.exe": "AmneziaWG Service",
    "wireguard.exe": "WireGuard",
    "warp-svc.exe": "Cloudflare WARP",
    "cloudflare warp.exe": "Cloudflare WARP",
    "nekoray.exe": "NekoRay",
    "nekobox.exe": "NekoBox",
    "nekobox_core.exe": "NekoBox Core",
    "throne.exe": "Throne",
    "outline.exe": "Outline VPN",
    "outlineservice.exe": "Outline Service",
    "openvpn.exe": "OpenVPN",
    "openvpn-gui.exe": "OpenVPN GUI",
    "openvpnserv.exe": "OpenVPN Service",
    "tailscaled.exe": "Tailscale",
    "tailscale-ipn.exe": "Tailscale",
    "mullvad-daemon.exe": "Mullvad VPN",
    "mullvad-vpn.exe": "Mullvad VPN",
    "protonvpn.exe": "Proton VPN",
    "protonvpnservice.exe": "Proton VPN",
    "adguardvpn.exe": "AdGuard VPN",
    "adguardvpnsvc.exe": "AdGuard VPN",
    "windscribe.exe": "Windscribe",
    "windscribeservice.exe": "Windscribe",
    "nordvpn.exe": "NordVPN",
    "nordvpn-service.exe": "NordVPN",
    "surfshark.exe": "Surfshark",
    "karing.exe": "Karing",
    "v2box.exe": "V2Box",
    "clash-meta.exe": "Clash Meta",
    "byedpi.exe": "ByeDPI",
    "ciadpi.exe": "ByeDPI",
}

HELPER_IMAGES: Dict[str, str] = {
    "ag_dns.exe": "AG Unlocker DNS (127.0.0.53)",
}

_ALL_WATCHED_NAMES: Set[str] = (
    set(CHROME_IMAGES)
    | set(CLAUDE_IMAGES)
    | set(ANTIGRAVITY_IMAGES)
    | set(EXT_BROWSER_IMAGES.keys())
    | set(VPN_IMAGES.keys())
    | set(HELPER_IMAGES.keys())
)


def get_target_images(level: int = 2, kill_antigravity: bool = True) -> Set[str]:
    targets = set(CHROME_IMAGES)
    if level >= 2:
        targets.update(CLAUDE_IMAGES)
        if kill_antigravity:
            targets.update(ANTIGRAVITY_IMAGES)
    if level >= 3:
        targets.update(EXT_BROWSER_IMAGES.keys())
    return targets


def _proc_rss_mb(proc: psutil.Process) -> float:
    try:
        return proc.memory_info().rss / (1024 * 1024)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return 0.0


def scan_processes(level: int = 2, kill_antigravity: bool = True) -> Dict[str, Any]:
    chrome_count = 0
    chrome_proxy_count = 0
    chrome_ram = 0.0

    claude_count = 0
    claude_ram = 0.0

    ag_count = 0
    ls_count = 0
    agy_count = 0
    ag_ram = 0.0

    ext_map: Dict[str, Dict[str, Any]] = {}
    vpn_map: Dict[str, Dict[str, Any]] = {}
    helper_list: List[Dict[str, Any]] = []
    helper_seen: Set[str] = set()

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in _ALL_WATCHED_NAMES:
                continue

            if name in CHROME_IMAGES:
                if name == "chrome.exe":
                    chrome_count += 1
                else:
                    chrome_proxy_count += 1
                chrome_ram += _proc_rss_mb(proc)
            elif name in CLAUDE_IMAGES:
                claude_count += 1
                claude_ram += _proc_rss_mb(proc)
            elif name in ANTIGRAVITY_IMAGES:
                if name == "antigravity.exe":
                    ag_count += 1
                elif name == "agy.exe":
                    agy_count += 1
                else:
                    ls_count += 1
                ag_ram += _proc_rss_mb(proc)
            elif name in EXT_BROWSER_IMAGES:
                item = ext_map.setdefault(
                    name,
                    {"image": name, "label": EXT_BROWSER_IMAGES[name], "count": 0, "ram_mb": 0.0},
                )
                item["count"] += 1
                item["ram_mb"] += _proc_rss_mb(proc)
            elif name in VPN_IMAGES:
                item = vpn_map.setdefault(
                    name,
                    {"image": name, "label": VPN_IMAGES[name], "count": 0},
                )
                item["count"] += 1
            elif name in HELPER_IMAGES and name not in helper_seen:
                helper_seen.add(name)
                helper_list.append({"image": name, "label": HELPER_IMAGES[name]})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    ext_items = sorted(ext_map.values(), key=lambda x: x["count"], reverse=True)
    for it in ext_items:
        it["ram_mb"] = round(it["ram_mb"], 1)
    ext_total = sum(it["count"] for it in ext_items)

    vpn_items = list(vpn_map.values())
    chrome_total = chrome_count + chrome_proxy_count
    ag_total = ag_count + ls_count + agy_count

    claude_targeted = level >= 2
    ag_targeted = level >= 2 and bool(kill_antigravity)
    ext_targeted = level >= 3

    watched_active = (
        chrome_total
        + (claude_count if claude_targeted else 0)
        + (ag_total if ag_targeted else 0)
        + (ext_total if ext_targeted else 0)
    )

    return {
        "level": level,
        "kill_antigravity": bool(kill_antigravity),
        "chrome": {
            "count": chrome_count,
            "proxy_count": chrome_proxy_count,
            "total": chrome_total,
            "ram_mb": round(chrome_ram, 1),
            "targeted": True,
        },
        "claude": {
            "count": claude_count,
            "ram_mb": round(claude_ram, 1),
            "targeted": claude_targeted,
        },
        "antigravity": {
            "count": ag_count,
            "ls_count": ls_count,
            "agy_count": agy_count,
            "total": ag_total,
            "ram_mb": round(ag_ram, 1),
            "targeted": ag_targeted,
        },
        "extra_browsers": {
            "total": ext_total,
            "items": ext_items,
            "targeted": ext_targeted,
        },
        "vpn_processes": vpn_items,
        "helpers": helper_list,
        "watched_active_count": watched_active,
        "all_clear": watched_active == 0,
    }


def _find_survivors_by_image(images: Set[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in images:
                pid = proc.info.get("pid")
                out.setdefault(name, []).append(f"{name} (PID {pid})")
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return out


def flush_dns() -> Dict[str, str]:
    try:
        dnsapi = ctypes.WinDLL("dnsapi")
        dnsapi.DnsFlushResolverCache.restype = ctypes.c_int
        res = dnsapi.DnsFlushResolverCache()
        if res:
            return {"status": "ok", "message": "Кэш DNS Windows успешно очищен"}
    except Exception:
        pass

    try:
        p = subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        if p.returncode == 0:
            return {"status": "ok", "message": "Кэш DNS Windows успешно очищен"}
        return {"status": "error", "message": "Не удалось очистить кэш DNS"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def execute_kill(
    level: int = 2,
    do_dns_flush: bool = True,
    kill_antigravity: bool = True,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    targets = get_target_images(level=level, kill_antigravity=kill_antigravity)
    ext_keys = set(EXT_BROWSER_IMAGES.keys())

    def _bucket(img: str) -> str:
        if img in CHROME_IMAGES:
            return "chrome"
        if img in CLAUDE_IMAGES:
            return "claude"
        if img in ANTIGRAVITY_IMAGES:
            return "antigravity"
        return "extra_browsers"

    killed_procs: List[psutil.Process] = []
    seen_buckets: Dict[str, int] = {"chrome": 0, "claude": 0, "antigravity": 0, "extra_browsers": 0}
    had_targets: Set[str] = set()
    used_fallback: Set[str] = set()

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in targets:
                continue
            had_targets.add(name)
            b = _bucket(name)
            try:
                proc.kill()
                killed_procs.append(proc)
                seen_buckets[b] += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                pass
            except psutil.AccessDenied:
                used_fallback.add(name)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if killed_procs:
        psutil.wait_procs(killed_procs, timeout=0.9)

    survivors_map = _find_survivors_by_image(targets)
    if survivors_map:
        for img in sorted(survivors_map.keys()):
            used_fallback.add(img)
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/IM", img],
                    capture_output=True,
                    creationflags=CREATE_NO_WINDOW,
                    timeout=4,
                )
            except Exception:
                pass
        time.sleep(0.15)
        survivors_map = _find_survivors_by_image(targets)

    def _build_group(name: str, enabled: bool, group_images: Set[str]) -> Dict[str, Any]:
        if not enabled:
            return {"status": "skipped", "killed_count": 0, "survivors": []}
        group_surv: List[str] = []
        for img in group_images:
            group_surv.extend(survivors_map.get(img, []))
        count = seen_buckets.get(name, 0)
        had = any(img in had_targets for img in group_images)
        if not had and not group_surv:
            return {"status": "not_running", "killed_count": 0, "survivors": []}
        if group_surv:
            return {"status": "failed", "killed_count": count, "survivors": group_surv}
        if any(img in used_fallback for img in group_images):
            return {"status": "fallback_killed", "killed_count": max(count, 1), "survivors": []}
        return {"status": "killed", "killed_count": count, "survivors": []}

    chrome_res = _build_group("chrome", True, CHROME_IMAGES)
    claude_res = _build_group("claude", level >= 2, CLAUDE_IMAGES)
    ag_res = _build_group("antigravity", level >= 2 and bool(kill_antigravity), ANTIGRAVITY_IMAGES)
    ext_res = _build_group("extra_browsers", level >= 3, ext_keys)

    if do_dns_flush:
        dns_res = flush_dns()
    else:
        dns_res = {"status": "disabled", "message": "Отключён в настройках"}

    all_survivors: List[str] = []
    for g in (chrome_res, claude_res, ag_res, ext_res):
        all_survivors.extend(g["survivors"])

    total_killed = (
        chrome_res["killed_count"]
        + claude_res["killed_count"]
        + ag_res["killed_count"]
        + ext_res["killed_count"]
    )
    elapsed_ms = int((time.perf_counter() - t0) * 1000)

    return {
        "success": len(all_survivors) == 0,
        "level": level,
        "total_killed": total_killed,
        "elapsed_ms": elapsed_ms,
        "chrome": chrome_res,
        "claude": claude_res,
        "antigravity": ag_res,
        "extra_browsers": ext_res,
        "dns": dns_res,
        "survivors": all_survivors,
        "timestamp": time.strftime("%H:%M:%S"),
    }
