"""Windows Firewall Kill-Switch: быстрое чтение без PowerShell (~60 мс) + защита agy.exe."""
from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional

import psutil

import elevation
from watchdog import is_ignored_adapter, is_vpn_adapter_name

CREATE_NO_WINDOW = 0x08000000
RULE_PREFIX = "AIGuard_KS_"
RULE_GROUP = "AI Guard Kill-Switch"
DISPLAY_PREFIX = "AI Guard KS ("

PUBLIC_IPV4_RANGES = (
    "1.0.0.0-9.255.255.255",
    "11.0.0.0-100.63.255.255",
    "100.128.0.0-126.255.255.255",
    "128.0.0.0-169.253.255.255",
    "169.255.0.0-172.15.255.255",
    "172.32.0.0-192.167.255.255",
    "192.169.0.0-223.255.255.255",
)
PUBLIC_IPV6_RANGES = "2000::/3"

_FW_CACHE_LOCK = threading.Lock()
_FW_CACHE: tuple[float, Optional[Dict[str, Any]]] = (0.0, None)
_FW_CACHE_TTL = 5.0


def invalidate_firewall_cache() -> None:
    global _FW_CACHE
    with _FW_CACHE_LOCK:
        _FW_CACHE = (0.0, None)


def _discover_target_programs(include_chrome: bool = False, include_agy: bool = True) -> List[Dict[str, str]]:
    from system_tools import (
        find_agy_cli_exe,
        find_antigravity_exe,
        find_antigravity_language_server_exe,
        find_chrome_exe,
        find_claude_desktop_exe,
    )

    items: List[Dict[str, str]] = []
    seen_paths: set[str] = set()

    def _add(key: str, label: str, path: str) -> None:
        if path and os.path.isfile(path):
            norm = os.path.normcase(os.path.abspath(path))
            if norm not in seen_paths:
                seen_paths.add(norm)
                items.append({"key": key, "label": label, "path": os.path.abspath(path)})

    _add("Antigravity", "Antigravity 2.0", find_antigravity_exe())
    _add("AntigravityLS", "Antigravity 2.0 LS", find_antigravity_language_server_exe())
    if include_agy:
        _add("AgyCLI", "Antigravity CLI (agy)", find_agy_cli_exe())
    _add("ClaudeDesktop", "Claude Desktop", find_claude_desktop_exe())
    if include_chrome:
        _add("Chrome", "Google Chrome", find_chrome_exe())
    return items


def get_physical_adapters() -> List[str]:
    """Мгновенно определяет физические адаптеры (Ethernet/Wi-Fi/USB) без PowerShell."""
    out: List[str] = []
    try:
        for name, st in psutil.net_if_stats().items():
            if is_ignored_adapter(name) or is_vpn_adapter_name(name):
                continue
            low = name.lower()
            if "loopback" in low or "bluetooth" in low:
                continue
            # Включаем все физические сетевые адаптеры (даже временно Down, чтобы защитить Wi-Fi/модем заранее)
            if getattr(st, "isup", False) or any(k in low for k in ("ethernet", "wi-fi", "wifi", "беспровод", "wlan", "eth")):
                out.append(name)
    except Exception:
        pass
    if not out:
        out = ["Ethernet", "Wi-Fi"]
    # Гарантируем порядок и уникальность
    uniq: List[str] = []
    for a in out:
        if a not in uniq:
            uniq.append(a)
    return uniq


def _read_rules_fast_netsh() -> List[Dict[str, str]]:
    """Читает активные правила AI Guard KS через netsh (~50-90 мс, в 30× быстрее PowerShell)."""
    rules: List[Dict[str, str]] = []
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=out"],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=6,
        )
        if res.returncode != 0 or not res.stdout:
            return rules

        # Разбиваем на блоки правил по пустой строке
        blocks = re.split(r"\r?\n\s*\r?\n", res.stdout)
        for blk in blocks:
            if DISPLAY_PREFIX not in blk and RULE_PREFIX not in blk:
                continue
            name_val = ""
            enabled_val = ""
            for line in blk.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                vs = v.strip()
                if kl in ("rule name", "имя правила"):
                    name_val = vs
                elif kl in ("enabled", "включено"):
                    enabled_val = vs.lower()
            if name_val and (name_val.startswith(DISPLAY_PREFIX) or name_val.startswith(RULE_PREFIX)):
                is_on = enabled_val in ("yes", "да", "true", "1")
                if is_on:
                    rules.append({"name": name_val, "display_name": name_val})
    except Exception:
        pass
    return rules


def get_firewall_status(use_cache: bool = True) -> Dict[str, Any]:
    global _FW_CACHE
    now = time.monotonic()
    if use_cache:
        with _FW_CACHE_LOCK:
            ts, cached = _FW_CACHE
            if cached is not None and (now - ts) < _FW_CACHE_TTL:
                return dict(cached)

    rules = _read_rules_fast_netsh()
    adapters = get_physical_adapters()
    programs = _discover_target_programs(include_chrome=True, include_agy=True)

    has_chrome = any("chrome" in r["name"].lower() for r in rules)
    has_agy = any("agy" in r["name"].lower() for r in rules)

    status = {
        "active": len(rules) > 0,
        "rule_count": len(rules),
        "rules": rules,
        "has_chrome": has_chrome,
        "has_agy": has_agy,
        "physical_adapters": adapters,
        "available_programs": programs,
    }
    with _FW_CACHE_LOCK:
        _FW_CACHE = (now, status)
    return dict(status)


def build_enable_firewall_ps(include_chrome: bool = False, include_agy: bool = True) -> tuple[str, List[Dict[str, str]], List[str]]:
    """Генерирует PowerShell-скрипт для создания правил Firewall KS (для батч-вызова)."""
    programs = _discover_target_programs(include_chrome=include_chrome, include_agy=include_agy)
    adapters = get_physical_adapters()
    if not programs or not adapters:
        return "", programs, adapters

    def ps_q(s: str) -> str:
        return s.replace("'", "''")

    phys_arr = ",".join(f"'{ps_q(a)}'" for a in adapters)
    pub4_arr = ",".join(f"'{r}'" for r in PUBLIC_IPV4_RANGES)
    pub6_arr = f"'{PUBLIC_IPV6_RANGES}'"

    lines: List[str] = [
        f"  Get-NetFirewallRule -Name '{RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        f"  $phys = @({phys_arr})",
        f"  $pub4 = @({pub4_arr})",
        f"  $pub6 = @({pub6_arr})",
    ]
    for p in programs:
        key = ps_q(p["key"])
        lbl = ps_q(p["label"])
        pth = ps_q(p["path"])
        lines.append(
            f"  New-NetFirewallRule -Name '{RULE_PREFIX}{key}_v4' "
            f"-DisplayName 'AI Guard KS ({lbl} — IPv4 блок без VPN)' "
            f"-Group '{RULE_GROUP}' -Direction Outbound -Action Block -Profile Any "
            f"-Program '{pth}' -InterfaceAlias $phys -RemoteAddress $pub4 "
            f"-Description 'Блокирует прямой IPv4 выход в обход VPN (AI Guard)' | Out-Null"
        )
        lines.append(
            f"  New-NetFirewallRule -Name '{RULE_PREFIX}{key}_v6' "
            f"-DisplayName 'AI Guard KS ({lbl} — IPv6 блок без VPN)' "
            f"-Group '{RULE_GROUP}' -Direction Outbound -Action Block -Profile Any "
            f"-Program '{pth}' -InterfaceAlias $phys -RemoteAddress $pub6 "
            f"-Description 'Блокирует прямой IPv6 выход в обход VPN (AI Guard)' | Out-Null"
        )
    return "\n".join(lines), programs, adapters


def enable_firewall_killswitch(include_chrome: bool = False, include_agy: bool = True) -> Dict[str, Any]:
    script, programs, adapters = build_enable_firewall_ps(include_chrome=include_chrome, include_agy=include_agy)
    if not programs:
        return {"ok": False, "message": "Не найдены исполняемые файлы Antigravity 2.0 / agy / Claude / Chrome."}
    if not adapters:
        return {"ok": False, "message": "Не найдены физические сетевые адаптеры (Wi-Fi / Ethernet)."}

    res = elevation.run_ps_admin(script, timeout=45)
    invalidate_firewall_cache()
    st = get_firewall_status(use_cache=False)
    if res.get("ok") and st.get("active"):
        labels = ", ".join(p["label"] for p in programs)
        return {
            "ok": True,
            "status": st,
            "message": f"Firewall Kill-Switch включён ({st['rule_count']} правил IPv4+IPv6: {labels}). Прямой выход без VPN заблокирован.",
        }
    return {
        "ok": False,
        "status": st,
        "message": f"Не удалось включить Firewall Kill-Switch: {res.get('error', 'правила не созданы')}",
    }


def disable_firewall_killswitch() -> Dict[str, Any]:
    cur = get_firewall_status(use_cache=False)
    if not cur.get("active"):
        return {"ok": True, "status": cur, "message": "Firewall Kill-Switch уже отключён."}
    script = f"  Get-NetFirewallRule -Name '{RULE_PREFIX}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n"
    res = elevation.run_ps_admin(script, timeout=30)
    invalidate_firewall_cache()
    st = get_firewall_status(use_cache=False)
    if res.get("ok"):
        return {"ok": True, "status": st, "message": "Правила Firewall Kill-Switch удалены."}
    return {
        "ok": False,
        "status": st,
        "message": f"Не удалось удалить правила Firewall: {res.get('error', 'отменено в UAC')}",
    }
