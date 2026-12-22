"""Автопочинка, оптимизация Windows/Chrome/Happ, батч-выполнение от админа и AutoHealEngine v6.0."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

import psutil

import elevation
from firewall_killswitch import (
    build_enable_firewall_ps,
    get_firewall_status,
    invalidate_firewall_cache,
)
from killswitch import execute_kill, flush_dns
from system_tools import find_happ_exe, find_vpn_client, launch_vpn_client
from watchdog import detect_active_vpn_adapters, detect_vpn_state

CREATE_NO_WINDOW = 0x08000000

IANA_TO_WIN_TZ: Dict[str, str] = {
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Oslo": "W. Europe Standard Time",
    "Europe/Luxembourg": "W. Europe Standard Time",
    "Europe/Malta": "W. Europe Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Copenhagen": "Romance Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Prague": "Central European Standard Time",
    "Europe/Budapest": "Central European Standard Time",
    "Europe/Belgrade": "Central European Standard Time",
    "Europe/Bratislava": "Central European Standard Time",
    "Europe/Zagreb": "Central European Standard Time",
    "Europe/Ljubljana": "Central European Standard Time",
    "Europe/Tirane": "Central European Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Atlantic/Reykjavik": "Greenwich Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Riga": "FLE Standard Time",
    "Europe/Tallinn": "FLE Standard Time",
    "Europe/Vilnius": "FLE Standard Time",
    "Europe/Sofia": "FLE Standard Time",
    "Europe/Kyiv": "FLE Standard Time",
    "Europe/Kiev": "FLE Standard Time",
    "Europe/Bucharest": "GTB Standard Time",
    "Europe/Athens": "GTB Standard Time",
    "Europe/Chisinau": "GTB Standard Time",
    "Asia/Nicosia": "GTB Standard Time",
    "Europe/Nicosia": "GTB Standard Time",
    "Asia/Jerusalem": "Israel Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Europe/Moscow": "Russian Standard Time",
    "Europe/Minsk": "Belarus Standard Time",
    "Asia/Tbilisi": "Georgian Standard Time",
    "Asia/Yerevan": "Caucasus Standard Time",
    "Asia/Baku": "Azerbaijan Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Almaty": "West Asia Standard Time",
    "Asia/Qyzylorda": "West Asia Standard Time",
    "Asia/Tashkent": "West Asia Standard Time",
    "Asia/Yekaterinburg": "Ekaterinburg Standard Time",
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Mexico_City": "Central Standard Time (Mexico)",
    "America/Denver": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Sao_Paulo": "E. South America Standard Time",
    "America/Argentina/Buenos_Aires": "Argentina Standard Time",
    "America/Santiago": "Pacific SA Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
    "Africa/Johannesburg": "South Africa Standard Time",
}

UTC_FALLBACK_WIN_TZ: Dict[str, str] = {
    "UTC-08:00": "Pacific Standard Time",
    "UTC-07:00": "Mountain Standard Time",
    "UTC-06:00": "Central Standard Time",
    "UTC-05:00": "Eastern Standard Time",
    "UTC-04:00": "Atlantic Standard Time",
    "UTC-03:00": "E. South America Standard Time",
    "UTC+00:00": "GMT Standard Time",
    "UTC+01:00": "W. Europe Standard Time",
    "UTC+02:00": "FLE Standard Time",
    "UTC+03:00": "Russian Standard Time",
    "UTC+04:00": "Arabian Standard Time",
    "UTC+05:00": "West Asia Standard Time",
    "UTC+06:00": "Central Asia Standard Time",
    "UTC+07:00": "SE Asia Standard Time",
    "UTC+08:00": "Singapore Standard Time",
    "UTC+09:00": "Tokyo Standard Time",
    "UTC+10:00": "AUS Eastern Standard Time",
}

HAPP_PROXY_AI_SITES = (
    "geosite:google",
    "geosite:anthropic",
    "domain:antigravity.google",
    "domain:gemini.google.com",
    "domain:aistudio.google.com",
    "domain:googleapis.com",
    "domain:gstatic.com",
    "domain:googleusercontent.com",
    "domain:claude.ai",
    "domain:anthropic.com",
)

HAPP_RU_DNS_IPS = frozenset({
    "77.88.8.8",
    "77.88.8.1",
    "77.88.8.2",
    "77.88.8.3",
    "77.88.8.88",
    "77.88.8.7",
})

_last_happ_restart_ts = 0.0
_HAPP_RESTART_COOLDOWN = 25.0


def _ps_q(s: str) -> str:
    return s.replace("'", "''")


def get_current_windows_tz() -> str:
    try:
        r = subprocess.run(
            ["tzutil", "/g"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=4,
        )
        return (r.stdout or "").strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _build_set_tz_ps(tz_id: str) -> str:
    return f"  & tzutil.exe /s '{_ps_q(tz_id)}'; if ($LASTEXITCODE -ne 0) {{ throw 'tzutil failed' }}"


def set_windows_tz(tz_id: str) -> Dict[str, Any]:
    if not tz_id:
        return {"ok": False, "message": "Не указан целевой часовой пояс"}
    try:
        r = subprocess.run(
            ["tzutil", "/s", tz_id],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        if r.returncode == 0:
            return {"ok": True, "message": f"Часовой пояс Windows → {tz_id}"}
    except Exception:
        pass
    res = elevation.run_ps_admin(_build_set_tz_ps(tz_id), timeout=30)
    if res.get("ok") and get_current_windows_tz().lower() == tz_id.lower():
        return {"ok": True, "message": f"Часовой пояс Windows → {tz_id}"}
    if res.get("ok"):
        return {"ok": True, "message": f"Часовой пояс Windows → {tz_id}"}
    return {"ok": False, "message": f"Не удалось сменить часовой пояс: {res.get('error', 'нет прав UAC')}"}


def _resolve_target_win_tz(pf: Dict[str, Any]) -> str:
    scores = pf.get("scores") or {}
    for k in ("ipnet_coffee", "net_coffee", "general_net_coffee"):
        tz = str((scores.get(k) or {}).get("timezone") or "").strip()
        if tz in IANA_TO_WIN_TZ:
            return IANA_TO_WIN_TZ[tz]
    for c in pf.get("checks") or []:
        if c.get("id") == "timezone":
            val = str(c.get("value") or "")
            if "vs" in val:
                ip_utc = val.split("vs", 1)[1].strip()
                if ip_utc in UTC_FALLBACK_WIN_TZ:
                    return UTC_FALLBACK_WIN_TZ[ip_utc]
            det = str(c.get("detail") or "")
            for iana, win_tz in IANA_TO_WIN_TZ.items():
                if iana in det:
                    return win_tz
    return ""


def _ensure_chrome_closed() -> bool:
    running = False
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info.get("name") or "").lower() in ("chrome.exe", "chrome_proxy.exe"):
                running = True
                break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    if not running:
        return True
    res = execute_kill(level=1, do_dns_flush=False)
    return bool(res.get("success"))


def _atomic_write_chrome_json(path: str, data: Any) -> None:
    if os.path.exists(path):
        try:
            shutil.copy2(path, path + ".aiguard.bak")
        except Exception:
            pass
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".aig_chr_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _get_happ_routing_path() -> str:
    return os.path.join(os.environ.get("LOCALAPPDATA", ""), "Happ", "routing.json")


def _is_process_running(image_name: str) -> bool:
    target = image_name.lower()
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info.get("name") or "").lower() == target:
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return False


def _happ_needs_dns_fix() -> bool:
    p = _get_happ_routing_path()
    if not os.path.isfile(p):
        return False
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        for r in d.get("routings") or []:
            if not isinstance(r, dict):
                continue
            if str(r.get("domainStrategy") or "") != "AsIs":
                return True
            if str(r.get("domesticDnsIp") or "").strip() in HAPP_RU_DNS_IPS:
                return True
            if "yandex" in str(r.get("domesticDnsDomain") or "").lower():
                return True
            if str(r.get("remoteDnsType") or "") != "DoH":
                return True
            ps_list = r.get("proxySites") or []
            if "domain:antigravity.google" not in ps_list:
                return True
    except Exception:
        return False
    return False


def _patch_happ_routing_file() -> Dict[str, Any]:
    p = _get_happ_routing_path()
    if not os.path.isfile(p):
        return {"ok": False, "changed": 0, "message": "Файл маршрутизации Happ (routing.json) не найден."}
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        routings = d.get("routings") or []
        if not isinstance(routings, list) or not routings:
            return {"ok": False, "changed": 0, "message": "В Happ нет сохранённых профилей маршрутизации."}
        changed = 0
        for r in routings:
            if not isinstance(r, dict):
                continue
            ps_list = list(r.get("proxySites") or [])
            for s in HAPP_PROXY_AI_SITES:
                if s not in ps_list:
                    ps_list.append(s)
            r["proxySites"] = ps_list
            r["domainStrategy"] = "AsIs"
            r["remoteDnsType"] = "DoH"
            r["remoteDnsDomain"] = "https://cloudflare-dns.com/dns-query"
            r["remoteDnsIp"] = "1.1.1.1"
            r["domesticDnsType"] = "DoH"
            r["domesticDnsDomain"] = "https://cloudflare-dns.com/dns-query"
            r["domesticDnsIp"] = "1.1.1.1"
            hosts = dict(r.get("dnsHosts") or {})
            hosts["cloudflare-dns.com"] = "1.1.1.1"
            hosts.pop("common.dot.dns.yandex.net", None)
            r["dnsHosts"] = hosts
            changed += 1
        _atomic_write_chrome_json(p, d)
        return {"ok": True, "changed": changed, "message": f"Happ routing.json обновлён ({changed} пров.)."}
    except Exception as e:
        return {"ok": False, "changed": 0, "message": f"Ошибка правки Happ routing.json: {e}"}


def auto_heal_happ_routing_if_idle() -> bool:
    if _is_process_running("happ.exe"):
        return False
    if not _happ_needs_dns_fix():
        return False
    res = _patch_happ_routing_file()
    return bool(res.get("ok"))


def _build_windows_doh_ps() -> str:
    """Генерирует PowerShell для включения строгого 1.1.1.1 DoH + NRPT (без UDP-фолбэка на 8.8.8.8!)."""
    adapters = detect_active_vpn_adapters()
    adapter_cmds = "\n".join(
        f"  Set-DnsClientServerAddress -InterfaceAlias '{_ps_q(a)}' -ServerAddresses @('1.1.1.1','1.0.0.1') -ErrorAction SilentlyContinue"
        for a in adapters
    )
    return (
        "  if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {\n"
        "    $dohCfg = @(\n"
        "      @{ Ip='1.1.1.1'; Tpl='https://cloudflare-dns.com/dns-query'; Fallback=$false },\n"
        "      @{ Ip='1.0.0.1'; Tpl='https://cloudflare-dns.com/dns-query'; Fallback=$false },\n"
        "      @{ Ip='8.8.8.8'; Tpl='https://dns.google/dns-query'; Fallback=$true }\n"
        "    )\n"
        "    foreach ($c in $dohCfg) {\n"
        "      $ex = Get-DnsClientDohServerAddress -ServerAddress $c.Ip -ErrorAction SilentlyContinue\n"
        "      if ($ex) {\n"
        "        Set-DnsClientDohServerAddress -ServerAddress $c.Ip -DohTemplate $c.Tpl -AllowFallbackToUdp $c.Fallback -AutoUpgrade $true -ErrorAction SilentlyContinue\n"
        "      } else {\n"
        "        Add-DnsClientDohServerAddress -ServerAddress $c.Ip -DohTemplate $c.Tpl -AllowFallbackToUdp $c.Fallback -AutoUpgrade $true -ErrorAction SilentlyContinue\n"
        "      }\n"
        "    }\n"
        "  }\n"
        # Безопасный NRPT: только строгие DoH-серверы 1.1.1.1/1.0.0.1 без открытого UDP-фолбэка на 8.8.8.8!
        # Чужие правила (например AG_UNLOCKER для cloudcode-pa) НЕ трогаем.
        "  Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'AIGuard_DoH' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }\n"
        "  Add-DnsClientNrptRule -Namespace '.' -NameServers @('1.1.1.1','1.0.0.1') -Comment 'AIGuard_DoH'\n"
        f"{adapter_cmds}\n"
        "  Clear-DnsClientCache -ErrorAction SilentlyContinue\n"
    )


def _enable_windows_system_doh() -> Dict[str, Any]:
    res = elevation.run_ps_admin(_build_windows_doh_ps(), timeout=35)
    if not res.get("ok"):
        return {"ok": False, "message": f"Не удалось включить системный DoH Windows: {res.get('error', 'нет прав UAC')}"}
    flush_dns()
    try:
        auto_heal_happ_routing_if_idle()
    except Exception:
        pass
    return {
        "ok": True,
        "message": "Системный DNS Windows переведён на строгий 1.1.1.1/1.0.0.1 DoH (NRPT, без UDP-утечек).",
    }


def _build_disable_windows_doh_ps() -> str:
    """Генерирует PowerShell для безопасного удаления только правила NRPT AIGuard_DoH."""
    return (
        "  Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Comment -eq 'AIGuard_DoH' } | "
        "ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }\n"
        "  Clear-DnsClientCache -ErrorAction SilentlyContinue\n"
    )


def disable_windows_system_doh() -> Dict[str, Any]:
    """Удаляет глобальное правило NRPT AIGuard_DoH, не затрагивая чужие правила (например AG_UNLOCKER)."""
    res = elevation.run_ps_admin(_build_disable_windows_doh_ps(), timeout=35)
    if not res.get("ok"):
        return {
            "ok": False,
            "message": f"Не удалось убрать правило DNS AIGuard_DoH: {res.get('error', 'нет прав UAC')}",
        }
    flush_dns()
    return {
        "ok": True,
        "message": "Обычный системный DNS возвращён (правило AIGuard_DoH удалено, кэш очищен).",
    }


def _enable_chrome_doh() -> Dict[str, Any]:
    if not _ensure_chrome_closed():
        return {"ok": False, "message": "Не удалось закрыть Chrome перед настройкой DoH"}
    ls = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data", "Local State")
    if not os.path.exists(ls):
        return {"ok": True, "message": "Кэш DNS Windows очищен (Google Chrome не найден)"}
    try:
        with open(ls, "r", encoding="utf-8") as f:
            data = json.load(f)
        doh = data.get("dns_over_https") or {}
        if doh.get("mode") == "secure" and doh.get("templates"):
            return {"ok": True, "message": "Безопасный DoH уже включён в Chrome, кэш DNS очищен"}
        data["dns_over_https"] = {
            "mode": "secure",
            "templates": "https://cloudflare-dns.com/dns-query",
        }
        _atomic_write_chrome_json(ls, data)
        return {"ok": True, "message": "Включён безопасный DoH DNS (Cloudflare) в Chrome и очищен кэш DNS"}
    except Exception as e:
        return {"ok": False, "message": f"Ошибка настройки DoH в Chrome: {e}"}


def _edit_single_chrome_profile(profile: str, fix_restore: bool, fix_lang: bool) -> Dict[str, Any]:
    prof = profile or "Default"
    pref = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data", prof, "Preferences")
    if not os.path.exists(pref):
        return {"ok": True, "changed": False, "message": f"Профиль Chrome ({prof}) не найден."}
    try:
        with open(pref, "r", encoding="utf-8") as f:
            data = json.load(f)
        changes: List[str] = []
        if fix_restore:
            sess = data.setdefault("session", {})
            if sess.get("restore_on_startup") != 5:
                sess["restore_on_startup"] = 5
                changes.append("отключено автовосстановление вкладок")
        if fix_lang:
            intl = data.setdefault("intl", {})
            if intl.get("accept_languages") != "en-US,en" or intl.get("selected_languages") != "en-US,en":
                intl["accept_languages"] = "en-US,en"
                intl["selected_languages"] = "en-US,en"
                changes.append("язык Accept-Language → en-US")
        if not changes:
            return {"ok": True, "changed": False, "message": f"Chrome ({prof}): изменений не требуется"}
        _atomic_write_chrome_json(pref, data)
        return {"ok": True, "changed": True, "message": f"Chrome ({prof}): " + ", ".join(changes)}
    except Exception as e:
        return {"ok": False, "changed": False, "message": f"Ошибка правки Chrome ({prof}): {e}"}


def _edit_chrome_prefs(
    profile: str,
    fix_restore: bool = False,
    fix_lang: bool = False,
    google_profile: str = "",
) -> Dict[str, Any]:
    if not _ensure_chrome_closed():
        return {"ok": False, "message": "Не удалось закрыть Chrome перед правкой профиля"}
    profiles = [profile or "Default"]
    if google_profile and google_profile not in profiles:
        profiles.append(google_profile)
    msgs: List[str] = []
    all_ok = True
    for prof in profiles:
        r = _edit_single_chrome_profile(prof, fix_restore=fix_restore, fix_lang=fix_lang)
        if not r["ok"]:
            all_ok = False
        if r.get("changed") or not r["ok"]:
            msgs.append(r["message"])
    if not msgs:
        return {"ok": True, "message": "Chrome: изменений не требуется"}
    return {"ok": all_ok, "message": " · ".join(msgs)}


def heal_vpn_connection(pause_watchdog_cb: Optional[Callable[[float], None]] = None) -> Dict[str, Any]:
    """Умное лечение VPN: запуск клиента или мягкий перезапуск HappService (с кулдауном 25 с)."""
    global _last_happ_restart_ts
    vpn_state = detect_vpn_state()
    if vpn_state.get("active"):
        return {"ok": True, "needs_manual_connect": False, "message": f"VPN уже активен ({', '.join(vpn_state['adapters'])})"}

    if pause_watchdog_cb:
        try:
            pause_watchdog_cb(12.0)
        except Exception:
            pass

    happ_running = _is_process_running("happ.exe")
    xray_running = _is_process_running("xray.exe")
    happ_exe = find_happ_exe()

    if not happ_running:
        auto_heal_happ_routing_if_idle()
        r = launch_vpn_client()
        return {
            "ok": bool(r.get("ok")),
            "needs_manual_connect": True,
            "message": r.get("message", "VPN-клиент запущен — подключи сервер."),
        }

    # Happ запущен, но туннеля нет (классический баг зависшего happd / xray!)
    if happ_exe and not xray_running and elevation.is_admin():
        now = time.monotonic()
        if (now - _last_happ_restart_ts) >= _HAPP_RESTART_COOLDOWN:
            _last_happ_restart_ts = now
            ps = "  Restart-Service -Name 'HappService' -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 600"
            res = elevation.run_ps_admin(ps, timeout=20)
            if res.get("ok"):
                return {
                    "ok": True,
                    "needs_manual_connect": True,
                    "message": "Перезапущен HappService — нажми «Подключить» в Happ (если не подключится сам).",
                }

    return {
        "ok": True,
        "needs_manual_connect": True,
        "message": "VPN-клиент открыт, но туннель выключен — подключи сервер, и я сразу пущу дальше.",
    }


def build_fix_plan(pf: Dict[str, Any], cfg: Dict[str, Any]) -> Dict[str, Any]:
    cur_tz = get_current_windows_tz()
    orig_tz = str(cfg.get("original_timezone") or "").strip()
    can_restore_tz = bool(orig_tz and cur_tz and cur_tz.lower() != orig_tz.lower())

    items: List[Dict[str, Any]] = []
    checks = {c.get("id"): c for c in (pf.get("checks") or []) if isinstance(c, dict)}
    launch_target = cfg.get("launch_target") or "chrome"

    vpn_chk = checks.get("vpn") or {}
    if vpn_chk.get("status") in ("fail", "warn"):
        vc = find_vpn_client()
        title = f"Запустить / восстановить {vc['name']}" if vc else "Проверить VPN-клиент"
        items.append({
            "id": "start_vpn",
            "title": title,
            "desc": "Активный VPN-маршрут не обнаружен.",
            "checked": True,
        })

    dns_chk = checks.get("dns") or {}
    dns_det = pf.get("dns_detail") or {}
    if dns_chk.get("status") == "warn":
        sys_ru = bool(dns_det.get("sys_is_ru"))
        doh_on = bool((dns_det.get("chrome_doh") or {}).get("ok"))
        doh_ru = bool(dns_det.get("doh_is_ru"))
        manage_sys_dns = bool(cfg.get("manage_system_dns", True))
        if sys_ru and manage_sys_dns:
            items.append({
                "id": "fix_happ_dns",
                "title": "Включить строгий системный DoH Windows (1.1.1.1)",
                "desc": "Переведёт DNS Windows (Antigravity и приложения) на шифрованный 1.1.1.1/1.0.0.1 DoH (NRPT) без UDP-утечек.",
                "checked": True,
            })
        elif doh_ru or not doh_on:
            items.append({
                "id": "flush_dns",
                "title": "Включить DoH в Chrome и сбросить кэш DNS" if not doh_on else "Сбросить кэш DNS Windows",
                "desc": "Переведёт DNS Chrome в шифрованный DoH через VPN и очистит системный кэш.",
                "checked": True,
            })

    cr_chk = checks.get("chrome_restore") or {}
    if launch_target == "chrome" and cr_chk.get("status") == "warn":
        items.append({
            "id": "chrome_restore",
            "title": "Отключить автовосстановление вкладок Chrome",
            "desc": f"Профиль {cfg.get('chrome_profile', 'Default')}: при запуске откроется пустая вкладка (Chrome закроется).",
            "checked": True,
        })

    tz_chk = checks.get("timezone") or {}
    target_tz = _resolve_target_win_tz(pf)
    if tz_chk.get("status") == "warn" and target_tz:
        items.append({
            "id": "sync_timezone",
            "title": "Подстроить часовой пояс Windows под IP",
            "desc": f"{cur_tz or 'текущий'} → {target_tz} (можно вернуть обратно в 1 клик).",
            "checked": True,
            "target_tz": target_tz,
        })

    lang_chk = checks.get("language") or {}
    if lang_chk.get("status") == "warn":
        items.append({
            "id": "chrome_lang",
            "title": "Сменить Accept-Language в Chrome на en-US",
            "desc": "Профили Chrome: сайты будут видеть en-US вместо ru.",
            "checked": False,
        })

    fw = pf.get("firewall") or {}
    if not fw.get("active"):
        items.append({
            "id": "enable_firewall",
            "title": "Включить Windows Firewall Kill-Switch",
            "desc": "Заблокирует прямой выход Antigravity, agy.exe и Claude в обход VPN (0 мс утечки).",
            "checked": True,
        })

    return {
        "items": items,
        "current_tz": cur_tz,
        "original_tz": orig_tz,
        "can_restore_tz": can_restore_tz,
    }


def apply_fixes(
    action_ids: List[str],
    pf: Dict[str, Any],
    cfg: Dict[str, Any],
    save_cfg_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    pause_watchdog_cb: Optional[Callable[[float], None]] = None,
) -> Dict[str, Any]:
    """Применяет список фиксов. Все админ-действия объединяются в ОДИН PowerShell-скрипт (0 или 1 UAC!)."""
    wanted = set(action_ids or [])
    results: List[Dict[str, Any]] = []

    if "start_vpn" in wanted:
        r = heal_vpn_connection(pause_watchdog_cb=pause_watchdog_cb)
        results.append({"id": "start_vpn", "ok": bool(r["ok"]), "message": r["message"], "needs_manual": r.get("needs_manual_connect", False)})

    # Собираем батч админских PowerShell-операций (0 UAC если уже админ, 1 UAC если нет!)
    admin_ps_parts: List[str] = []
    admin_meta: List[tuple[str, str]] = []

    if "fix_happ_dns" in wanted and bool(cfg.get("manage_system_dns", True)):
        admin_ps_parts.append(_build_windows_doh_ps())
        admin_meta.append(("fix_happ_dns", "Системный DNS переведён на строгий 1.1.1.1/1.0.0.1 DoH (NRPT)."))
    elif "fix_happ_dns" in wanted:
        results.append({
            "id": "fix_happ_dns",
            "ok": True,
            "message": "Системный DNS (NRPT) пропущен — отключено в настройках.",
        })

    if "enable_firewall" in wanted:
        inc_chrome = bool(cfg.get("firewall_include_chrome", False))
        inc_agy = bool(cfg.get("firewall_include_agy", True))
        fw_ps, progs, adapters = build_enable_firewall_ps(include_chrome=inc_chrome, include_agy=inc_agy)
        if fw_ps:
            admin_ps_parts.append(fw_ps)
            lbls = ", ".join(p["label"] for p in progs)
            admin_meta.append(("enable_firewall", f"Firewall Kill-Switch включён ({lbls})."))
        else:
            results.append({"id": "enable_firewall", "ok": False, "message": "Не найдены программы или адаптеры для Firewall KS."})

    target_tz = ""
    prev_tz = ""
    if "sync_timezone" in wanted:
        target_tz = _resolve_target_win_tz(pf)
        if target_tz:
            prev_tz = get_current_windows_tz()
            admin_ps_parts.append(_build_set_tz_ps(target_tz))
            admin_meta.append(("sync_timezone", f"Часовой пояс Windows → {target_tz}"))
        else:
            results.append({"id": "sync_timezone", "ok": False, "message": "Не удалось определить часовой пояс IP."})

    if admin_ps_parts:
        combined_ps = "\n".join(admin_ps_parts)
        adm_res = elevation.run_ps_admin(combined_ps, timeout=50)
        if adm_res.get("ok"):
            if "fix_happ_dns" in wanted and bool(cfg.get("manage_system_dns", True)):
                flush_dns()
                try:
                    auto_heal_happ_routing_if_idle()
                except Exception:
                    pass
            if "enable_firewall" in wanted:
                invalidate_firewall_cache()
            if "sync_timezone" in wanted and target_tz and prev_tz and not str(cfg.get("original_timezone") or "").strip():
                if save_cfg_cb:
                    save_cfg_cb({"original_timezone": prev_tz})
            for aid, ok_msg in admin_meta:
                results.append({"id": aid, "ok": True, "message": ok_msg})
        else:
            err = adm_res.get("error") or "отменено в UAC"
            for aid, _ in admin_meta:
                results.append({"id": aid, "ok": False, "message": f"Ошибка ({aid}): {err}"})

    if "flush_dns" in wanted:
        d = flush_dns()
        if (cfg.get("launch_target") or "chrome") == "chrome":
            c = _enable_chrome_doh()
            results.append({"id": "flush_dns", "ok": bool(c["ok"]), "message": c["message"]})
        else:
            results.append({"id": "flush_dns", "ok": d.get("status") == "ok", "message": d.get("message", "")})

    do_restore = "chrome_restore" in wanted
    do_lang = "chrome_lang" in wanted
    if do_restore or do_lang:
        r = _edit_chrome_prefs(
            str(cfg.get("chrome_profile") or "Default"),
            fix_restore=do_restore,
            fix_lang=do_lang,
            google_profile=str(cfg.get("google_chrome_profile") or ""),
        )
        results.append({"id": "chrome_prefs", "ok": bool(r["ok"]), "message": r["message"]})

    return {"ok": all(r.get("ok") for r in results) if results else True, "results": results}


def restore_original_timezone(cfg: Dict[str, Any]) -> Dict[str, Any]:
    orig = str(cfg.get("original_timezone") or "").strip()
    if not orig:
        return {"ok": False, "message": "Исходный часовой пояс не сохранён (пояс не менялся через AI Guard)."}
    cur = get_current_windows_tz()
    if cur and cur.lower() == orig.lower():
        return {"ok": True, "message": f"Часовой пояс уже {orig}"}
    return set_windows_tz(orig)


class AutoHealEngine:
    """Цикличный движок автопочинки для Простого режима AI Guard v6.0.

    Логика:
    - Проверяет систему и сеть -> находит все проблемы -> чинит разом -> перепроверяет.
    - Не спамит бесконечно на один и тот же сломанный фикс (лимит 2 попытки на action_id).
    - При ожидании VPN или смене сервера (Pin) остаётся в живом ожидании и сразу пускает,
      как только всё стало зелёным.
    """

    def __init__(
        self,
        get_cfg: Callable[[], Dict[str, Any]],
        run_check_fn: Callable[[bool], Dict[str, Any]],
        apply_fixes_fn: Callable[[List[str], Dict[str, Any]], Dict[str, Any]],
        on_update: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self._get_cfg = get_cfg
        self._run_check = run_check_fn
        self._apply_fixes = apply_fixes_fn
        self._on_update = on_update

        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._webrtc_leaked: Optional[bool] = None

        self._state: Dict[str, Any] = {
            "running": False,
            "phase": "idle",  # idle | checking | healing | waiting_vpn | waiting_manual | waiting_network | ready | stopped
            "cycle": 0,
            "max_cycles": 12,
            "message": "Готов к проверке",
            "score": None,
            "verdict": "",
            "pills": {"vpn": "pending", "dns": "pending", "firewall": "pending", "watchdog": "pending"},
            "log": [],
            "last_pf": None,
            "can_restore_tz": False,
            "original_tz": "",
        }

    def set_webrtc_leaked(self, leaked: bool) -> None:
        with self._lock:
            self._webrtc_leaked = bool(leaked)

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            out = dict(self._state)
            out["pills"] = dict(self._state["pills"])
            out["log"] = list(self._state["log"])
            return out

    def _push_log(self, kind: str, text: str) -> None:
        ts = time.strftime("%H:%M:%S")
        with self._lock:
            log = self._state["log"]
            log.append({"ts": ts, "kind": kind, "text": text})
            if len(log) > 12:
                self._state["log"] = log[-12:]

    def _emit(self) -> None:
        if self._on_update:
            try:
                self._on_update(self.get_state())
            except Exception:
                pass

    def _pills_from_pf(self, pf: Dict[str, Any]) -> Dict[str, str]:
        checks = {c.get("id"): c for c in (pf.get("checks") or []) if isinstance(c, dict)}
        vpn_ok = (checks.get("vpn") or {}).get("status") == "pass"
        dns_st = (checks.get("dns") or {}).get("status")
        dns_pill = "ok" if dns_st == "pass" else ("warn" if dns_st == "warn" else "unknown")
        fw_pill = "ok" if (pf.get("firewall") or {}).get("active") else "warn"
        wd = pf.get("watchdog") or {}
        if not wd.get("enabled"):
            wd_pill = "warn"
        elif wd.get("state") == "armed":
            wd_pill = "ok"
        elif wd.get("state") == "triggered":
            wd_pill = "bad"
        else:
            wd_pill = "warn"
        return {
            "vpn": "ok" if vpn_ok else "bad",
            "dns": dns_pill,
            "firewall": fw_pill,
            "watchdog": wd_pill,
        }

    def start(self) -> None:
        self.stop(wait=True)
        self._stop_evt.clear()
        with self._lock:
            cfg = self._get_cfg()
            self._webrtc_leaked = None
            self._state.update({
                "running": True,
                "phase": "checking",
                "cycle": 0,
                "max_cycles": int(cfg.get("auto_heal_max_cycles", 12)),
                "message": "Запускаю автопроверку…",
                "log": [],
            })
        self._emit()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="AutoHealEngine")
        self._thread.start()

    def stop(self, wait: bool = False) -> None:
        self._stop_evt.set()
        th = self._thread
        if wait and th and th.is_alive():
            th.join(timeout=2.0)
        with self._lock:
            if self._state["running"]:
                self._state["running"] = False
                if self._state["phase"] not in ("ready",):
                    self._state["phase"] = "stopped"
                    self._state["message"] = "Цикл автопочинки остановлен"
        self._emit()

    def _allowed_fix_ids(self, plan_items: List[Dict[str, Any]], cfg: Dict[str, Any], attempts: Dict[str, int]) -> List[str]:
        flag_map = {
            "start_vpn": "auto_heal_fix_vpn",
            "fix_happ_dns": "auto_heal_fix_dns",
            "flush_dns": "auto_heal_fix_dns",
            "enable_firewall": "auto_heal_fix_firewall",
            "sync_timezone": "auto_heal_fix_tz",
            "chrome_restore": "auto_heal_fix_chrome",
            "chrome_lang": "auto_heal_fix_chrome",
        }
        chosen: List[str] = []
        for it in plan_items:
            aid = str(it.get("id") or "")
            if not aid:
                continue
            # Язык Chrome меняем только если явно отмечен в плане
            if aid == "chrome_lang" and not it.get("checked"):
                continue
            # Глобальный NRPT DoH не трогаем, если отключено в настройках (например на ноутбуке)
            if aid == "fix_happ_dns" and not bool(cfg.get("manage_system_dns", True)):
                continue
            cfg_flag = flag_map.get(aid)
            if cfg_flag and not cfg.get(cfg_flag, True):
                continue
            # Для обычных фиксов лимит 2 попытки; VPN можно ждать/пробовать чаще (кулдаун внутри heal_vpn_connection)
            max_tries = 100 if aid == "start_vpn" else 2
            if attempts.get(aid, 0) < max_tries:
                chosen.append(aid)
        return chosen

    def _run_loop(self) -> None:
        attempts: Dict[str, int] = {}
        cycle = 0
        non_vpn_cycles = 0

        while not self._stop_evt.is_set():
            cfg = self._get_cfg()
            max_cycles = max(1, int(cfg.get("auto_heal_max_cycles", 12)))
            interval = max(1.0, float(cfg.get("auto_heal_interval_sec", 2.5)))
            cycle += 1

            with self._lock:
                self._state["cycle"] = cycle
                self._state["max_cycles"] = max_cycles
                self._state["phase"] = "checking"
                self._state["message"] = f"Проверка системы (цикл {cycle})…"
            self._emit()

            try:
                pf = self._run_check(cycle > 1)
            except Exception as e:
                self._push_log("err", f"Ошибка проверки: {e}")
                with self._lock:
                    self._state["phase"] = "waiting_network"
                    self._state["message"] = "Нет ответа от сети — повторю попытку…"
                self._emit()
                if self._stop_evt.wait(3.5):
                    break
                continue

            plan = pf.get("fix_plan") or {}
            plan_items = plan.get("items") or []
            verdict = str(pf.get("verdict") or "")
            score = pf.get("composite_score")
            pills = self._pills_from_pf(pf)
            pin = pf.get("pin") or {}
            google_exit = pf.get("google_exit") or {}
            claude_exit = pf.get("claude_exit") or {}
            vpn_ok = pills["vpn"] == "ok"

            with self._lock:
                self._state["score"] = score
                self._state["verdict"] = verdict
                self._state["pills"] = pills
                self._state["last_pf"] = pf
                self._state["can_restore_tz"] = bool(plan.get("can_restore_tz"))
                self._state["original_tz"] = str(plan.get("original_tz") or "")
                webrtc_bad = bool(self._webrtc_leaked)

            # Проверяем: все ли автоматические проверки зелёные?
            fixable_now = self._allowed_fix_ids(plan_items, cfg, attempts)

            if verdict == "safe" and not webrtc_bad and (pills["firewall"] == "ok" or not cfg.get("auto_heal_fix_firewall", True)):
                self._push_log("ok", f"Всё чисто ({score}/100) — доступ открыт!")
                with self._lock:
                    self._state["running"] = False
                    self._state["phase"] = "ready"
                    self._state["message"] = "Всё готово — можно работать!"
                self._emit()
                return

            # Если есть автоматические проблемы — чиним их разом!
            if fixable_now:
                # Если проблема ТОЛЬКО в ожидании VPN — не жжём счётчик не-VPN циклов
                only_vpn = fixable_now == ["start_vpn"]
                if not only_vpn:
                    non_vpn_cycles += 1
                    if non_vpn_cycles > max_cycles:
                        self._push_log("warn", f"Достигнут лимит попыток ({max_cycles}). Проверь настройки вручную.")
                        with self._lock:
                            self._state["running"] = False
                            self._state["phase"] = "waiting_manual"
                            self._state["message"] = pf.get("verdict_subtitle") or "Не удалось починить автоматически."
                        self._emit()
                        return

                for aid in fixable_now:
                    attempts[aid] = attempts.get(aid, 0) + 1

                if only_vpn:
                    # Не дёргаем start_vpn каждую секунду — только на первом цикле или раз в 10 циклов
                    if attempts.get("start_vpn", 0) == 1 or cycle % 10 == 0:
                        with self._lock:
                            self._state["phase"] = "healing"
                            self._state["message"] = "Восстанавливаю VPN…"
                        self._emit()
                        fix_res = self._apply_fixes(["start_vpn"], pf)
                        for r in fix_res.get("results") or []:
                            self._push_log("info" if r.get("ok") else "err", str(r.get("message") or ""))
                    with self._lock:
                        self._state["phase"] = "waiting_vpn"
                        self._state["message"] = "Жду подключения VPN-туннеля… (как только подключится, сам пущу дальше)"
                    self._emit()
                    if self._stop_evt.wait(3.0):
                        break
                    continue

                labels = ", ".join(fixable_now)
                with self._lock:
                    self._state["phase"] = "healing"
                    self._state["message"] = f"Чиню автоматически ({len(fixable_now)} шт.)…"
                self._push_log("info", f"Цикл {cycle}: исправляю {labels}")
                self._emit()

                fix_res = self._apply_fixes(fixable_now, pf)
                for r in fix_res.get("results") or []:
                    self._push_log("ok" if r.get("ok") else "warn", str(r.get("message") or ""))

                # После починки сразу перепроверяем через короткую паузу
                if self._stop_evt.wait(interval):
                    break
                continue

            # Автофиксов больше нет — определяем, что мешает (ручное действие)
            if not claude_exit.get("reachable") and not vpn_ok:
                phase = "waiting_vpn"
                msg = "VPN не подключён — включи свой сервер, я сразу проверю и открою доступ."
            elif not claude_exit.get("reachable"):
                phase = "waiting_network"
                msg = "Нет ответа от claude.ai — проверяю соединение каждые 4 с…"
            elif pin.get("violated"):
                phase = "waiting_manual"
                reasons = "; ".join(pin.get("reasons") or [])
                msg = f"Несовпадение сервера: {reasons}. Переключи сервер в VPN."
            elif google_exit.get("geo_blocked"):
                phase = "waiting_manual"
                msg = "Google видит заблокированный регион — смени локацию сервера в VPN."
            elif webrtc_bad:
                phase = "waiting_manual"
                msg = "Обнаружена утечка WebRTC UDP — проверь режим TUN в VPN."
            elif verdict == "safe":
                # Все критичные проверки зелёные, Firewall уже пробовали или отключён пользователем
                self._push_log("ok", f"Готово ({score}/100) — можно открывать!")
                with self._lock:
                    self._state["running"] = False
                    self._state["phase"] = "ready"
                    self._state["message"] = "Всё готово — можно работать!"
                self._emit()
                return
            elif (
                verdict == "caution"
                and not bool(cfg.get("manage_system_dns", True))
                and vpn_ok
                and claude_exit.get("reachable")
                and not pin.get("violated")
                and not google_exit.get("geo_blocked")
                and not webrtc_bad
                and bool((pf.get("dns_detail") or {}).get("sys_is_ru"))
                and not bool((pf.get("dns_detail") or {}).get("doh_is_ru"))
                and (pills["firewall"] == "ok" or not cfg.get("auto_heal_fix_firewall", True))
                and not any(
                    isinstance(d, dict) and d.get("tier") in ("critical", "important") and "DNS" not in str(d.get("label") or "")
                    for d in (pf.get("deductions") or [])
                )
            ):
                self._push_log("ok", f"Готово ({score}/100) — системный DNS пропущен по настройке.")
                with self._lock:
                    self._state["running"] = False
                    self._state["phase"] = "ready"
                    self._state["message"] = "Всё готово (системный DNS не меняется)."
                self._emit()
                return
            else:
                phase = "waiting_manual"
                msg = pf.get("verdict_subtitle") or "Нужно ручное действие (открой Расширенный режим)."

            with self._lock:
                self._state["phase"] = phase
                self._state["message"] = msg
            if cycle == 1 or cycle % 5 == 0:
                self._push_log("warn", msg)
            self._emit()

            non_vpn_cycles += 1
            if non_vpn_cycles > max_cycles:
                with self._lock:
                    self._state["running"] = False
                self._emit()
                return

            if self._stop_evt.wait(3.8):
                break
