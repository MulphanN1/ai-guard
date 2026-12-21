"""Проверка сети, IP, Google/Antigravity API, DNS/NRPT, профилей Chrome и скоринга.

Ключевые улучшения v6.0:
- Параллельный опрос cloudcode-pa и generativelanguage (фикс скачков 66 <-> 91).
- Чтение NRPT-правил напрямую из реестра (<1 мс, видит AG_UNLOCKER и AIGuard_DoH).
- Кэш репутации IP на 5 минут для быстрых циклов автопочинки (~1 с вместо 5-7 с).
- Проверка обоих профилей Chrome (Claude + Google).
- Реальная детекция VPN-маршрута через watchdog.detect_vpn_state() (игнор Radmin/Teredo).
"""
from __future__ import annotations

import concurrent.futures
import ctypes
import http.cookiejar
import ipaddress
import json
import locale
import os
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import winreg
from ctypes import wintypes as wt
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from config_manager import append_history, load_history
from firewall_killswitch import get_firewall_status
from killswitch import scan_processes
from watchdog import detect_vpn_state

BLOCKED_COUNTRIES = {
    "RU": "Россия",
    "BY": "Беларусь",
    "CN": "Китай",
    "HK": "Гонконг",
    "MO": "Макао",
    "IR": "Иран",
    "KP": "КНДР",
    "SY": "Сирия",
    "CU": "Куба",
    "VE": "Венесуэла",
    "AF": "Афганистан",
    "MM": "Мьянма",
    "SD": "Судан",
    "SS": "Южный Судан",
    "LY": "Ливия",
    "SO": "Сомали",
    "YE": "Йемен",
    "CF": "ЦАР",
    "CD": "ДР Конго",
    "ER": "Эритрея",
    "ET": "Эфиопия",
    "ML": "Мали",
    "NI": "Никарагуа",
}

COUNTRY_NAMES_RU = {
    "IT": "Италия",
    "NL": "Нидерланды",
    "DE": "Германия",
    "US": "США",
    "GB": "Великобритания",
    "FR": "Франция",
    "FI": "Финляндия",
    "SE": "Швеция",
    "PL": "Польша",
    "CH": "Швейцария",
    "AT": "Австрия",
    "CZ": "Чехия",
    "ES": "Испания",
    "PT": "Португалия",
    "JP": "Япония",
    "SG": "Сингапур",
    "CA": "Канада",
    "IE": "Ирландия",
    "LV": "Латвия",
    "LT": "Литва",
    "EE": "Эстония",
    "KZ": "Казахстан",
    "TR": "Турция",
    "UA": "Украина",
    "NO": "Норвегия",
    "BE": "Бельгия",
    "DK": "Дания",
    "RO": "Румыния",
    "BG": "Болгария",
    "HU": "Венгрия",
    "SK": "Словакия",
    "SI": "Словения",
    "HR": "Хорватия",
    "RS": "Сербия",
    "GR": "Греция",
    "CY": "Кипр",
    "LU": "Люксембург",
    "IS": "Исландия",
    "MT": "Мальта",
    "AL": "Албания",
    "MD": "Молдова",
    "GE": "Грузия",
    "AM": "Армения",
    "AZ": "Азербайджан",
    "UZ": "Узбекистан",
    "IL": "Израиль",
    "AE": "ОАЭ",
    "AU": "Австралия",
    "NZ": "Новая Зеландия",
    "KR": "Южная Корея",
    "TW": "Тайвань",
    "IN": "Индия",
    "TH": "Таиланд",
    "VN": "Вьетнам",
    "MY": "Малайзия",
    "ID": "Индонезия",
    "BR": "Бразилия",
    "MX": "Мексика",
    "AR": "Аргентина",
    "CL": "Чили",
    "ZA": "ЮАР",
    "RU": "Россия",
    "BY": "Беларусь",
    "CN": "Китай",
    "HK": "Гонконг",
}

FACTOR_RU_MAP = {
    "proxy": "IP помечен как прокси / VPN",
    "vpn": "Сеть принадлежит VPN-провайдеру",
    "vpn_name": "Название провайдера соответствует VPN",
    "hosting": "Датацентр / хостинг-провайдер (не домашний IP)",
    "hosting_name": "Провайдер похож на датацентр / облако",
    "datacenter": "Датацентр / серверный IP",
    "cloud": "Облачная инфраструктура",
    "tor": "Выходной узел сети Tor",
    "abuse": "Найдены записи злоупотреблений (Abuse)",
    "crawler": "Обнаружена активность ботов / краулеров",
    "noPtr": "Отсутствует обратная DNS-запись (PTR/rDNS)",
    "no_ptr": "Отсутствует обратная DNS-запись (PTR/rDNS)",
    "ptr": "Обратная DNS-запись (PTR)",
    "dnsbl": "Проверка по чёрным спискам DNSBL",
    "mobile": "Мобильный оператор",
    "residential": "Домашний (резидентный) IP",
}

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_SSL_LOCK = threading.Lock()
_SSL_CTX: Optional[ssl.SSLContext] = None

_STATUS_LOCK = threading.Lock()
_STATUS_CACHE: Tuple[float, Optional[Dict[str, Any]]] = (0.0, None)

_REP_LOCK = threading.Lock()
_REP_CACHE_TTL = 300.0
_REP_CACHE: Dict[str, Any] = {
    "ts": 0.0,
    "key": ("", ""),
    "net_coffee": None,
    "ipnet_coffee": None,
    "ipwho": None,
    "general_net_coffee": None,
    "google_gl": "",
}


def invalidate_reputation_cache() -> None:
    with _REP_LOCK:
        _REP_CACHE["ts"] = 0.0
        _REP_CACHE["key"] = ("", "")


def _get_ssl_ctx() -> ssl.SSLContext:
    global _SSL_CTX
    if _SSL_CTX is None:
        with _SSL_LOCK:
            if _SSL_CTX is None:
                _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX


def _http_get(
    url: str,
    timeout: float = 4.5,
    extra_headers: Optional[Dict[str, str]] = None,
    use_cookies: bool = False,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers)
    try:
        if use_cookies:
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                urllib.request.HTTPSHandler(context=_get_ssl_ctx()),
            )
            resp = opener.open(req, timeout=timeout)
        elif url.startswith("https://"):
            resp = urllib.request.urlopen(req, timeout=timeout, context=_get_ssl_ctx())
        else:
            resp = urllib.request.urlopen(req, timeout=timeout)
        with resp:
            body = resp.read(65536).decode("utf-8", errors="replace")
            return {
                "ok": True,
                "status": int(getattr(resp, "status", 200)),
                "body": body,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
                "error": "",
            }
    except urllib.error.HTTPError as e:
        try:
            body = e.read(4096).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return {
            "ok": False,
            "status": int(e.code),
            "body": body,
            "latency_ms": int((time.perf_counter() - t0) * 1000),
            "error": f"HTTP {e.code}",
        }
    except Exception as e:
        return {
            "ok": False,
            "status": 0,
            "body": "",
            "latency_ms": int((time.perf_counter() - t0) * 1000),
            "error": str(e),
        }


def _parse_cf_trace(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _ip_version(ip_str: str) -> str:
    try:
        return f"IPv{ipaddress.ip_address((ip_str or '').strip()).version}"
    except Exception:
        return ""


def _country_label(code: str, fallback_name: str = "") -> str:
    c = (code or "").upper()
    return COUNTRY_NAMES_RU.get(c) or fallback_name or c or "Неизвестно"


def _probe_cf_trace(url: str) -> Dict[str, Any]:
    r = _http_get(url, timeout=4.5)
    if r["status"] == 200 and "ip=" in (r["body"] or ""):
        kv = _parse_cf_trace(r["body"])
        ip = kv.get("ip", "")
        return {
            "ok": True,
            "status": 200,
            "latency_ms": r["latency_ms"],
            "ip": ip,
            "ip_version": _ip_version(ip),
            "loc": (kv.get("loc") or "").upper(),
            "colo": (kv.get("colo") or "").upper(),
            "warp": (kv.get("warp") or "").lower() == "on",
            "tls": kv.get("tls", ""),
            "error": "",
        }
    return {
        "ok": False,
        "status": r["status"],
        "latency_ms": r["latency_ms"],
        "ip": "",
        "ip_version": "",
        "loc": "",
        "colo": "",
        "warp": False,
        "tls": "",
        "error": r["error"] or f"HTTP {r['status']}",
    }


def _probe_ipv4_fallback() -> Dict[str, Any]:
    r = _http_get("https://ipv4.icanhazip.com/", timeout=3.8)
    ip = (r["body"] or "").strip()
    if r["status"] == 200 and _ip_version(ip) == "IPv4":
        return {"ok": True, "ip": ip, "latency_ms": r["latency_ms"]}
    return {"ok": False, "ip": "", "latency_ms": r["latency_ms"], "error": r["error"]}


def _probe_google_services(cached_gl: str = "") -> Dict[str, Any]:
    """Опрашивает все Google-сервисы ПОЛНОСТЬЮ параллельно (без блокировки cloudcode-pa)."""

    def _check_gemini() -> Dict[str, Any]:
        r = _http_get(
            "https://gemini.google.com/",
            timeout=6.0,
            extra_headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            },
            use_cookies=True,
        )
        low = (r["body"] or "").lower()
        markers = (
            "isn't currently supported in your country",
            "not currently supported in your country",
            "not available in your country",
            "gemini is not available",
            "region is not supported",
        )
        geo_blocked = any(m in low for m in markers)
        ok = (200 <= r["status"] < 400) and not geo_blocked
        return {
            "ok": ok,
            "status": r["status"],
            "latency_ms": r["latency_ms"],
            "geo_blocked": geo_blocked,
            "error": "Регион заблокирован Gemini" if geo_blocked else r["error"],
        }

    def _check_antigravity_web() -> Dict[str, Any]:
        r = _http_get("https://antigravity.google/", timeout=4.5)
        ok = 200 <= r["status"] < 400
        return {"ok": ok, "status": r["status"], "latency_ms": r["latency_ms"], "error": r["error"]}

    def _check_single_api(url: str) -> Dict[str, Any]:
        r = _http_get(url, timeout=4.0)
        ok = r["status"] > 0 and r["status"] < 500
        return {"ok": ok, "status": r["status"], "latency_ms": r["latency_ms"], "error": r["error"], "url": url}

    def _check_google_gl() -> Dict[str, Any]:
        if cached_gl:
            return {"ok": True, "gl": cached_gl, "latency_ms": 0, "error": ""}
        r = _http_get(
            "https://www.youtube.com/",
            timeout=4.5,
            extra_headers={"Accept-Language": "en-US,en;q=0.9"},
        )
        m = re.search(r'"GL"\s*:\s*"([A-Z]{2})"', r["body"] or "")
        gl = m.group(1).upper() if m else ""
        return {"ok": 200 <= r["status"] < 400, "gl": gl, "latency_ms": r["latency_ms"], "error": r["error"]}

    def _safe_res(fut: concurrent.futures.Future, fallback: Dict[str, Any], t_sec: float) -> Dict[str, Any]:
        try:
            return fut.result(timeout=t_sec)
        except Exception:
            return dict(fallback)

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=5)
    try:
        f_gem = ex.submit(_check_gemini)
        f_web = ex.submit(_check_antigravity_web)
        f_cc = ex.submit(_check_single_api, "https://cloudcode-pa.googleapis.com/")
        f_gen = ex.submit(_check_single_api, "https://generativelanguage.googleapis.com/")
        f_gl = ex.submit(_check_google_gl)

        gem = _safe_res(
            f_gem,
            {"ok": False, "status": 0, "latency_ms": 0, "geo_blocked": False, "error": "Таймаут"},
            6.5,
        )
        web = _safe_res(f_web, {"ok": False, "status": 0, "latency_ms": 0, "error": "Таймаут"}, 5.0)
        cc = _safe_res(f_cc, {"ok": False, "status": 0, "latency_ms": 0, "error": "Таймаут"}, 4.5)
        gen = _safe_res(f_gen, {"ok": False, "status": 0, "latency_ms": 0, "error": "Таймаут"}, 4.5)
        gl_res = _safe_res(f_gl, {"ok": False, "gl": "", "latency_ms": 0, "error": "Таймаут DNS/сети"}, 5.0)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    # Ключевой фикс 66<->91: Antigravity API считается рабочим, если ЛЮБОЙ из двух эндпоинтов ответил.
    if cc["ok"]:
        api = {
            "ok": True,
            "status": cc["status"],
            "latency_ms": cc["latency_ms"],
            "error": "",
            "cloudcode_ok": True,
            "generativelanguage_ok": gen["ok"],
        }
    elif gen["ok"]:
        api = {
            "ok": True,
            "status": gen["status"],
            "latency_ms": gen["latency_ms"],
            "error": "cloudcode-pa медленный/таймаут (проверь ag_dns/NRPT)",
            "cloudcode_ok": False,
            "generativelanguage_ok": True,
        }
    else:
        api = {
            "ok": False,
            "status": cc["status"] or gen["status"],
            "latency_ms": max(cc["latency_ms"], gen["latency_ms"]),
            "error": cc["error"] or gen["error"] or "Нет ответа от Google API",
            "cloudcode_ok": False,
            "generativelanguage_ok": False,
        }

    gl = (gl_res.get("gl") or "").upper()
    geo_blocked = bool(gem.get("geo_blocked")) or (gl in BLOCKED_COUNTRIES)
    all_ok = bool(gem.get("ok")) and bool(api.get("ok")) and not geo_blocked

    return {
        "ok": all_ok,
        "google_gl": gl,
        "google_gl_ru": _country_label(gl) if gl else "",
        "geo_blocked": geo_blocked,
        "gemini": gem,
        "antigravity_web": web,
        "antigravity_api": api,
    }


def _inspect_nrpt_registry() -> Dict[str, Any]:
    """Читает NRPT-правила из реестра Windows (<1 мс, без PowerShell)."""
    aiguard_doh = False
    ag_unlocker_rules: List[str] = []
    other_rules: List[str] = []
    path = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as root:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub_name) as sk:
                        comment = ""
                        ns = ""
                        servers = ""
                        try:
                            comment, _ = winreg.QueryValueEx(sk, "Comment")
                        except FileNotFoundError:
                            pass
                        try:
                            val, _ = winreg.QueryValueEx(sk, "Name")
                            ns = ",".join(val) if isinstance(val, list) else str(val)
                        except FileNotFoundError:
                            pass
                        try:
                            val, _ = winreg.QueryValueEx(sk, "GenericDNSServers")
                            servers = str(val)
                        except FileNotFoundError:
                            pass
                        c_str = str(comment or "")
                        if c_str == "AIGuard_DoH" or (ns == "." and "1.1.1.1" in servers):
                            aiguard_doh = True
                        elif "AG_UNLOCKER" in c_str.upper() or "127.0.0.53" in servers:
                            ag_unlocker_rules.append(ns or c_str)
                        elif ns:
                            other_rules.append(ns)
                except Exception:
                    continue
    except Exception:
        pass
    return {
        "aiguard_doh_active": aiguard_doh,
        "ag_unlocker_rules": ag_unlocker_rules,
        "has_ag_unlocker": bool(ag_unlocker_rules),
        "other_rules": other_rules,
    }


def _get_chrome_doh_template() -> str:
    ls = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data", "Local State")
    if not os.path.exists(ls):
        return ""
    try:
        with open(ls, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        doh = data.get("dns_over_https") or {}
        if doh.get("mode") == "secure":
            return str(doh.get("templates") or "")
    except Exception:
        pass
    return ""


def _probe_edns(use_chrome_doh: bool = False) -> Dict[str, Any]:
    tok = secrets.token_hex(8)
    host = f"{tok}.edns.ip-api.com"
    t0 = time.perf_counter()
    try:
        if use_chrome_doh:
            tpl = _get_chrome_doh_template().lower()
            if "cloudflare" in tpl or "1.1.1.1" in tpl:
                url = f"https://cloudflare-dns.com/dns-query?name={host}&type=A"
            else:
                url = f"https://dns.google/resolve?name={host}&type=A"
            r = _http_get(url, timeout=3.8, extra_headers={"Accept": "application/dns-json"})
            if r["status"] != 200:
                return {"ok": False, "ip": "", "geo": "", "country_hint": "", "latency_ms": r["latency_ms"], "error": r["error"]}
            data = json.loads(r["body"])
            ans = data.get("Answer") or []
            ip_val = next((a.get("data") for a in ans if a.get("type") == 1 and a.get("data")), "")
            if not ip_val:
                return {"ok": False, "ip": "", "geo": "", "country_hint": "", "latency_ms": r["latency_ms"], "error": "Нет ответа A"}
            r2 = _http_get(f"http://{host}/json", timeout=3.5)
            geo = ""
            if r2["status"] == 200:
                j2 = json.loads(r2["body"])
                dns = j2.get("dns") or {}
                geo = str(dns.get("geo") or "")
            hint = geo.split(" - ")[0].strip() if geo else ""
            return {
                "ok": True,
                "ip": ip_val,
                "geo": (geo + " (DoH)") if geo else "DoH",
                "country_hint": hint,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
            }
        r = _http_get(f"http://{host}/json", timeout=4.2)
        if r["status"] != 200:
            return {"ok": False, "ip": "", "geo": "", "country_hint": "", "latency_ms": r["latency_ms"], "error": r["error"]}
        data = json.loads(r["body"])
        dns = data.get("dns") or {}
        geo = str(dns.get("geo") or "")
        ip_val = str(dns.get("ip") or "")
        hint = geo.split(" - ")[0].strip() if geo else ""
        return {
            "ok": bool(geo or ip_val),
            "ip": ip_val,
            "geo": geo,
            "country_hint": hint,
            "latency_ms": int((time.perf_counter() - t0) * 1000),
        }
    except Exception as e:
        return {"ok": False, "ip": "", "geo": "", "country_hint": "", "latency_ms": int((time.perf_counter() - t0) * 1000), "error": str(e)}


def _probe_anthropic_status() -> Dict[str, Any]:
    now = time.monotonic()
    with _STATUS_LOCK:
        ts, cached = _STATUS_CACHE
        if cached and (now - ts) < 60.0:
            return dict(cached)

    r = _http_get("https://status.anthropic.com/api/v2/status.json", timeout=4.0)
    desc_map = {
        "none": "Все сервисы Claude работают штатно",
        "minor": "Небольшие сбои на стороне Anthropic",
        "major": "Крупный сбой на стороне Anthropic",
        "critical": "Критический сбой серверов Anthropic",
    }
    res: Optional[Dict[str, Any]] = None
    if r["status"] == 200:
        try:
            d = json.loads(r["body"])
            st = d.get("status") or {}
            ind = str(st.get("indicator") or "none").lower()
            res = {
                "ok": True,
                "indicator": ind,
                "description": st.get("description") or "All Systems Operational",
                "description_ru": desc_map.get(ind, "Есть инциденты на стороне Claude"),
                "latency_ms": r["latency_ms"],
                "source": "status.claude.com",
            }
        except Exception:
            pass
    if res is None:
        r2 = _http_get(
            "https://ip.net.coffee/claude/status.json",
            timeout=4.0,
            extra_headers={"Referer": "https://ip.net.coffee/claude/"},
        )
        if r2["status"] == 200:
            try:
                d = json.loads(r2["body"])
                ind = str(d.get("overall_indicator") or d.get("overall") or "none").lower()
                res = {
                    "ok": True,
                    "indicator": ind,
                    "description": "",
                    "description_ru": desc_map.get(ind, "Есть инциденты на стороне Claude"),
                    "latency_ms": r2["latency_ms"],
                    "source": "ip.net.coffee",
                }
            except Exception:
                pass
    if res is None:
        res = {
            "ok": False,
            "indicator": "unknown",
            "description": "Статус серверов недоступен",
            "description_ru": "Не удалось получить статус",
            "latency_ms": r["latency_ms"],
            "source": "",
        }
    with _STATUS_LOCK:
        globals()["_STATUS_CACHE"] = (now, dict(res))
    return res


def _probe_net_coffee(ip_str: str) -> Dict[str, Any]:
    if not ip_str:
        return {"ok": False, "error": "Нет IP"}
    q = urllib.parse.quote(ip_str, safe=":")
    r = _http_get(
        f"https://ip.net.coffee/api/iprisk/{q}",
        timeout=5.0,
        extra_headers={"Referer": "https://ip.net.coffee/claude/"},
    )
    if r["status"] != 200:
        return {"ok": False, "latency_ms": r["latency_ms"], "error": r["error"] or f"HTTP {r['status']}"}
    try:
        d = json.loads(r["body"])
        ai = d.get("ai_verdict") or {}
        return {
            "ok": True,
            "latency_ms": r["latency_ms"],
            "trust_score": d.get("trust_score"),
            "country": d.get("country") or "",
            "country_code": str(d.get("country_code") or d.get("countryCode") or "").upper(),
            "region": d.get("region") or "",
            "city": d.get("city") or "",
            "timezone": d.get("timezone") or "",
            "asn": d.get("asn") or "",
            "org": d.get("org") or d.get("asOrganization") or d.get("company_name") or "",
            "company_type": d.get("company_type") or d.get("asn_kind") or "",
            "is_datacenter": bool(d.get("is_datacenter")),
            "is_residential": bool(d.get("is_residential") or d.get("isResidential")),
            "is_vpn": bool(d.get("is_vpn")),
            "is_proxy": bool(d.get("is_proxy")),
            "is_tor": bool(d.get("is_tor")),
            "is_crawler": bool(d.get("is_crawler")),
            "is_abuser": bool(d.get("is_abuser")),
            "is_mobile": bool(d.get("is_mobile")),
            "abuser_score": d.get("abuser_score") or "",
            "rpki_status": d.get("rpki_status") or "",
            "ai_label": ai.get("label") or "",
            "ai_confidence": ai.get("confidence") or "",
        }
    except Exception as e:
        return {"ok": False, "latency_ms": r["latency_ms"], "error": str(e)}


def _probe_ipnet_coffee(ip_str: str) -> Dict[str, Any]:
    if not ip_str:
        return {"ok": False, "error": "Нет IP"}
    q = urllib.parse.quote(ip_str, safe="")
    r = _http_get(
        f"https://ipnet.coffee/api/score?ip={q}",
        timeout=5.0,
        extra_headers={"Referer": "https://ipnet.coffee/claude"},
    )
    if r["status"] != 200:
        return {"ok": False, "latency_ms": r["latency_ms"], "error": r["error"] or f"HTTP {r['status']}"}
    try:
        d = json.loads(r["body"])
        intel = d.get("intel") or {}
        raw_factors = d.get("factors") or []
        factors: List[Dict[str, Any]] = []
        for f in raw_factors:
            if not isinstance(f, dict):
                continue
            key = str(f.get("key") or "")
            imp = f.get("impact", 0)
            if key in ("dnsbl",) and imp == 0:
                continue
            label = FACTOR_RU_MAP.get(key) or f.get("label") or key
            factors.append({"key": key, "label": label, "impact": imp})
        return {
            "ok": True,
            "latency_ms": r["latency_ms"],
            "score": d.get("score"),
            "country": intel.get("country") or d.get("country") or "",
            "country_code": str(intel.get("country_code") or d.get("countryCode") or "").upper(),
            "city": intel.get("city") or d.get("city") or "",
            "timezone": intel.get("timezone") or d.get("timezone") or "",
            "asn": intel.get("asn") or d.get("asn") or "",
            "isp": intel.get("isp") or intel.get("org") or "",
            "is_proxy": bool(intel.get("is_proxy") or intel.get("isProxy")),
            "is_datacenter": bool(intel.get("is_datacenter") or intel.get("isDatacenter")),
            "is_tor": bool(intel.get("is_tor") or intel.get("isTor")),
            "abuse": bool(intel.get("abuse")),
            "dnsbl": d.get("dnsbl") or intel.get("dnsbl") or {},
            "sources": d.get("sources") or {},
            "factors": factors,
        }
    except Exception as e:
        return {"ok": False, "latency_ms": r["latency_ms"], "error": str(e)}


def _probe_ipwho(ip_str: str) -> Dict[str, Any]:
    if not ip_str:
        return {"ok": False, "error": "Нет IP"}
    q = urllib.parse.quote(ip_str, safe=":")
    r = _http_get(f"https://ipwho.is/{q}", timeout=4.5)
    if r["status"] != 200:
        return {"ok": False, "latency_ms": r["latency_ms"], "error": r["error"]}
    try:
        d = json.loads(r["body"])
        if not d.get("success", False):
            return {"ok": False, "latency_ms": r["latency_ms"], "error": d.get("message") or "lookup failed"}
        conn = d.get("connection") or {}
        tz = d.get("timezone") or {}
        return {
            "ok": True,
            "latency_ms": r["latency_ms"],
            "country": d.get("country") or "",
            "country_code": str(d.get("country_code") or "").upper(),
            "region": d.get("region") or "",
            "city": d.get("city") or "",
            "asn": conn.get("asn") or "",
            "isp": conn.get("isp") or "",
            "org": conn.get("org") or "",
            "timezone": tz.get("id") or "",
            "utc_offset_sec": tz.get("offset"),
            "utc_str": tz.get("utc") or "",
        }
    except Exception as e:
        return {"ok": False, "latency_ms": r["latency_ms"], "error": str(e)}


def _detect_local_vpn_net() -> Dict[str, Any]:
    vpn_state = detect_vpn_state()
    proxy_enabled = False
    proxy_server = ""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as k:
            pe, _ = winreg.QueryValueEx(k, "ProxyEnable")
            proxy_enabled = bool(pe)
            try:
                ps, _ = winreg.QueryValueEx(k, "ProxyServer")
                proxy_server = str(ps or "")
            except FileNotFoundError:
                pass
    except Exception:
        pass
    return {
        "adapters": vpn_state["adapters"],
        "ignored_adapters": vpn_state["ignored_adapters"],
        "route_iface": vpn_state["route_iface"],
        "routed_via_vpn": vpn_state["routed_via_vpn"],
        "proxy_enabled": proxy_enabled,
        "proxy_server": proxy_server,
    }


class _SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", wt.WORD),
        ("wMonth", wt.WORD),
        ("wDayOfWeek", wt.WORD),
        ("wDay", wt.WORD),
        ("wHour", wt.WORD),
        ("wMinute", wt.WORD),
        ("wSecond", wt.WORD),
        ("wMilliseconds", wt.WORD),
    ]


class _TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", wt.LONG),
        ("StandardName", wt.WCHAR * 32),
        ("StandardDate", _SYSTEMTIME),
        ("StandardBias", wt.LONG),
        ("DaylightName", wt.WCHAR * 32),
        ("DaylightDate", _SYSTEMTIME),
        ("DaylightBias", wt.LONG),
    ]


def _get_live_windows_tz() -> Tuple[str, int]:
    try:
        tzi = _TIME_ZONE_INFORMATION()
        mode = ctypes.windll.kernel32.GetTimeZoneInformation(ctypes.byref(tzi))
        bias = int(tzi.Bias)
        if mode == 2:
            bias += int(tzi.DaylightBias)
            name = tzi.DaylightName or tzi.StandardName
        else:
            bias += int(tzi.StandardBias)
            name = tzi.StandardName
        offset_sec = -bias * 60
        return name or "Windows", offset_sec
    except Exception:
        now = datetime.now().astimezone()
        off = now.utcoffset()
        return str(now.tzinfo or "Windows"), int(off.total_seconds()) if off else 0


def _read_single_chrome_profile(profile_name: str) -> Dict[str, Any]:
    prof = profile_name or "Default"
    pref_path = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data", prof, "Preferences")
    out = {"profile": prof, "found": False, "accept_languages": "", "restore_on_startup": None}
    if not os.path.exists(pref_path):
        return out
    try:
        with open(pref_path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        intl = data.get("intl") or {}
        session = data.get("session") or {}
        out["found"] = True
        out["accept_languages"] = str(intl.get("accept_languages") or intl.get("selected_languages") or "")
        out["restore_on_startup"] = session.get("restore_on_startup")
    except Exception:
        pass
    return out


def _inspect_chrome_and_locale(chrome_profile: str = "Default", google_chrome_profile: str = "Default") -> Dict[str, Any]:
    tz_name, offset_sec = _get_live_windows_tz()
    sign = "+" if offset_sec >= 0 else "-"
    a = abs(offset_sec)
    local_utc_str = f"UTC{sign}{a // 3600:02d}:{(a % 3600) // 60:02d}"

    try:
        os_loc = (locale.getlocale()[0] or "Unknown").strip()
    except Exception:
        os_loc = "Unknown"

    main_p = _read_single_chrome_profile(chrome_profile)
    google_p = main_p if (google_chrome_profile or "Default") == (chrome_profile or "Default") else _read_single_chrome_profile(google_chrome_profile)

    return {
        "local_tz_name": tz_name,
        "local_offset_sec": offset_sec,
        "local_utc_str": local_utc_str,
        "os_locale": os_loc,
        "chrome_found": main_p["found"],
        "chrome_accept_languages": main_p["accept_languages"],
        "chrome_restore_on_startup": main_p["restore_on_startup"],
        "google_chrome_profile_info": google_p,
    }


def _compute_timezone_check(local_info: Dict[str, Any], ip_tz_name: str, ip_offset_sec: Optional[int]) -> Dict[str, Any]:
    local_off = local_info["local_offset_sec"]
    local_utc = local_info["local_utc_str"]
    local_tz = local_info["local_tz_name"]

    if ip_offset_sec is None and ip_tz_name:
        try:
            off = datetime.now(ZoneInfo(ip_tz_name)).utcoffset()
            if off is not None:
                ip_offset_sec = int(off.total_seconds())
        except Exception:
            pass

    if ip_offset_sec is None:
        return {
            "status": "unknown",
            "match": True,
            "local_tz": local_tz,
            "local_utc": local_utc,
            "ip_tz": ip_tz_name or "Неизвестно",
            "ip_utc": "?",
            "diff_hours": 0.0,
            "summary": "Не удалось определить часовой пояс IP",
        }

    sign = "+" if ip_offset_sec >= 0 else "-"
    a = abs(ip_offset_sec)
    ip_utc = f"UTC{sign}{a // 3600:02d}:{(a % 3600) // 60:02d}"
    diff_hours = round(abs(local_off - ip_offset_sec) / 3600.0, 1)
    match = diff_hours < 0.5
    if match:
        summary = f"Совпадает ({local_utc} = {ip_utc})"
    else:
        summary = f"Windows {local_utc} vs IP {ip_utc} ({ip_tz_name or ip_utc}, разница {diff_hours} ч)"
    return {
        "status": "pass" if match else "warn",
        "match": match,
        "local_tz": local_tz,
        "local_utc": local_utc,
        "ip_tz": ip_tz_name or ip_utc,
        "ip_utc": ip_utc,
        "diff_hours": diff_hours,
        "summary": summary,
    }


def _check_teleportation(current_cc: str, current_ip: str, history: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not current_cc or not history:
        return {"status": "pass", "jumped": False, "summary": "Первый замер или стабильный регион"}

    prev = history[0]
    prev_cc = str(prev.get("country_code") or "").upper()
    prev_ip = str(prev.get("ip") or "")
    if not prev_cc:
        return {"status": "pass", "jumped": False, "summary": "Стабильный регион"}
    if prev_cc == current_cc and prev_ip == current_ip:
        return {
            "status": "pass",
            "jumped": False,
            "prev_country": prev_cc,
            "summary": f"Тот же IP и страна ({_country_label(current_cc)}), стабильно",
        }
    if prev_cc == current_cc:
        return {
            "status": "pass",
            "jumped": False,
            "prev_country": prev_cc,
            "summary": f"Страна не менялась ({_country_label(current_cc)})",
        }
    try:
        prev_ts = datetime.fromisoformat(str(prev.get("ts") or ""))
        mins = max(0, int((datetime.now() - prev_ts).total_seconds() // 60))
    except Exception:
        mins = 9999
    if mins <= 180:
        return {
            "status": "warn",
            "jumped": True,
            "prev_country": prev_cc,
            "minutes_ago": mins,
            "summary": f"Смена страны за {mins} мин: {_country_label(prev_cc)} ({prev_cc}) → {_country_label(current_cc)} ({current_cc})",
        }
    return {
        "status": "info",
        "jumped": False,
        "prev_country": prev_cc,
        "minutes_ago": mins,
        "summary": f"Прошлый выход был {_country_label(prev_cc)} ({prev_cc}) более {mins // 60} ч назад",
    }


def run_preflight(
    chrome_profile: str = "Default",
    protection_level: int = 2,
    launch_target: str = "chrome",
    pinned_country: str = "ANY",
    pinned_ipv4: str = "",
    kill_antigravity: bool = True,
    google_chrome_profile: str = "Default",
    use_cache: bool = False,
) -> Dict[str, Any]:
    t_start = time.perf_counter()
    _get_ssl_ctx()
    chrome_doh_on = bool(_get_chrome_doh_template())
    pin_cc = (pinned_country or "ANY").strip().upper()
    if pin_cc == "ANY":
        pin_cc = ""
    pin_ip = (pinned_ipv4 or "").strip()

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        f_claude = ex.submit(_probe_cf_trace, "https://claude.ai/cdn-cgi/trace")
        f_anth = ex.submit(_probe_cf_trace, "https://www.anthropic.com/cdn-cgi/trace")
        f_gen = ex.submit(_probe_cf_trace, "https://1.1.1.1/cdn-cgi/trace")
        f_v4 = ex.submit(_probe_ipv4_fallback)
        f_edns_sys = ex.submit(_probe_edns, False)
        f_edns_doh = ex.submit(_probe_edns, True) if chrome_doh_on else None
        f_status = ex.submit(_probe_anthropic_status)
        f_procs = ex.submit(scan_processes, protection_level, kill_antigravity)
        f_local_net = ex.submit(_detect_local_vpn_net)
        f_locale = ex.submit(_inspect_chrome_and_locale, chrome_profile, google_chrome_profile)
        f_fw = ex.submit(get_firewall_status, use_cache)
        f_nrpt = ex.submit(_inspect_nrpt_registry)

        # Сначала получаем IP, чтобы проверить кэш репутации
        tr_claude = f_claude.result()
        tr_anth = f_anth.result()
        tr_gen = f_gen.result()
        v4_res = f_v4.result()

        claude_ip = tr_claude["ip"] or tr_anth["ip"] or tr_gen["ip"]
        gen_ip = tr_gen["ip"] or v4_res["ip"] or claude_ip
        ipv4_addr = v4_res["ip"] or (gen_ip if _ip_version(gen_ip) == "IPv4" else "") or (
            claude_ip if _ip_version(claude_ip) == "IPv4" else ""
        )

        rep_key = (claude_ip, ipv4_addr)
        from_cache = False
        cached_gl = ""
        with _REP_LOCK:
            if (
                use_cache
                and rep_key[0]
                and _REP_CACHE["key"] == rep_key
                and (time.monotonic() - _REP_CACHE["ts"]) < _REP_CACHE_TTL
                and _REP_CACHE["net_coffee"] is not None
            ):
                from_cache = True
                cached_gl = str(_REP_CACHE.get("google_gl") or "")
                nc_res = _REP_CACHE["net_coffee"]
                ipnet_res = _REP_CACHE["ipnet_coffee"]
                ipwho_res = _REP_CACHE["ipwho"]
                gen_nc_res = _REP_CACHE["general_net_coffee"]

        f_google = ex.submit(_probe_google_services, cached_gl)

        if not from_cache:
            f_nc = ex.submit(_probe_net_coffee, claude_ip)
            f_ipnet = ex.submit(_probe_ipnet_coffee, claude_ip)
            f_ipwho = ex.submit(_probe_ipwho, ipv4_addr or gen_ip)
            f_gen_nc = ex.submit(_probe_net_coffee, ipv4_addr) if (ipv4_addr and ipv4_addr != claude_ip) else None

            nc_res = f_nc.result()
            ipnet_res = f_ipnet.result()
            ipwho_res = f_ipwho.result()
            gen_nc_res = f_gen_nc.result() if f_gen_nc else nc_res

        google_res = f_google.result()
        edns_sys = f_edns_sys.result()
        edns_doh = f_edns_doh.result() if f_edns_doh else {"ok": False, "ip": "", "geo": "", "country_hint": "", "latency_ms": 0}
        status_res = f_status.result()
        procs_res = f_procs.result()
        local_net = f_local_net.result()
        local_info = f_locale.result()
        fw_res = f_fw.result()
        nrpt_info = f_nrpt.result()

    if not from_cache and rep_key[0]:
        with _REP_LOCK:
            _REP_CACHE.update({
                "ts": time.monotonic(),
                "key": rep_key,
                "net_coffee": nc_res,
                "ipnet_coffee": ipnet_res,
                "ipwho": ipwho_res,
                "general_net_coffee": gen_nc_res,
                "google_gl": google_res.get("google_gl", ""),
            })

    # Собираем known_ips для WebRTC проверки
    known_ips = sorted({ip for ip in (claude_ip, gen_ip, ipv4_addr, tr_claude["ip"], tr_anth["ip"], tr_gen["ip"]) if ip})

    claude_cc = (tr_claude["loc"] or tr_anth["loc"] or nc_res.get("country_code") or ipnet_res.get("country_code") or "").upper()
    gen_cc = (tr_gen["loc"] or ipwho_res.get("country_code") or gen_nc_res.get("country_code") or claude_cc).upper()
    claude_city = nc_res.get("city") or ipnet_res.get("city") or ""
    gen_city = ipwho_res.get("city") or gen_nc_res.get("city") or ""
    isp_str = nc_res.get("org") or ipnet_res.get("isp") or ipwho_res.get("isp") or ""
    asn_str = str(nc_res.get("asn") or ipnet_res.get("asn") or ipwho_res.get("asn") or "")
    if asn_str and not asn_str.upper().startswith("AS"):
        asn_str = "AS" + asn_str

    claude_exit = {
        "ip": claude_ip,
        "ip_version": _ip_version(claude_ip),
        "country_code": claude_cc,
        "country": _country_label(claude_cc, nc_res.get("country", "")),
        "city": claude_city,
        "isp": isp_str,
        "asn": asn_str,
        "colo": tr_claude["colo"] or tr_anth["colo"] or "",
        "warp": bool(tr_claude["warp"] or tr_anth["warp"]),
        "latency_ms": tr_claude["latency_ms"] if tr_claude["ok"] else tr_anth["latency_ms"],
        "reachable": bool(tr_claude["ok"]),
        "region_blocked": claude_cc in BLOCKED_COUNTRIES,
    }
    general_exit = {
        "ip": gen_ip,
        "ipv4": ipv4_addr,
        "ip_version": _ip_version(gen_ip),
        "country_code": gen_cc,
        "country": _country_label(gen_cc, ipwho_res.get("country", "")),
        "city": gen_city,
        "isp": ipwho_res.get("isp") or gen_nc_res.get("org") or isp_str,
        "asn": str(ipwho_res.get("asn") or gen_nc_res.get("asn") or asn_str),
        "colo": tr_gen["colo"] or "",
        "latency_ms": tr_gen["latency_ms"],
        "net_coffee_score": gen_nc_res.get("trust_score"),
    }
    google_exit = {
        "ipv4": ipv4_addr,
        "country_code": gen_cc,
        "country": _country_label(gen_cc, ipwho_res.get("country", "")),
        "city": gen_city,
        "google_gl": google_res["google_gl"],
        "google_gl_ru": google_res["google_gl_ru"],
        "geo_blocked": google_res["geo_blocked"],
        "ok": google_res["ok"],
        "gemini": google_res["gemini"],
        "antigravity_web": google_res["antigravity_web"],
        "antigravity_api": google_res["antigravity_api"],
    }

    # Pin проверка
    pin_reasons: List[str] = []
    if pin_cc:
        if claude_cc and claude_cc != pin_cc:
            pin_reasons.append(f"Claude выходит через {_country_label(claude_cc)} ({claude_cc}), а закреплена {_country_label(pin_cc)} ({pin_cc})")
        if gen_cc and gen_cc != pin_cc:
            pin_reasons.append(f"Google/основной выход через {_country_label(gen_cc)} ({gen_cc}), а закреплена {_country_label(pin_cc)} ({pin_cc})")
    if pin_ip and ipv4_addr != pin_ip:
        pin_reasons.append(f"IPv4 сервера: {ipv4_addr or 'не определён'} (закреплён {pin_ip})")
    pin_violated = bool(pin_reasons)

    # VPN статус (теперь без Radmin VPN и Teredo!)
    vpn_adapters = local_net["adapters"]
    vpn_procs = procs_res.get("vpn_processes") or []
    ignored_adapters = local_net["ignored_adapters"]
    route_iface = local_net["route_iface"]
    routed_via_vpn = local_net["routed_via_vpn"]
    vpn_detected = bool(routed_via_vpn or vpn_adapters or local_net["proxy_enabled"])

    # DNS / EDNS
    def _is_ru_geo(geo_str: str) -> bool:
        gl = (geo_str or "").lower()
        return any(k in gl for k in ("russia", "belarus", "росси", "беларусь"))

    sys_is_ru = bool(edns_sys["ok"] and _is_ru_geo(edns_sys["geo"]))
    doh_is_ru = bool(edns_doh["ok"] and _is_ru_geo(edns_doh["geo"]))
    if sys_is_ru and edns_doh["ok"] and not doh_is_ru:
        dns_status = "warn"
        dns_value = f"Windows: РФ · Chrome DoH: {edns_doh['country_hint'] or 'OK'}"
        dns_detail = (
            f"Системный DNS Windows (Antigravity/приложения) уходит через РФ ({edns_sys['geo']}), "
            f"хотя Chrome DoH чистый ({edns_doh['geo']}). Нажми «Починить», чтобы включить 1.1.1.1 DoH поверх VPN."
        )
    elif sys_is_ru:
        dns_status = "warn"
        dns_value = f"Утечка в РФ ({edns_sys['country_hint'] or 'RU'})"
        dns_detail = f"Системный DNS-резолвер определяется в РФ/РБ: {edns_sys['geo']}."
    elif doh_is_ru:
        dns_status = "warn"
        dns_value = "Chrome DoH: РФ"
        dns_detail = f"Chrome DoH резолвится в РФ/РБ: {edns_doh['geo']}."
    elif edns_sys["ok"]:
        dns_status = "pass"
        dns_value = edns_sys["country_hint"] or "Чисто"
        dns_detail = f"Системный: {edns_sys['geo']}" + (f" · Chrome DoH: {edns_doh['geo']}" if edns_doh["ok"] else "")
    elif edns_doh["ok"]:
        dns_status = "pass"
        dns_value = f"Чисто: {edns_doh['country_hint'] or 'DoH'} (DoH)"
        dns_detail = f"Chrome DoH: {edns_doh['geo']} (системный EDNS недоступен)"
    else:
        dns_status = "unknown"
        dns_value = "Нет данных"
        dns_detail = "Не удалось опросить EDNS-резолвер"

    if nrpt_info.get("has_ag_unlocker"):
        dns_detail += " · Обнаружен NRPT ag_dns (127.0.0.53)."

    # Часовой пояс
    ip_tz_name = ipwho_res.get("timezone") or nc_res.get("timezone") or ipnet_res.get("timezone") or ""
    tz_res = _compute_timezone_check(local_info, ip_tz_name, ipwho_res.get("utc_offset_sec"))

    # Языки (проверяем оба профиля Chrome)
    g_prof = local_info.get("google_chrome_profile_info") or {}
    c_lang = str(local_info.get("chrome_accept_languages") or "")
    g_lang = str(g_prof.get("accept_languages") or "")
    os_loc = str(local_info.get("os_locale") or "")

    def _has_ru_lang(s: str) -> bool:
        toks = [t.split(";")[0].strip().lower() for t in s.split(",") if t.strip()]
        return any(t == "ru" or t.startswith("ru-") or t.startswith("ru_") for t in toks)

    lang_is_ru = _has_ru_lang(c_lang) or _has_ru_lang(g_lang) or ("russia" in os_loc.lower() or os_loc.lower().startswith("ru"))

    # Автовосстановление вкладок (оба профиля Chrome)
    main_restore = local_info.get("chrome_restore_on_startup") == 1
    google_restore = g_prof.get("restore_on_startup") == 1 and g_prof.get("profile") != chrome_profile
    restore_risk = main_restore or google_restore

    # История / телепортация
    history = load_history()
    tele_res = _check_teleportation(claude_cc, claude_ip, history)

    # Скоринг
    score = 100
    deductions: List[Dict[str, Any]] = []
    danger_reasons: List[str] = []
    caution_reasons: List[str] = []

    def penalize(points: int, label: str, category: str, tier: str) -> None:
        nonlocal score
        score = max(0, score - points)
        deductions.append({"points": -points, "label": label, "category": category, "tier": tier})

    if not claude_exit["reachable"]:
        penalize(45, "claude.ai не отвечает или заблокирован на текущем канале", "Доступность", "critical")
        danger_reasons.append(f"claude.ai недоступен ({tr_claude['error'] or 'ошибка сети'}).")
    if claude_exit["region_blocked"]:
        penalize(75, f"Выходная страна {_country_label(claude_cc)} ({claude_cc}) под ограничениями", "Регион", "critical")
        danger_reasons.append(f"Выход через запрещённую страну {_country_label(claude_cc)} ({claude_cc}) — высокий риск бана!")
    elif not claude_cc:
        penalize(40, "Не удалось определить выходную страну", "Регион", "critical")
        danger_reasons.append("Не удалось подтвердить безопасную страну выхода.")

    if pin_violated:
        penalize(65, "Нарушена жёсткая привязка сервера: " + "; ".join(pin_reasons), "Привязка", "critical")
        danger_reasons.append("; ".join(pin_reasons))

    if google_exit["geo_blocked"]:
        gl_label = f"Google видит регион {google_exit['google_gl']}" if google_exit["google_gl"] in BLOCKED_COUNTRIES else "Gemini заблокирован в этом регионе"
        penalize(65, gl_label + " — риск блока Google / Antigravity / Gemini!", "Google", "critical")
        danger_reasons.append(gl_label + " — Antigravity/Gemini заблокированы!")
    elif not google_exit["antigravity_api"]["ok"]:
        penalize(25, "Antigravity API (Google) не отвечает", "Google", "important")
        caution_reasons.append("API Google / Antigravity не отвечает.")
    elif not google_exit["gemini"]["ok"] or not google_exit["antigravity_web"]["ok"]:
        penalize(10, "Веб-портал Gemini / Antigravity отвечает с задержкой", "Google", "important")
        caution_reasons.append("Часть доменов Google / Antigravity / Gemini не отвечает.")

    if not vpn_detected:
        penalize(20, "Не обнаружен активный VPN-адаптер или маршрут", "VPN", "important")
        caution_reasons.append("Активный VPN-маршрут не обнаружен.")

    if nc_res.get("is_tor") or ipnet_res.get("is_tor"):
        penalize(55, "IP принадлежит выходному узлу Tor", "IP Репутация", "critical")
        danger_reasons.append("Обнаружен выходной узел Tor.")
    if nc_res.get("is_abuser") or ipnet_res.get("abuse"):
        penalize(35, "У IP зафиксированы записи злоупотреблений (Abuse)", "IP Репутация", "critical")
        danger_reasons.append("IP помечен в базах злоупотреблений (Abuse).")
    dnsbl = ipnet_res.get("dnsbl") or {}
    if isinstance(dnsbl, dict) and dnsbl.get("listed"):
        penalize(15, f"IP найден в чёрных списках DNSBL ({dnsbl.get('listed')}/{dnsbl.get('checked', '?')})", "IP Репутация", "important")
        caution_reasons.append("IP присутствует в чёрных списках DNSBL.")

    if tele_res.get("jumped"):
        penalize(15, tele_res["summary"], "Стабильность", "important")
        caution_reasons.append(tele_res["summary"])

    if sys_is_ru or doh_is_ru:
        penalize(8, "Системный DNS резолвится через российский узел (EDNS)", "Утечки", "important")
        caution_reasons.append("Системный DNS Windows уходит через РФ — нажми «Починить», чтобы включить 1.1.1.1 DoH поверх VPN.")

    if nc_res.get("is_datacenter") or ipnet_res.get("is_datacenter"):
        penalize(5, "IP датацентра / облачного сервера (норма для VPN, но ниже резидентного)", "IP Тип", "myth")
    if claude_exit["warp"] or claude_exit["ip_version"] == "IPv6":
        penalize(4, "Маршрут к Claude идёт через IPv6 / Cloudflare WARP", "Маршрут", "myth")
    if not tz_res["match"] and tz_res["status"] == "warn":
        penalize(3, f"Часовой пояс Windows не совпадает с IP ({tz_res['local_utc']} vs {tz_res['ip_utc']})", "Среда", "myth")
    if lang_is_ru:
        penalize(3, f"Русский язык в ОС/Chrome ({c_lang or g_lang or os_loc})", "Среда", "myth")

    if danger_reasons:
        verdict = "danger"
        verdict_title = "СТОП! ВЫСОКИЙ РИСК"
        verdict_subtitle = danger_reasons[0]
    elif caution_reasons or score < 78:
        verdict = "caution"
        verdict_title = "МОЖНО ОТКРЫВАТЬ С ОГОВОРКАМИ"
        verdict_subtitle = caution_reasons[0] if caution_reasons else "Есть мелкие замечания."
    else:
        verdict = "safe"
        verdict_title = "МОЖНО ОТКРЫВАТЬ CLAUDE И ANTIGRAVITY"
        pin_note = f"Регион {_country_label(pin_cc)} ({pin_cc}) закреплён" if pin_cc else f"Выход через {_country_label(claude_cc)} ({claude_cc})"
        verdict_subtitle = f"{pin_note}, claude.ai {claude_exit['latency_ms']} мс · Antigravity API {google_exit['antigravity_api']['latency_ms']} мс."

    # Список проверок для UI
    if not pin_cc and not pin_ip:
        pin_status, pin_val, pin_det = "info", "Не закреплена (любая страна)", "Нажми «Закрепить IP» в карточке справа, чтобы зафиксировать свой текущий VPN-сервер."
    elif pin_violated:
        pin_status, pin_val, pin_det = "fail", "НЕСОВПАДЕНИЕ!", "; ".join(pin_reasons)
    else:
        pin_status = "pass"
        pin_val = f"{_country_label(pin_cc) if pin_cc else 'ANY'}" + (f" ({pin_cc})" if pin_cc else "") + (f" · {pin_ip}" if pin_ip else "") + " · OK"
        pin_det = "И Claude, и Google/Antigravity выходят строго через закреплённый сервер."

    gem = google_exit["gemini"]
    web = google_exit["antigravity_web"]
    aga = google_exit["antigravity_api"]
    if google_exit["geo_blocked"]:
        g_status = "fail"
        g_val = f"Заблокирован ({google_exit['google_gl'] or 'регион'})"
        g_det = "Google определяет IP как неподдерживаемую страну (например РФ)."
    elif google_exit["ok"]:
        g_status = "pass"
        gl_part = f" · Google GL: {google_exit['google_gl']}" if google_exit["google_gl"] else ""
        g_val = f"OK · Gemini {gem['latency_ms']} мс · API {aga['latency_ms']} мс{gl_part}"
        extra = f" · {aga['error']}" if aga.get("error") else ""
        g_det = f"gemini.google.com ({gem['latency_ms']} мс), antigravity.google ({web['latency_ms']} мс), API ({aga['latency_ms']} мс){extra}"
    else:
        g_status = "warn"
        missing = []
        if not gem["ok"]:
            missing.append("gemini.google.com")
        if not web["ok"]:
            missing.append("antigravity.google")
        if not aga["ok"]:
            missing.append("Antigravity API")
        g_val = "Частично недоступен"
        g_det = "Не отвечают: " + ", ".join(missing)

    fw_tag = f" · Firewall KS ВКЛ ({fw_res['rule_count']})" if fw_res.get("active") else " · Firewall KS выкл"
    if vpn_adapters:
        vpn_status = "pass"
        route_note = f"маршрут: {route_iface}" if routed_via_vpn and route_iface else ""
        vpn_val = ", ".join(vpn_adapters) + fw_tag
        vpn_det_parts = [f"Активный VPN-адаптер: {', '.join(vpn_adapters)}"]
        if route_note:
            vpn_det_parts.append(route_note)
        if ignored_adapters:
            vpn_det_parts.append(f"проигнорированы псевдо-адаптеры: {', '.join(ignored_adapters)}")
        vpn_det = " · ".join(vpn_det_parts)
    elif local_net["proxy_enabled"]:
        vpn_status = "pass"
        vpn_val = f"Системный прокси ({local_net['proxy_server'] or 'WinINET'})" + fw_tag
        vpn_det = "Трафик идёт через системный прокси."
    else:
        vpn_status = "warn"
        vpn_val = "Не обнаружен" + fw_tag
        vpn_det = "Активный VPN-адаптер не найден." + (f" (Игнор: {', '.join(ignored_adapters)})" if ignored_adapters else "")

    if launch_target != "chrome":
        cr_status, cr_val, cr_det = "info", "Не требуется", "Выбран запуск не через Chrome."
    elif not local_info["chrome_found"]:
        cr_status, cr_val, cr_det = "info", "Профиль не найден", f"Профиль Chrome ({chrome_profile}) не найден на диске."
    elif restore_risk:
        cr_status, cr_val = "warn", "Автовосстановление ВКЛ"
        cr_det = "Chrome сам откроет прошлые вкладки при старте — ВСЕГДА включай VPN до браузера (или нажми «Починить»)."
    else:
        cr_status, cr_val = "pass", "Безопасно"
        cr_det = "Не нажимай «Восстановить вкладки» после Kill, пока VPN выключен."

    checks: List[Dict[str, Any]] = [
        {"id": "pin_lock", "title": "Привязка сервера (Pin)", "tier": "critical", "tier_label": "КРИТИЧНО", "status": pin_status, "value": pin_val, "detail": pin_det},
        {"id": "google_services", "title": "Google / Antigravity / Gemini", "tier": "critical", "tier_label": "КРИТИЧНО", "status": g_status, "value": g_val, "detail": g_det},
        {
            "id": "region",
            "title": "Регион для Claude AI",
            "tier": "critical",
            "tier_label": "КРИТИЧНО",
            "status": "fail" if (claude_exit["region_blocked"] or not claude_cc) else "pass",
            "value": f"{_country_label(claude_cc)} ({claude_cc})" if claude_cc else "Не определён",
            "detail": (
                f"Страна {_country_label(claude_cc)} под санкциями Anthropic!"
                if claude_exit["region_blocked"]
                else f"Cloudflare/Claude видит {claude_cc or '—'} (PoP {claude_exit['colo'] or '—'})"
            ),
        },
        {"id": "vpn", "title": "VPN-туннель и Firewall", "tier": "important", "tier_label": "ВАЖНО", "status": vpn_status, "value": vpn_val, "detail": vpn_det},
        {
            "id": "availability",
            "title": "Доступность claude.ai",
            "tier": "critical",
            "tier_label": "КРИТИЧНО",
            "status": "pass" if claude_exit["reachable"] else "fail",
            "value": f"OK · {claude_exit['latency_ms']} мс" if claude_exit["reachable"] else "Недоступен",
            "detail": f"anthropic.com: {tr_anth['latency_ms']} мс · {status_res['description_ru']}",
        },
        {"id": "stability", "title": "Стабильность страны (телепортация)", "tier": "important", "tier_label": "ВАЖНО", "status": tele_res["status"], "value": "Прыжок страны!" if tele_res["jumped"] else "Стабильно", "detail": tele_res["summary"]},
        {"id": "dns", "title": "DNS-утечка (Windows + Chrome DoH)", "tier": "important", "tier_label": "ВАЖНО", "status": dns_status, "value": dns_value, "detail": dns_detail},
        {"id": "webrtc", "title": "WebRTC UDP-утечка", "tier": "important", "tier_label": "ВАЖНО", "status": "pending", "value": "Проверка...", "detail": "Запускается живой STUN-тест в движке WebView2..."},
        {"id": "chrome_restore", "title": "Ловушка вкладок Chrome", "tier": "trap", "tier_label": "ЛОВУШКА", "status": cr_status, "value": cr_val, "detail": cr_det},
        {"id": "timezone", "title": "Часовой пояс Windows vs IP", "tier": "myth", "tier_label": "ВТОРИЧНО", "status": tz_res["status"], "value": f"{tz_res['local_utc']} vs {tz_res['ip_utc']}", "detail": tz_res["summary"]},
        {
            "id": "language",
            "title": "Язык ОС и Chrome",
            "tier": "myth",
            "tier_label": "ВТОРИЧНО",
            "status": "warn" if lang_is_ru else "pass",
            "value": c_lang or os_loc or "—",
            "detail": f"Chrome Accept-Language: {c_lang or 'не найден'}" + (f" · Профиль Google: {g_lang}" if g_lang and g_lang != c_lang else "") + f" · ОС: {os_loc}",
        },
    ]

    if claude_ip:
        history = append_history({
            "ip": claude_ip,
            "ipv4": ipv4_addr,
            "ip_version": _ip_version(claude_ip),
            "country_code": claude_cc,
            "google_gl": google_exit["google_gl"],
            "country": _country_label(claude_cc),
            "city": claude_city,
            "isp": isp_str,
            "score": score,
            "net_coffee_score": nc_res.get("trust_score"),
            "ipnet_score": ipnet_res.get("score"),
            "verdict": verdict,
            "warp": claude_exit["warp"],
        })

    elapsed_ms = int((time.perf_counter() - t_start) * 1000)
    return {
        "checked_at": datetime.now().strftime("%H:%M:%S"),
        "elapsed_ms": elapsed_ms,
        "from_cache": from_cache,
        "verdict": verdict,
        "verdict_title": verdict_title,
        "verdict_subtitle": verdict_subtitle,
        "danger_reasons": danger_reasons,
        "caution_reasons": caution_reasons,
        "composite_score": score,
        "deductions": deductions,
        "split_routed": bool(claude_ip and ipv4_addr and claude_ip != ipv4_addr),
        "known_ips": known_ips,
        "pin": {"country": pin_cc, "ipv4": pin_ip, "violated": pin_violated, "reasons": pin_reasons},
        "claude_exit": claude_exit,
        "general_exit": general_exit,
        "google_exit": google_exit,
        "dns_detail": {"system": edns_sys, "chrome_doh": edns_doh, "sys_is_ru": sys_is_ru, "doh_is_ru": doh_is_ru},
        "nrpt_info": nrpt_info,
        "vpn_route": local_net,
        "firewall": fw_res,
        "anthropic": {
            "claude_ms": tr_claude["latency_ms"],
            "claude_ok": tr_claude["ok"],
            "anthropic_ms": tr_anth["latency_ms"],
            "anthropic_ok": tr_anth["ok"],
            "service_status": status_res,
        },
        "scores": {"net_coffee": nc_res, "ipnet_coffee": ipnet_res, "general_net_coffee": gen_nc_res},
        "checks": checks,
        "processes": procs_res,
        "history": history[:25],
    }
