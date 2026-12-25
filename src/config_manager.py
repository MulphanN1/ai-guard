"""Управление конфигурацией, путями данных и историей выходов AI Guard v6.0."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime
from typing import Any, Dict, List

APP_NAME = "AIGuard"
LEGACY_APP_NAME = "ClaudeGuard"
APP_DISPLAY_NAME = "AI Guard"
APP_VERSION = "6.0.3"
GITHUB_REPO = "MulphanN1/ai-guard"

CONFIG_FILENAME = "config.json"
HISTORY_FILENAME = "history.json"
CRASH_LOG_FILENAME = "crash.log"
MAX_HISTORY_ENTRIES = 200


def _get_app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _resolve_data_dirs() -> tuple[str, str]:
    app_dir = _get_app_dir()
    portable_flag = os.path.join(app_dir, "portable.flag")
    if os.path.isfile(portable_flag):
        base = os.path.join(app_dir, "data")
        return base, os.path.join(base, "webview_data")

    appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
    localappdata = os.environ.get("LOCALAPPDATA") or appdata
    roaming = os.path.join(appdata, APP_NAME)
    webview_dir = os.path.join(localappdata, APP_NAME, "webview_data")
    return roaming, webview_dir


DATA_DIR, WEBVIEW_DATA_DIR = _resolve_data_dirs()
CONFIG_PATH = os.path.join(DATA_DIR, CONFIG_FILENAME)
HISTORY_PATH = os.path.join(DATA_DIR, HISTORY_FILENAME)
CRASH_LOG_PATH = os.path.join(DATA_DIR, CRASH_LOG_FILENAME)


DEFAULT_CONFIG: Dict[str, Any] = {
    # v5.3 compatible fields
    "protection_level": 2,
    "kill_antigravity": True,
    "auto_kill_on_vpn_drop": True,
    "firewall_include_chrome": False,
    "pinned_country": "ANY",
    "pinned_ipv4": "",
    "dns_flush": True,
    "launch_target": "chrome",
    "chrome_profile": "Default",
    "launch_url": "https://claude.ai",
    "custom_launch_cmd": "",
    "google_launch_target": "antigravity_2",
    "google_chrome_profile": "Default",
    "block_unsafe_launch": True,
    "lock_on_caution": True,
    "restore_tz_on_kill": False,
    "original_timezone": "",
    "auto_check_on_start": True,
    "ui_zoom": 110,
    "hide_ip": False,
    "minimize_to_tray": True,
    "hotkey_enabled": True,
    "autostart": False,
    "last_known_country": "",
    "last_known_ip": "",
    # v6.0 new fields
    "ui_mode": "simple",
    "firewall_include_agy": True,
    "auto_heal_on_simple": True,
    "auto_heal_max_cycles": 12,
    "auto_heal_interval_sec": 2.5,
    "auto_heal_fix_vpn": True,
    "auto_heal_fix_dns": True,
    "auto_heal_fix_firewall": True,
    "auto_heal_fix_tz": True,
    "auto_heal_fix_chrome": True,
    "auto_launch_after_heal": "none",
    "always_admin": True,
    "manage_system_dns": True,
}


def _ensure_dirs() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(WEBVIEW_DATA_DIR, exist_ok=True)


def _atomic_write_json(path: str, data: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".aig_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _clamp_float(val: Any, default: float, lo: float, hi: float) -> float:
    try:
        n = float(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, round(n, 2)))


def _sanitize_config(raw: Dict[str, Any]) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg

    for k, v in raw.items():
        if k in DEFAULT_CONFIG:
            cfg[k] = v

    cfg["protection_level"] = _clamp_int(cfg["protection_level"], 2, 1, 3)
    cfg["ui_zoom"] = _clamp_int(cfg["ui_zoom"], 110, 70, 200)
    cfg["auto_heal_max_cycles"] = _clamp_int(cfg["auto_heal_max_cycles"], 12, 1, 60)
    cfg["auto_heal_interval_sec"] = _clamp_float(cfg["auto_heal_interval_sec"], 2.5, 1.0, 15.0)

    bool_keys = (
        "kill_antigravity",
        "auto_kill_on_vpn_drop",
        "firewall_include_chrome",
        "firewall_include_agy",
        "dns_flush",
        "block_unsafe_launch",
        "lock_on_caution",
        "restore_tz_on_kill",
        "auto_check_on_start",
        "hide_ip",
        "minimize_to_tray",
        "hotkey_enabled",
        "autostart",
        "auto_heal_on_simple",
        "auto_heal_fix_vpn",
        "auto_heal_fix_dns",
        "auto_heal_fix_firewall",
        "auto_heal_fix_tz",
        "auto_heal_fix_chrome",
        "always_admin",
        "manage_system_dns",
    )
    for k in bool_keys:
        cfg[k] = bool(cfg[k])

    str_keys = (
        "pinned_country",
        "pinned_ipv4",
        "launch_target",
        "chrome_profile",
        "launch_url",
        "custom_launch_cmd",
        "google_launch_target",
        "google_chrome_profile",
        "original_timezone",
        "last_known_country",
        "last_known_ip",
        "ui_mode",
        "auto_launch_after_heal",
    )
    for k in str_keys:
        val = cfg[k]
        cfg[k] = val.strip() if isinstance(val, str) else str(DEFAULT_CONFIG[k])

    pc = cfg["pinned_country"].upper()
    cfg["pinned_country"] = pc if pc and len(pc) in (2, 3) else "ANY"
    if cfg["pinned_country"] != "ANY" and len(cfg["pinned_country"]) != 2:
        cfg["pinned_country"] = "ANY"

    if cfg["launch_target"] not in ("chrome", "claude_desktop", "custom"):
        cfg["launch_target"] = "chrome"

    if cfg["google_launch_target"] not in (
        "antigravity_2",
        "antigravity_ide",
        "gemini_chrome",
        "aistudio_chrome",
    ):
        cfg["google_launch_target"] = "antigravity_2"

    if cfg["ui_mode"] not in ("simple", "advanced"):
        cfg["ui_mode"] = "simple"

    if cfg["auto_launch_after_heal"] not in ("none", "claude", "google"):
        cfg["auto_launch_after_heal"] = "none"

    if not cfg["launch_url"].startswith(("http://", "https://")):
        cfg["launch_url"] = "https://claude.ai"

    if not cfg["chrome_profile"]:
        cfg["chrome_profile"] = "Default"
    if not cfg["google_chrome_profile"]:
        cfg["google_chrome_profile"] = "Default"

    return cfg


def load_config() -> Dict[str, Any]:
    _ensure_dirs()
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            return _sanitize_config(data)
        except Exception:
            pass
    # Legacy fallback if user only had ClaudeGuard config
    legacy_dir = os.path.join(os.environ.get("APPDATA") or "", LEGACY_APP_NAME)
    legacy_cfg = os.path.join(legacy_dir, CONFIG_FILENAME)
    if legacy_dir and os.path.isfile(legacy_cfg):
        try:
            with open(legacy_cfg, "r", encoding="utf-8") as f:
                data = json.load(f)
            return _sanitize_config(data)
        except Exception:
            pass
    return _sanitize_config({})


def save_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    _ensure_dirs()
    clean = _sanitize_config(cfg)
    _atomic_write_json(CONFIG_PATH, clean)
    return clean


def load_history() -> List[Dict[str, Any]]:
    _ensure_dirs()
    if not os.path.isfile(HISTORY_PATH):
        return []
    try:
        with open(HISTORY_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def append_history(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    _ensure_dirs()
    hist = load_history()
    item = dict(entry)
    item.setdefault("ts", datetime.now().isoformat(timespec="seconds"))
    hist.insert(0, item)
    hist = hist[:MAX_HISTORY_ENTRIES]
    try:
        _atomic_write_json(HISTORY_PATH, hist)
    except Exception:
        pass
    return hist


def clear_history() -> List[Dict[str, Any]]:
    _ensure_dirs()
    try:
        _atomic_write_json(HISTORY_PATH, [])
    except Exception:
        pass
    return []
