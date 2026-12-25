"""Точка входа AI Guard v6.0 (Claude × Agy): Простой и Расширенный режимы + права админа без UAC."""
from __future__ import annotations

import ctypes
import json
import os
import platform
import sys
import tempfile
import threading
import traceback
import webbrowser
from typing import Any, Dict, List, Optional

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from config_manager import (
    APP_DISPLAY_NAME,
    APP_VERSION,
    CRASH_LOG_PATH,
    GITHUB_REPO,
    WEBVIEW_DATA_DIR,
    clear_history,
    load_config,
    load_history,
    save_config,
)
import elevation
from killswitch import execute_kill, flush_dns, scan_processes

WINDOW_TITLE = "AI Guard — Claude × Agy"


def _maybe_restore_tz_after_kill(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if cfg.get("restore_tz_on_kill") and str(cfg.get("original_timezone") or "").strip():
        from optimizer import restore_original_timezone
        return restore_original_timezone(cfg)
    return None


def _run_cli_kill(args: List[str]) -> int:
    cfg = load_config()
    force_all = any(a.lower() in ("--all", "/all", "-a") for a in args)
    silent = any(a.lower() in ("--silent", "/silent", "-s") for a in args)
    level = 3 if force_all else int(cfg.get("protection_level", 2))
    res = execute_kill(
        level=level,
        do_dns_flush=bool(cfg.get("dns_flush", True)),
        kill_antigravity=bool(cfg.get("kill_antigravity", True)),
    )
    tz_res = _maybe_restore_tz_after_kill(cfg)
    if tz_res:
        res["tz_restore"] = tz_res
    if not getattr(sys, "frozen", False):
        print(json.dumps(res, ensure_ascii=False, indent=2))
    if not res.get("success") and not silent:
        try:
            ctypes.windll.user32.MessageBoxW(
                0,
                "Не удалось закрыть часть процессов Chrome / Claude / Antigravity.\nЗапустите AI Guard от имени Администратора.",
                "AI Guard — Внимание",
                0x30,
            )
        except Exception:
            pass
        return 1
    return 0


def _acquire_single_instance_or_focus(forced_mode: Optional[str] = None) -> object:
    k32 = ctypes.windll.kernel32
    mutex = k32.CreateMutexW(None, False, "Local\\AIGuard_SingleInstance_v6")
    if k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        try:
            from win_tray import signal_existing_instance
            if not signal_existing_instance(forced_mode):
                from system_tools import force_foreground_window
                hwnd = ctypes.windll.user32.FindWindowW(None, WINDOW_TITLE)
                if hwnd:
                    force_foreground_window(hwnd)
        except Exception:
            pass
        sys.exit(0)
    return mutex


def _warn_if_launched_from_temp() -> None:
    if not getattr(sys, "frozen", False):
        return
    try:
        exe = os.path.normcase(os.path.abspath(sys.executable))
        tmp = os.path.normcase(os.path.abspath(tempfile.gettempdir()))
        in_temp = exe.startswith(tmp + os.sep) or any(m in exe for m in ("\\temp\\temp", "\\rar$ex", "\\7zo", "\\wzse"))
        if in_temp:
            res = ctypes.windll.user32.MessageBoxW(
                0,
                "Похоже, AI Guard запущен прямо изнутри архива (из временной папки Temp).\n\n"
                "Сначала распакуй всю папку AIGuard в постоянное место (например, на Рабочий стол) "
                "и запускай оттуда — иначе ярлыки и задачи админки не будут работать.\n\n"
                "Всё равно открыть программу сейчас?",
                "AI Guard — Распакуй архив",
                0x04 | 0x30,
            )
            if res == 7:  # IDNO
                sys.exit(0)
    except Exception:
        pass


def run_gui(start_in_tray: bool = False, forced_mode: Optional[str] = None, no_elevate: bool = False) -> None:
    _warn_if_launched_from_temp()
    cfg_boot = load_config()
    active_mode = forced_mode if forced_mode in ("simple", "advanced") else str(cfg_boot.get("ui_mode") or "simple")

    # 1. Single-instance ДО elevation (админский экземпляр примет PostMessage благодаря UIPI-фильтру!)
    _mutex = _acquire_single_instance_or_focus(forced_mode=forced_mode)

    # 2. Если не админ и установлена задача Планировщика — мгновенно перезапускаемся БЕЗ UAC!
    if not elevation.is_admin() and not no_elevate and bool(cfg_boot.get("always_admin", True)):
        mode_key = "tray" if start_in_tray else active_mode
        if elevation.try_launch_via_admin_task(mode_key):
            sys.exit(0)

    from firewall_killswitch import (
        disable_firewall_killswitch,
        enable_firewall_killswitch,
        get_firewall_status,
    )
    from optimizer import (
        AutoHealEngine,
        apply_fixes,
        auto_heal_happ_routing_if_idle,
        build_fix_plan,
        disable_windows_system_doh,
        restore_original_timezone,
    )
    from preflight import invalidate_reputation_cache, run_preflight
    import updater
    updater.cleanup_old_backups()
    from system_tools import (
        WEBVIEW2_DOWNLOAD_URL,
        GlobalHotkeyListener,
        check_webview2_runtime,
        clear_webview_cache_if_ui_changed,
        detect_installed_apps,
        enable_dark_titlebar,
        force_foreground_window,
        get_autostart,
        get_resource_path,
        install_shortcuts,
        launch_claude,
        launch_google_target,
        launch_vpn_client,
        open_app_folder,
        open_external_url,
        run_selftest,
        set_autostart,
        write_crash_log,
    )
    from watchdog import TunnelWatchdog
    from win_tray import NativeTrayIcon

    wv = check_webview2_runtime()
    if not wv.get("ok"):
        ans = ctypes.windll.user32.MessageBoxW(
            0,
            f"{wv.get('reason', '')}\n\n"
            "Для отображения интерфейса AI Guard нужен официальный компонент Microsoft Edge WebView2 Runtime.\n\n"
            "Открыть официальную страницу загрузки Microsoft?",
            "AI Guard — Требуется WebView2",
            0x04 | 0x30,
        )
        if ans == 6:
            webbrowser.open(WEBVIEW2_DOWNLOAD_URL)
        sys.exit(1)

    import webview

    # Тихая автоправка Happ routing.json до старта Happ
    try:
        auto_heal_happ_routing_if_idle()
    except Exception:
        pass

    cfg = load_config()
    cfg["autostart"] = get_autostart()
    state: Dict[str, Any] = {
        "config": cfg,
        "window": None,
        "tray": None,
        "hotkey": None,
        "watchdog": None,
        "auto_heal": None,
        "exiting": False,
        "visible": not start_in_tray,
        "hwnd": 0,
        "last_preflight": None,
        "last_update_info": None,
        "active_mode": active_mode,
    }

    def _eval_js_safe(code: str) -> None:
        win = state.get("window")
        if not win or state.get("exiting"):
            return

        def _worker() -> None:
            if state.get("exiting"):
                return
            try:
                win.evaluate_js(code)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _notify_tray(title: str, msg: str, level: str = "info") -> None:
        tr = state.get("tray")
        if tr:
            try:
                tr.notify(msg, title, level=level)
            except Exception:
                pass

    def _update_tray_tooltip_from_pf(pf: Dict[str, Any]) -> None:
        tr = state.get("tray")
        if not tr:
            return
        verdict = pf.get("verdict")
        cc = (pf.get("claude_exit") or {}).get("country_code") or "?"
        sc = pf.get("composite_score")
        if verdict == "safe":
            tr.update_tooltip(f"AI Guard — Можно открывать ({cc}, {sc}/100)")
        elif verdict == "danger":
            tr.update_tooltip(f"AI Guard — СТОП! Риск ({cc}, {sc}/100)")
        else:
            tr.update_tooltip(f"AI Guard — Есть замечания ({cc}, {sc}/100)")

    def _do_kill(source: str = "manual", dropped_adapters: Optional[List[str]] = None) -> Dict[str, Any]:
        c = state["config"]
        wd = state.get("watchdog")
        if wd and source in ("manual", "hotkey"):
            wd.pause_briefly(8.0)
        res = execute_kill(
            level=int(c.get("protection_level", 2)),
            do_dns_flush=bool(c.get("dns_flush", True)),
            kill_antigravity=bool(c.get("kill_antigravity", True)),
        )
        res["source"] = source
        if dropped_adapters:
            res["dropped_adapters"] = dropped_adapters
        tz_res = _maybe_restore_tz_after_kill(c)
        if tz_res:
            res["tz_restore"] = tz_res
        return res

    def _perform_hotkey_kill() -> None:
        r = _do_kill(source="hotkey")
        tz_note = " Пояс возвращён." if (r.get("tz_restore") or {}).get("ok") else ""
        if r.get("success"):
            _notify_tray(
                "AI Guard — Killswitch OK",
                f"Закрыто процессов: {r['total_killed']} ({r['elapsed_ms']} мс).{tz_note} Можно выключать VPN.",
                level="info",
            )
        else:
            _notify_tray(
                "AI Guard — Внимание!",
                "Часть процессов не закрылась — нужны права Админа.",
                level="error",
            )
        payload = json.dumps(r, ensure_ascii=False)
        _eval_js_safe(f"window.onGlobalHotkeyKill && window.onGlobalHotkeyKill({payload});")

    def _on_watchdog_vpn_drop(dropped_adapters: List[str]) -> None:
        r = _do_kill(source="watchdog", dropped_adapters=dropped_adapters)
        ad_str = ", ".join(dropped_adapters) if dropped_adapters else "VPN"
        if r.get("success"):
            _notify_tray(
                "AI Guard — Туннель упал!",
                f"Потерян {ad_str}! Авто-Killswitch закрыл {r['total_killed']} процессов ({r['elapsed_ms']} мс).",
                level="warn",
            )
        else:
            _notify_tray(
                "AI Guard — Туннель упал!",
                f"Потерян {ad_str}! Часть процессов не закрылась — проверь вручную.",
                level="error",
            )
        payload = json.dumps(r, ensure_ascii=False)
        _eval_js_safe(f"window.onWatchdogKill && window.onWatchdogKill({payload});")

    def _on_watchdog_state(wd_st: Dict[str, Any]) -> None:
        payload = json.dumps(wd_st, ensure_ascii=False)
        _eval_js_safe(f"window.onWatchdogState && window.onWatchdogState({payload});")

    def _on_auto_heal_update(ah_st: Dict[str, Any]) -> None:
        payload = json.dumps(ah_st, ensure_ascii=False)
        _eval_js_safe(f"window.onAutoHealUpdate && window.onAutoHealUpdate({payload});")

    def _sync_watchdog() -> None:
        wd = state.get("watchdog")
        if wd is None:
            wd = TunnelWatchdog(
                on_vpn_drop=_on_watchdog_vpn_drop,
                on_state_change=_on_watchdog_state,
                poll_interval=0.5,
            )
            state["watchdog"] = wd
        wd.set_enabled(bool(state["config"].get("auto_kill_on_vpn_drop", True)))

    def _sync_hotkey() -> None:
        hk = state.get("hotkey")
        if hk is None:
            hk = GlobalHotkeyListener(_perform_hotkey_kill)
            state["hotkey"] = hk
        if bool(state["config"].get("hotkey_enabled", True)):
            hk.start()
        else:
            hk.stop()

    def _run_preflight_internal(use_cache: bool = False) -> Dict[str, Any]:
        c = state["config"]
        pf = run_preflight(
            chrome_profile=str(c.get("chrome_profile") or "Default"),
            protection_level=int(c.get("protection_level", 2)),
            launch_target=str(c.get("launch_target") or "chrome"),
            pinned_country=str(c.get("pinned_country") or "ANY"),
            pinned_ipv4=str(c.get("pinned_ipv4") or ""),
            kill_antigravity=bool(c.get("kill_antigravity", True)),
            google_chrome_profile=str(c.get("google_chrome_profile") or "Default"),
            use_cache=use_cache,
        )
        pf["fix_plan"] = build_fix_plan(pf, c)
        wd = state.get("watchdog")
        pf["watchdog"] = wd.get_status() if wd else {"enabled": False, "state": "disabled", "adapters": []}
        pf["admin"] = elevation.get_admin_task_status()
        state["last_preflight"] = pf
        _update_tray_tooltip_from_pf(pf)
        return pf

    def _save_patch(patch: Dict[str, Any]) -> Dict[str, Any]:
        merged = dict(state["config"])
        merged.update(patch or {})
        saved = save_config(merged)
        saved["autostart"] = get_autostart()
        state["config"] = saved
        return saved

    def _apply_fixes_internal(action_ids: List[str], pf: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        wd = state.get("watchdog")
        pause_cb = wd.pause_briefly if wd else None
        target_pf = pf or state.get("last_preflight") or {}
        return apply_fixes(action_ids, target_pf, state["config"], _save_patch, pause_watchdog_cb=pause_cb)

    def _show_window(switch_mode: Optional[str] = None) -> None:
        win = state.get("window")
        if not win or state.get("exiting"):
            return
        state["visible"] = True
        try:
            win.show()
            win.restore()
        except Exception:
            pass
        hwnd = state.get("hwnd") or 0
        if not hwnd:
            try:
                if hasattr(win, "native") and win.native:
                    hwnd = int(win.native.Handle.ToInt64())
                    state["hwnd"] = hwnd
            except Exception:
                pass
        if hwnd:
            force_foreground_window(hwnd)
            enable_dark_titlebar(hwnd)

        if switch_mode in ("simple", "advanced"):
            state["active_mode"] = switch_mode
            threading.Timer(
                0.1,
                lambda: _eval_js_safe(f"window.switchUiMode && window.switchUiMode('{switch_mode}');"),
            ).start()
        threading.Timer(
            0.14,
            lambda: _eval_js_safe("window.onWindowVisibility && window.onWindowVisibility(true);"),
        ).start()

    def _show_and_check() -> None:
        _show_window()
        threading.Timer(0.2, lambda: _eval_js_safe("window.triggerRecheck && window.triggerRecheck();")).start()

    def _full_exit() -> None:
        state["exiting"] = True
        for key in ("auto_heal", "watchdog", "hotkey", "tray"):
            obj = state.get(key)
            if obj:
                try:
                    obj.stop()
                except Exception:
                    pass
        win = state.get("window")
        if win:
            try:
                win.destroy()
            except Exception:
                pass

    _sync_watchdog()
    _sync_hotkey()

    auto_heal = AutoHealEngine(
        get_cfg=lambda: dict(state["config"]),
        run_check_fn=lambda use_c: _run_preflight_internal(use_cache=use_c),
        apply_fixes_fn=lambda ids, pf: _apply_fixes_internal(ids, pf),
        on_update=_on_auto_heal_update,
    )
    state["auto_heal"] = auto_heal

    class JsBridge:
        def get_initial_state(self) -> Dict[str, Any]:
            c = load_config()
            c["autostart"] = get_autostart()
            state["config"] = c
            hk = state.get("hotkey")
            wd = state.get("watchdog")
            return {
                "version": APP_VERSION,
                "display_name": APP_DISPLAY_NAME,
                "github_repo": GITHUB_REPO,
                "config": c,
                "mode": state.get("active_mode", c.get("ui_mode", "simple")),
                "admin": elevation.get_admin_task_status(),
                "apps": detect_installed_apps(),
                "processes": scan_processes(int(c.get("protection_level", 2)), bool(c.get("kill_antigravity", True))),
                "firewall": get_firewall_status(use_cache=True),
                "watchdog": wd.get_status() if wd else {"enabled": False, "state": "disabled", "adapters": []},
                "auto_heal": auto_heal.get_state(),
                "history": load_history()[:25],
                "hotkey_active": bool(hk and hk.is_registered),
                "visible": bool(state.get("visible", True)),
                "tab": os.environ.get("CG_TAB", ""),
            }

        def set_ui_mode(self, mode: str) -> Dict[str, Any]:
            m = "advanced" if mode == "advanced" else "simple"
            state["active_mode"] = m
            return _save_patch({"ui_mode": m})

        def run_preflight(self, force_refresh: bool = True) -> Dict[str, Any]:
            if force_refresh:
                invalidate_reputation_cache()
            return _run_preflight_internal(use_cache=not bool(force_refresh))

        def get_fix_plan(self) -> Dict[str, Any]:
            return build_fix_plan(state.get("last_preflight") or {}, state["config"])

        def apply_fixes(self, action_ids: List[str]) -> Dict[str, Any]:
            return _apply_fixes_internal(action_ids)

        def restore_timezone(self) -> Dict[str, Any]:
            return restore_original_timezone(state["config"])

        def disable_system_dns(self) -> Dict[str, Any]:
            return disable_windows_system_doh()

        def start_auto_heal(self) -> Dict[str, Any]:
            auto_heal.start()
            return auto_heal.get_state()

        def stop_auto_heal(self) -> Dict[str, Any]:
            auto_heal.stop(wait=False)
            return auto_heal.get_state()

        def get_auto_heal_state(self) -> Dict[str, Any]:
            return auto_heal.get_state()

        def notify_webrtc_result(self, leaked: bool, ips: Optional[List[str]] = None) -> None:
            auto_heal.set_webrtc_leaked(bool(leaked))

        def scan_processes(self) -> Dict[str, Any]:
            if not state.get("visible"):
                return {"paused": True}
            c = state["config"]
            return scan_processes(int(c.get("protection_level", 2)), bool(c.get("kill_antigravity", True)))

        def execute_kill(self) -> Dict[str, Any]:
            return _do_kill(source="manual")

        def flush_dns(self) -> Dict[str, str]:
            return flush_dns()

        def launch_claude(self) -> Dict[str, Any]:
            return launch_claude(state["config"])

        def launch_google(self) -> Dict[str, Any]:
            return launch_google_target(state["config"])

        def launch_vpn(self) -> Dict[str, Any]:
            return launch_vpn_client()

        def launch_happ(self) -> Dict[str, Any]:
            return launch_vpn_client()

        def get_firewall_status(self) -> Dict[str, Any]:
            return get_firewall_status(use_cache=False)

        def enable_firewall_killswitch(self, include_chrome: Optional[bool] = None, include_agy: Optional[bool] = None) -> Dict[str, Any]:
            c = state["config"]
            ic = bool(c.get("firewall_include_chrome", False)) if include_chrome is None else bool(include_chrome)
            ia = bool(c.get("firewall_include_agy", True)) if include_agy is None else bool(include_agy)
            return enable_firewall_killswitch(include_chrome=ic, include_agy=ia)

        def disable_firewall_killswitch(self) -> Dict[str, Any]:
            return disable_firewall_killswitch()

        def get_watchdog_status(self) -> Dict[str, Any]:
            wd = state.get("watchdog")
            return wd.get_status() if wd else {"enabled": False, "state": "disabled", "adapters": []}

        def get_admin_status(self) -> Dict[str, Any]:
            return elevation.get_admin_task_status()

        def install_admin_mode(self) -> Dict[str, Any]:
            res = elevation.install_admin_tasks(enable_autostart=bool(state["config"].get("autostart", False)))
            if res.get("ok"):
                _save_patch({"always_admin": True})
            return res

        def uninstall_admin_mode(self) -> Dict[str, Any]:
            return elevation.uninstall_admin_tasks()

        def relaunch_as_admin(self) -> Dict[str, Any]:
            mode_flag = "--advanced" if state.get("active_mode") == "advanced" else "--simple"
            if elevation.try_launch_via_admin_task(state.get("active_mode", "simple")):
                threading.Timer(0.25, _full_exit).start()
                return {"ok": True, "message": "Перезапускаю с правами админа без UAC…"}
            ok = elevation.relaunch_elevated_uac([mode_flag, "--no-elevate"])
            if ok:
                threading.Timer(0.25, _full_exit).start()
                return {"ok": True, "message": "Перезапускаю с правами админа…"}
            return {"ok": False, "message": "Отменено в окне UAC."}

        def pin_current_server(self, include_ipv4: bool = True) -> Dict[str, Any]:
            pf = state.get("last_preflight") or {}
            ge = pf.get("general_exit") or {}
            ce = pf.get("claude_exit") or {}
            cc = str(ge.get("country_code") or ce.get("country_code") or "").upper()
            ip4 = str(ge.get("ipv4") or "") if include_ipv4 else ""
            if not cc and not ip4:
                return {"ok": False, "message": "Сначала выполни проверку, чтобы определить текущий сервер."}
            saved = _save_patch({"pinned_country": cc or "ANY", "pinned_ipv4": ip4})
            return {
                "ok": True,
                "config": saved,
                "message": f"Закреплён сервер: {cc or 'ANY'}" + (f" ({ip4})" if ip4 else ""),
            }

        def unpin_server(self) -> Dict[str, Any]:
            saved = _save_patch({"pinned_country": "ANY", "pinned_ipv4": ""})
            return {"ok": True, "config": saved, "message": "Привязка сервера сброшена (любая поддерживаемая страна)"}

        def open_url(self, url: str) -> Dict[str, Any]:
            return open_external_url(url)

        def open_app_folder(self) -> Dict[str, Any]:
            return open_app_folder()

        def update_config(self, patch: Dict[str, Any]) -> Dict[str, Any]:
            prev_wd = bool(state["config"].get("auto_kill_on_vpn_drop", True))
            prev_hk = bool(state["config"].get("hotkey_enabled", True))
            saved = _save_patch(patch or {})
            if bool(saved.get("auto_kill_on_vpn_drop", True)) != prev_wd:
                _sync_watchdog()
            if bool(saved.get("hotkey_enabled", True)) != prev_hk:
                _sync_hotkey()
            return saved

        def set_autostart(self, enabled: bool) -> Dict[str, Any]:
            r = set_autostart(bool(enabled))
            if r.get("ok"):
                _save_patch({"autostart": bool(enabled)})
            return r

        def install_shortcuts(self) -> Dict[str, Any]:
            return install_shortcuts(include_desktop_kill=False)

        def run_selftest(self) -> Dict[str, Any]:
            hk = state.get("hotkey")
            return run_selftest(bool(hk and hk.is_registered))

        def export_diagnostics(self) -> str:
            pf = state.get("last_preflight") or {}
            hk = state.get("hotkey")
            ce = pf.get("claude_exit") or {}
            gex = pf.get("google_exit") or {}
            pin = pf.get("pin") or {}
            fw = pf.get("firewall") or {}
            adm = elevation.get_admin_task_status()
            nrpt = pf.get("nrpt_info") or {}
            lines = [
                f"AI Guard (Claude x Agy) v{APP_VERSION} · Windows {platform.release()} ({platform.machine()})",
                f"Admin: is_admin={adm.get('is_admin')}, task_installed={adm.get('installed')}, target_matches={adm.get('target_matches')}",
                f"Verdict: {pf.get('verdict', 'n/a')} · Score: {pf.get('composite_score', '?')}/100 · Time: {pf.get('elapsed_ms', '?')} ms · Cache: {pf.get('from_cache', False)}",
                f"Pin: country={pin.get('country') or 'ANY'}, ipv4_pinned={bool(pin.get('ipv4'))}, violated={bool(pin.get('violated'))}",
                f"Claude Exit: {ce.get('country_code', '?')} {ce.get('ip_version', '')}, WARP={ce.get('warp', False)}, PoP={ce.get('colo', '-')}",
                f"Google/Antigravity: cc={gex.get('country_code', '?')}, GL={gex.get('google_gl', '-')}, ok={gex.get('ok')}, geo_blocked={gex.get('geo_blocked')}",
                f"Firewall KS: active={fw.get('active')}, rules={fw.get('rule_count', 0)}, chrome={fw.get('has_chrome')}, agy={fw.get('has_agy')}",
                f"NRPT: aiguard_doh={nrpt.get('aiguard_doh_active')}, ag_unlocker={nrpt.get('has_ag_unlocker')}, manage_system_dns={bool(state['config'].get('manage_system_dns', True))}",
                "Checks:",
            ]
            for ch in pf.get("checks") or []:
                lines.append(f"  [{ch.get('status')}] {ch.get('id')}: {ch.get('value')}")
            st = run_selftest(bool(hk and hk.is_registered))
            lines.append("Self-test:")
            for it in st.get("items") or []:
                lines.append(f"  [{'OK' if it.get('ok') else 'FAIL'}] {it.get('name')}: {it.get('detail')}")
            return "\n".join(lines)

        def clear_history(self) -> List[Dict[str, Any]]:
            return clear_history()

        def check_updates(self) -> Dict[str, Any]:
            info = updater.check_for_updates()
            state["last_update_info"] = info
            return info

        def apply_update(self) -> Dict[str, Any]:
            return updater.download_and_apply_update(
                release_info=state.get("last_update_info"),
                on_exit_cb=lambda: threading.Timer(0.3, _full_exit).start(),
            )

    def _start_tray() -> None:
        ico = get_resource_path(os.path.join("assets", "app_icon.ico"))
        tr = NativeTrayIcon(
            ico_path=ico if os.path.exists(ico) else "",
            tooltip=f"AI Guard v{APP_VERSION} (Claude × Agy)",
            on_show=_show_window,
            on_check=_show_and_check,
            on_kill=_perform_hotkey_kill,
            on_exit=_full_exit,
        )
        try:
            tr.start()
            state["tray"] = tr
        except Exception:
            write_crash_log("Tray init warning:\n" + traceback.format_exc())

    ui_dir = get_resource_path(os.path.join("src", "ui"))
    index_html = os.path.join(ui_dir, "index.html")
    ico_path = get_resource_path(os.path.join("assets", "app_icon.ico"))
    clear_webview_cache_if_ui_changed(WEBVIEW_DATA_DIR, ui_dir, APP_VERSION)

    _start_tray()

    window = webview.create_window(
        title=WINDOW_TITLE,
        url=index_html,
        js_api=JsBridge(),
        width=1180,
        height=780,
        min_size=(820, 620),
        background_color="#121317",
        hidden=bool(start_in_tray),
    )
    state["window"] = window

    def _on_shown() -> None:
        try:
            hwnd = 0
            if hasattr(window, "native") and window.native:
                hwnd = int(window.native.Handle.ToInt64())
            if not hwnd:
                hwnd = int(ctypes.windll.user32.FindWindowW(None, WINDOW_TITLE) or 0)
            if hwnd:
                state["hwnd"] = hwnd
                enable_dark_titlebar(hwnd)
        except Exception:
            pass

    def _on_closing() -> bool:
        if state.get("exiting"):
            return True
        tr = state.get("tray")
        if bool(state["config"].get("minimize_to_tray", True)) and tr and tr.is_icon_added:
            state["visible"] = False
            try:
                auto_heal.stop(wait=False)
                window.hide()
            except Exception:
                pass
            _eval_js_safe("window.onWindowVisibility && window.onWindowVisibility(false);")
            return False
        state["exiting"] = True
        for key in ("auto_heal", "watchdog", "hotkey", "tray"):
            obj = state.get(key)
            if obj:
                try:
                    obj.stop()
                except Exception:
                    pass
        return True

    window.events.shown += _on_shown
    window.events.closing += _on_closing

    try:
        webview.start(
            gui="edgechromium",
            storage_path=WEBVIEW_DATA_DIR,
            private_mode=False,
            icon=ico_path if os.path.exists(ico_path) else None,
            debug=False,
        )
    except Exception:
        write_crash_log(traceback.format_exc())
        try:
            ctypes.windll.user32.MessageBoxW(
                0,
                f"Не удалось запустить окно AI Guard.\n\nПодробности записаны в:\n{CRASH_LOG_PATH}",
                "AI Guard — Ошибка запуска",
                0x10,
            )
        except Exception:
            pass
    finally:
        state["exiting"] = True
        for key in ("auto_heal", "watchdog", "hotkey", "tray"):
            obj = state.get(key)
            if obj:
                try:
                    obj.stop()
                except Exception:
                    pass


def main() -> None:
    args = sys.argv[1:]
    low_args = [a.lower() for a in args]

    if any(a in ("--kill", "/kill", "-k") for a in low_args):
        sys.exit(_run_cli_kill(args))

    if any(a in ("--install-admin-task",) for a in low_args):
        res = elevation.install_admin_tasks()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res.get("ok") else 1)

    if any(a in ("--uninstall-admin-task",) for a in low_args):
        res = elevation.uninstall_admin_tasks()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res.get("ok") else 1)

    if any(a in ("--check", "/check") for a in low_args):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
        from preflight import run_preflight
        cfg = load_config()
        pf = run_preflight(
            chrome_profile=str(cfg.get("chrome_profile") or "Default"),
            protection_level=int(cfg.get("protection_level", 2)),
            launch_target=str(cfg.get("launch_target") or "chrome"),
            pinned_country=str(cfg.get("pinned_country") or "ANY"),
            pinned_ipv4=str(cfg.get("pinned_ipv4") or ""),
            kill_antigravity=bool(cfg.get("kill_antigravity", True)),
            google_chrome_profile=str(cfg.get("google_chrome_profile") or "Default"),
            use_cache=False,
        )
        print(json.dumps(pf, ensure_ascii=False, indent=2))
        sys.exit(1 if pf.get("verdict") == "danger" else 0)

    forced_mode: Optional[str] = None
    if any(a in ("--simple", "/simple") for a in low_args):
        forced_mode = "simple"
    elif any(a in ("--advanced", "--pro", "/advanced", "/pro") for a in low_args):
        forced_mode = "advanced"

    start_in_tray = any(a in ("--tray", "/tray") for a in low_args)
    no_elevate = any(a in ("--no-elevate", "/no-elevate") for a in low_args)
    run_gui(start_in_tray=start_in_tray, forced_mode=forced_mode, no_elevate=no_elevate)


if __name__ == "__main__":
    main()
