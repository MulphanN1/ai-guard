"""Юнит-тесты AI Guard v6.0 (строго с моками — живые процессы и VPN не трогаются)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import patch

SRC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import config_manager
import elevation
import optimizer
import preflight
import system_tools
import updater
import watchdog


def _fake_stats(names):
    return {n: SimpleNamespace(isup=True) for n in names}


def test_watchdog_ignores_radmin_and_teredo():
    fake_ifs = _fake_stats([
        "Ethernet",
        "Radmin VPN",
        "Teredo Tunneling Pseudo-Interface",
        "vEthernet (Default Switch)",
    ])
    fake_route = {"if_index": 5, "alias": "Ethernet", "next_hop": "192.168.1.1", "is_vpn": False}
    with patch("watchdog.psutil.net_if_stats", return_value=fake_ifs), patch(
        "watchdog.get_default_route_interface", return_value=fake_route
    ):
        st = watchdog.detect_vpn_state()
    assert st["active"] is False
    assert st["adapters"] == []
    assert "Radmin VPN" in st["ignored_adapters"]
    assert "Teredo Tunneling Pseudo-Interface" in st["ignored_adapters"]


def test_watchdog_triggers_when_happ_drops_even_with_radmin_and_teredo():
    dropped = []
    states = []
    wd = watchdog.TunnelWatchdog(on_vpn_drop=dropped.extend, on_state_change=states.append, poll_interval=0.5)

    up_state = {
        "adapters": ["happ-xray"],
        "ignored_adapters": ["Radmin VPN", "Teredo Tunneling Pseudo-Interface"],
        "route_iface": "happ-xray",
        "route_next_hop": "0.0.0.0",
        "routed_via_vpn": True,
        "active": True,
    }
    down_state = {
        "adapters": [],
        "ignored_adapters": ["Radmin VPN", "Teredo Tunneling Pseudo-Interface"],
        "route_iface": "Ethernet",
        "route_next_hop": "192.168.1.1",
        "routed_via_vpn": False,
        "active": False,
    }

    with patch("watchdog.detect_vpn_state", return_value=up_state):
        wd.set_enabled(True)
    assert wd.get_status()["state"] == "armed"

    with patch("watchdog.detect_vpn_state", return_value=down_state):
        wd._tick_once()
        assert dropped == []  # 1-й страйк ещё не срабатывает
        wd._tick_once()
        assert dropped == ["happ-xray"]  # 2-й страйк — мгновенный триггер!
    assert wd.get_status()["state"] == "triggered"
    wd.stop()


def test_watchdog_triggers_when_route_falls_back_to_ethernet():
    dropped = []
    wd = watchdog.TunnelWatchdog(on_vpn_drop=dropped.extend, poll_interval=0.5)

    up_state = {
        "adapters": ["happ-xray"],
        "ignored_adapters": [],
        "route_iface": "happ-xray",
        "route_next_hop": "0.0.0.0",
        "routed_via_vpn": True,
        "active": True,
    }
    # happ-xray адаптер формально Up, но маршрут 1.1.1.1 уже слетел на Ethernet!
    leaked_state = {
        "adapters": ["happ-xray"],
        "ignored_adapters": [],
        "route_iface": "Ethernet",
        "route_next_hop": "192.168.1.1",
        "routed_via_vpn": False,
        "active": True,
    }

    with patch("watchdog.detect_vpn_state", return_value=up_state):
        wd.set_enabled(True)
    with patch("watchdog.detect_vpn_state", return_value=leaked_state):
        wd._tick_once()
        wd._tick_once()
    assert dropped == ["happ-xray"]
    wd.stop()


def test_google_services_parallel_no_false_penalty_when_cloudcode_times_out():
    def fake_http_get(url, timeout=4.5, extra_headers=None, use_cookies=False):
        if "cloudcode-pa.googleapis.com" in url:
            return {"ok": False, "status": 0, "body": "", "latency_ms": 4000, "error": "timed out"}
        if "generativelanguage.googleapis.com" in url:
            return {"ok": False, "status": 404, "body": "", "latency_ms": 180, "error": "HTTP 404"}
        if "gemini.google.com" in url:
            return {"ok": True, "status": 200, "body": "<html>Gemini</html>", "latency_ms": 300, "error": ""}
        if "antigravity.google" in url:
            return {"ok": True, "status": 200, "body": "<html>AG</html>", "latency_ms": 200, "error": ""}
        if "youtube.com" in url:
            return {"ok": True, "status": 200, "body": '"GL":"IT"', "latency_ms": 250, "error": ""}
        return {"ok": False, "status": 0, "body": "", "latency_ms": 0, "error": "unexpected"}

    with patch("preflight._http_get", side_effect=fake_http_get):
        res = preflight._probe_google_services()

    assert res["antigravity_api"]["ok"] is True
    assert res["antigravity_api"]["generativelanguage_ok"] is True
    assert res["antigravity_api"]["cloudcode_ok"] is False
    assert res["ok"] is True
    assert res["google_gl"] == "IT"
    assert res["geo_blocked"] is False


def test_preflight_reputation_cache_reused():
    calls = {"nc": 0, "ipnet": 0, "ipwho": 0}

    def fake_trace(url):
        ip = "2001:db8::1" if "claude" in url or "anthropic" in url else "203.0.113.10"
        return {"ok": True, "status": 200, "latency_ms": 120, "ip": ip, "ip_version": "IPv6" if ":" in ip else "IPv4", "loc": "IT", "colo": "MXP", "warp": ":" in ip, "tls": "TLSv1.3", "error": ""}

    def fake_nc(ip):
        calls["nc"] += 1
        return {"ok": True, "trust_score": 80, "country_code": "IT", "city": "Milan", "org": "CF", "is_datacenter": True, "is_tor": False, "is_abuser": False}

    def fake_ipnet(ip):
        calls["ipnet"] += 1
        return {"ok": True, "score": 70, "country_code": "IT", "city": "Milan", "isp": "CF", "is_datacenter": True, "is_tor": False, "abuse": False, "dnsbl": {}}

    def fake_ipwho(ip):
        calls["ipwho"] += 1
        return {"ok": True, "country_code": "IT", "country": "Italy", "city": "Milan", "isp": "ISP", "timezone": "Europe/Rome", "utc_offset_sec": 3600}

    preflight.invalidate_reputation_cache()
    with patch("preflight._probe_cf_trace", side_effect=fake_trace), \
         patch("preflight._probe_ipv4_fallback", return_value={"ok": True, "ip": "203.0.113.10", "latency_ms": 80}), \
         patch("preflight._probe_google_services", return_value={"ok": True, "google_gl": "IT", "google_gl_ru": "Италия", "geo_blocked": False, "gemini": {"ok": True, "latency_ms": 200}, "antigravity_web": {"ok": True, "latency_ms": 150}, "antigravity_api": {"ok": True, "latency_ms": 180}}), \
         patch("preflight._probe_edns", return_value={"ok": True, "ip": "1.1.1.1", "geo": "Italy", "country_hint": "Italy", "latency_ms": 90}), \
         patch("preflight._probe_anthropic_status", return_value={"ok": True, "indicator": "none", "description_ru": "OK"}), \
         patch("preflight.scan_processes", return_value={"vpn_processes": [{"label": "Happ"}], "watched_active_count": 0}), \
         patch("preflight._detect_local_vpn_net", return_value={"adapters": ["happ-xray"], "ignored_adapters": [], "route_iface": "happ-xray", "routed_via_vpn": True, "proxy_enabled": False, "proxy_server": ""}), \
         patch("preflight.get_firewall_status", return_value={"active": True, "rule_count": 6}), \
         patch("preflight.append_history", return_value=[]), \
         patch("preflight.load_history", return_value=[]), \
         patch("preflight._probe_net_coffee", side_effect=fake_nc), \
         patch("preflight._probe_ipnet_coffee", side_effect=fake_ipnet), \
         patch("preflight._probe_ipwho", side_effect=fake_ipwho):
        r1 = preflight.run_preflight(use_cache=True)
        r2 = preflight.run_preflight(use_cache=True)

    assert r1["from_cache"] is False
    assert r2["from_cache"] is True
    assert calls["ipnet"] == 1
    assert calls["ipwho"] == 1


def test_auto_heal_engine_fixes_and_reaches_ready():
    step = {"n": 0}
    applied = []

    def fake_check(use_cache):
        step["n"] += 1
        if step["n"] == 1:
            return {
                "verdict": "caution",
                "composite_score": 72,
                "verdict_subtitle": "DNS leak",
                "firewall": {"active": False},
                "watchdog": {"enabled": True, "state": "armed"},
                "pin": {"violated": False, "reasons": []},
                "google_exit": {"geo_blocked": False},
                "claude_exit": {"reachable": True},
                "checks": [{"id": "vpn", "status": "pass"}, {"id": "dns", "status": "warn"}],
                "fix_plan": {
                    "items": [
                        {"id": "fix_happ_dns", "title": "DoH", "checked": True},
                        {"id": "enable_firewall", "title": "FW", "checked": True},
                    ],
                    "can_restore_tz": False,
                    "original_tz": "",
                },
            }
        return {
            "verdict": "safe",
            "composite_score": 91,
            "verdict_subtitle": "OK",
            "firewall": {"active": True},
            "watchdog": {"enabled": True, "state": "armed"},
            "pin": {"violated": False, "reasons": []},
            "google_exit": {"geo_blocked": False},
            "claude_exit": {"reachable": True},
            "checks": [{"id": "vpn", "status": "pass"}, {"id": "dns", "status": "pass"}],
            "fix_plan": {"items": [], "can_restore_tz": False, "original_tz": ""},
        }

    def fake_apply(ids, pf):
        applied.append(list(ids))
        return {"ok": True, "results": [{"id": i, "ok": True, "message": f"fixed {i}"} for i in ids]}

    cfg = {
        "auto_heal_max_cycles": 5,
        "auto_heal_interval_sec": 0.05,
        "auto_heal_fix_vpn": True,
        "auto_heal_fix_dns": True,
        "auto_heal_fix_firewall": True,
        "auto_heal_fix_tz": True,
        "auto_heal_fix_chrome": True,
    }
    eng = optimizer.AutoHealEngine(get_cfg=lambda: cfg, run_check_fn=fake_check, apply_fixes_fn=fake_apply)
    eng.start()
    eng._thread.join(timeout=5.0)
    st = eng.get_state()
    assert st["phase"] == "ready"
    assert st["score"] == 91
    assert applied == [["fix_happ_dns", "enable_firewall"]]


def test_auto_heal_engine_pin_violation_goes_waiting_manual():
    def fake_check(use_cache):
        return {
            "verdict": "danger",
            "composite_score": 20,
            "verdict_subtitle": "Wrong country",
            "firewall": {"active": True},
            "watchdog": {"enabled": True, "state": "armed"},
            "pin": {"violated": True, "reasons": ["Claude через PL вместо IT"]},
            "google_exit": {"geo_blocked": False},
            "claude_exit": {"reachable": True},
            "checks": [{"id": "vpn", "status": "pass"}, {"id": "dns", "status": "pass"}],
            "fix_plan": {"items": [], "can_restore_tz": False, "original_tz": ""},
        }

    cfg = {"auto_heal_max_cycles": 1, "auto_heal_interval_sec": 0.05, "auto_heal_fix_firewall": True}
    eng = optimizer.AutoHealEngine(get_cfg=lambda: cfg, run_check_fn=fake_check, apply_fixes_fn=lambda ids, pf: {"ok": True, "results": []})
    eng.start()
    eng._thread.join(timeout=5.0)
    st = eng.get_state()
    assert st["phase"] == "waiting_manual"
    assert "PL вместо IT" in st["message"]


def test_elevation_task_xml_valid_and_highest():
    xml_str = elevation.build_task_xml(
        command=r"C:\Apps\AIGuard\AIGuard.exe",
        arguments="--simple --no-elevate",
        working_dir=r"C:\Apps\AIGuard",
        description="Test task",
        user_id=r"DESKTOP\user",
        logon_trigger=True,
    )
    root = ET.fromstring(xml_str.replace('encoding="UTF-16"', ""))
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert root.find(".//t:RunLevel", ns).text == "HighestAvailable"
    assert root.find(".//t:LogonType", ns).text == "InteractiveToken"
    assert root.find(".//t:ExecutionTimeLimit", ns).text == "PT0S"
    assert root.find(".//t:LogonTrigger", ns) is not None
    assert root.find(".//t:Command", ns).text == r"C:\Apps\AIGuard\AIGuard.exe"


def test_config_manager_preserves_v53_fields():
    v53_raw = {
        "pinned_country": "IT",
        "pinned_ipv4": "203.0.113.10",
        "original_timezone": "Russian Standard Time",
        "ui_zoom": 170,
        "firewall_include_chrome": False,
    }
    clean = config_manager._sanitize_config(v53_raw)
    assert clean["pinned_country"] == "IT"
    assert clean["pinned_ipv4"] == "203.0.113.10"
    assert clean["original_timezone"] == "Russian Standard Time"
    assert clean["ui_zoom"] == 170
    assert clean["ui_mode"] == "simple"
    assert clean["firewall_include_agy"] is True
    assert clean["always_admin"] is True
    assert clean["auto_heal_on_simple"] is True


def test_updater_version_compare():
    assert updater.parse_version("v6.0.1") == (6, 0, 1)
    assert updater.is_newer_version("v6.0.1", "6.0") is True
    assert updater.is_newer_version("v6.1.0", "6.0.9") is True
    assert updater.is_newer_version("v6.0.1", "6.0.1") is False
    assert updater.is_newer_version("v5.9.9", "6.0.1") is False


def test_updater_check_for_updates_mocked():
    fake_payload = {
        "tag_name": "v9.9.0",
        "html_url": "https://github.com/MulphanN1/ai-guard/releases/tag/v9.9.0",
        "body": "Test release notes",
        "assets": [
            {
                "name": "AIGuard-v9.9.0-Windows-x64.zip",
                "browser_download_url": "https://example.com/a.zip",
            },
            {
                "name": "AIGuard-v9.9.0-Windows-x64-Portable.exe",
                "browser_download_url": "https://example.com/a.exe",
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://example.com/SHA256SUMS.txt",
            },
        ],
    }
    with patch("updater._http_get_bytes", return_value=json.dumps(fake_payload).encode("utf-8")):
        info = updater.check_for_updates()
    assert info["ok"] is True
    assert info["update_available"] is True
    assert info["latest_version"] == "9.9.0"
    assert info["zip_url"] == "https://example.com/a.zip"
    assert info["exe_url"] == "https://example.com/a.exe"
    assert info["sha256_url"] == "https://example.com/SHA256SUMS.txt"


def test_updater_sha256_verification(tmp_path):
    f = tmp_path / "AIGuard-v6.0.1-Windows-x64.zip"
    data = b"hello aiguard release"
    f.write_bytes(data)
    good_hash = hashlib.sha256(data).hexdigest()
    sha_txt = f"{good_hash}  AIGuard-v6.0.1-Windows-x64.zip\n"
    assert updater._verify_sha256(str(f), f.name, sha_txt) is True
    bad_txt = f"{'0' * 64}  AIGuard-v6.0.1-Windows-x64.zip\n"
    assert updater._verify_sha256(str(f), f.name, bad_txt) is False


def test_manage_system_dns_toggle_and_disable_ps():
    assert config_manager._sanitize_config({})["manage_system_dns"] is True
    assert config_manager._sanitize_config({"manage_system_dns": False})["manage_system_dns"] is False

    pf = {
        "checks": [{"id": "dns", "status": "warn"}],
        "dns_detail": {"sys_is_ru": True, "doh_is_ru": False, "chrome_doh": {"ok": True}},
        "firewall": {"active": True},
    }
    plan_on = optimizer.build_fix_plan(pf, {"manage_system_dns": True, "launch_target": "chrome"})
    plan_off = optimizer.build_fix_plan(pf, {"manage_system_dns": False, "launch_target": "chrome"})
    assert any(it["id"] == "fix_happ_dns" for it in plan_on["items"])
    assert not any(it["id"] == "fix_happ_dns" for it in plan_off["items"])

    eng = optimizer.AutoHealEngine(
        get_cfg=lambda: {"manage_system_dns": False, "auto_heal_fix_dns": True},
        run_check_fn=lambda _: {},
        apply_fixes_fn=lambda ids, pf: {"ok": True, "results": []},
    )
    allowed = eng._allowed_fix_ids(
        [{"id": "fix_happ_dns", "checked": True}, {"id": "flush_dns", "checked": True}],
        {"manage_system_dns": False, "auto_heal_fix_dns": True},
        {},
    )
    assert allowed == ["flush_dns"]

    with patch("optimizer.elevation.run_ps_admin") as mock_ps:
        res = optimizer.apply_fixes(["fix_happ_dns"], pf, {"manage_system_dns": False})
    assert res["ok"] is True
    mock_ps.assert_not_called()

    ps_disable = optimizer._build_disable_windows_doh_ps()
    assert "AIGuard_DoH" in ps_disable
    assert "Remove-DnsClientNrptRule" in ps_disable
    assert "Add-DnsClientNrptRule" not in ps_disable
    assert "AG_UNLOCKER" not in ps_disable


def test_auto_heal_skips_only_system_dns_when_disabled():
    def fake_check(_):
        return {
            "verdict": "caution",
            "composite_score": 83,
            "verdict_subtitle": "DNS RU",
            "firewall": {"active": True},
            "watchdog": {"enabled": True, "state": "armed"},
            "pin": {"violated": False, "reasons": []},
            "google_exit": {"geo_blocked": False},
            "claude_exit": {"reachable": True},
            "dns_detail": {"sys_is_ru": True, "doh_is_ru": False, "chrome_doh": {"ok": True}},
            "deductions": [
                {"points": -8, "label": "Системный DNS резолвится через российский узел (EDNS)", "tier": "important"},
                {"points": -5, "label": "IP датацентра", "tier": "myth"},
            ],
            "checks": [{"id": "vpn", "status": "pass"}, {"id": "dns", "status": "warn"}],
            "fix_plan": {"items": [], "can_restore_tz": False, "original_tz": ""},
        }

    cfg = {
        "manage_system_dns": False,
        "auto_heal_max_cycles": 3,
        "auto_heal_interval_sec": 0.05,
        "auto_heal_fix_dns": True,
        "auto_heal_fix_firewall": True,
    }
    eng = optimizer.AutoHealEngine(get_cfg=lambda: cfg, run_check_fn=fake_check, apply_fixes_fn=lambda ids, pf: {"ok": True, "results": []})
    eng.start()
    eng._thread.join(timeout=5.0)
    st = eng.get_state()
    assert st["phase"] == "ready"
    assert st["score"] == 83


def test_updater_redirect_fallback_on_403():
    import urllib.error
    err = urllib.error.HTTPError("https://api.github.com/...", 403, "rate limit", {}, None)
    with patch("updater._http_get_bytes", side_effect=err), patch(
        "updater._resolve_latest_tag_redirect", return_value="v9.8.7"
    ):
        info = updater.check_for_updates()
    assert info["ok"] is True
    assert info["source"] == "redirect_fallback"
    assert info["latest_version"] == "9.8.7"
    assert info["update_available"] is True
    assert info["zip_name"] == "AIGuard-v9.8.7-Windows-x64.zip"
    assert info["exe_name"] == "AIGuard-v9.8.7-Windows-x64-Portable.exe"


def test_updater_write_job_and_script_cyrillic(tmp_path):
    app_dir = tmp_path / "Папка (тест)"
    app_dir.mkdir()
    exe = app_dir / "AIGuard.exe"
    exe.write_bytes(b"old")
    new_f = tmp_path / "new.exe"
    new_f.write_bytes(b"new")
    ps1, job = updater.write_update_job_and_script(
        kind="onefile",
        current_exe=str(exe),
        app_dir=str(app_dir),
        pid=12345,
        parent_pid=0,
        new_file=str(new_f),
        upd_root=str(tmp_path / "upd"),
        log_path=str(tmp_path / "update.log"),
        relaunch=False,
        show_error_popup=False,
        script_dir=str(tmp_path),
    )
    payload = json.loads(open(job, encoding="utf-8").read())
    assert payload["kind"] == "onefile"
    assert payload["current_exe"].endswith("AIGuard.exe")
    assert "param(" in open(ps1, encoding="utf-8-sig").read()


def test_launch_unelevated_direct_when_not_admin():
    with patch("system_tools.elevation.is_admin", return_value=False), patch(
        "system_tools.subprocess.Popen"
    ) as mock_popen:
        mode = system_tools.launch_unelevated([r"C:\Apps\Antigravity.exe"])
    assert mode == "direct"
    mock_popen.assert_called_once_with([r"C:\Apps\Antigravity.exe"], cwd=None, close_fds=True)


def test_launch_unelevated_uses_shell_token_and_com_fallback_when_admin():
    with patch("system_tools.sys.platform", "win32"), patch(
        "system_tools.elevation.is_admin", return_value=True
    ), patch("system_tools._launch_via_shell_token", return_value=True) as mock_tok, patch(
        "system_tools.subprocess.Popen"
    ) as mock_popen:
        mode = system_tools.launch_unelevated([r"C:\Apps\Antigravity.exe", "--flag"])
    assert mode == "token"
    mock_tok.assert_called_once()
    mock_popen.assert_not_called()

    with patch("system_tools.sys.platform", "win32"), patch(
        "system_tools.elevation.is_admin", return_value=True
    ), patch("system_tools._launch_via_shell_token", return_value=False), patch(
        "system_tools._launch_via_explorer_com", return_value=True
    ) as mock_com, patch("system_tools.subprocess.Popen") as mock_popen:
        mode2 = system_tools.launch_unelevated([r"C:\Apps\Chrome.exe", "https://claude.ai"])
    assert mode2 == "shell_com"
    mock_com.assert_called_once()
    mock_popen.assert_not_called()


def test_launch_google_and_claude_call_launch_unelevated():
    with patch("system_tools.find_antigravity_exe", return_value=r"C:\Apps\Antigravity.exe"), patch(
        "system_tools.launch_unelevated", return_value="token"
    ) as mock_launch:
        res = system_tools.launch_google_target({"google_launch_target": "antigravity_2"})
    assert res["ok"] is True
    mock_launch.assert_called_once_with([r"C:\Apps\Antigravity.exe"])

    with patch("system_tools.find_claude_desktop_exe", return_value=r"C:\Apps\claude.exe"), patch(
        "system_tools.launch_unelevated", return_value="token"
    ) as mock_launch:
        res2 = system_tools.launch_claude({"launch_target": "claude_desktop"})
    assert res2["ok"] is True
    mock_launch.assert_called_once_with([r"C:\Apps\claude.exe"])


def test_updater_spawn_detached_uses_wmi_then_fallbacks():
    ok_res = SimpleNamespace(returncode=0, stdout="4242\n", stderr="")
    with patch("updater.sys.platform", "win32"), patch(
        "updater.subprocess.run", return_value=ok_res
    ) as mock_run, patch("updater.subprocess.Popen") as mock_popen:
        mode = updater._spawn_detached_updater(["powershell.exe", "-File", "a.ps1"])
    assert mode == "wmi"
    mock_run.assert_called_once()
    mock_popen.assert_not_called()

    fail_res = SimpleNamespace(returncode=2, stdout="", stderr="wmi error")
    with patch("updater.sys.platform", "win32"), patch(
        "updater.subprocess.run", return_value=fail_res
    ), patch("updater.subprocess.Popen", side_effect=[OSError("denied"), None]) as mock_popen:
        mode2 = updater._spawn_detached_updater(["powershell.exe", "-File", "a.ps1"])
    assert mode2 == "popen"
    assert mock_popen.call_count == 2
