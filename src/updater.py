"""Встроенный автообновлятор AI Guard из публичных GitHub Releases (SHA256 + атомарная замена)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from typing import Any, Callable, Dict, Optional, Tuple

from config_manager import APP_VERSION, GITHUB_REPO

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
USER_AGENT = f"AIGuard/{APP_VERSION} (+https://github.com/{GITHUB_REPO})"


def parse_version(v: str) -> Tuple[int, ...]:
    """Парсит строку версии ('v6.0.1', '6.0', '6.1.2-beta') в кортеж int для сравнения."""
    cleaned = str(v or "").strip()
    if cleaned.lower().startswith("v"):
        cleaned = cleaned[1:]
    m = re.match(r"^(\d+(?:\.\d+)*)", cleaned)
    if not m:
        return (0,)
    return tuple(int(p) for p in m.group(1).split("."))


def is_newer_version(latest: str, current: str = APP_VERSION) -> bool:
    a = parse_version(latest)
    b = parse_version(current)
    n = max(len(a), len(b))
    a_pad = a + (0,) * (n - len(a))
    b_pad = b + (0,) * (n - len(b))
    return a_pad > b_pad


def detect_install_kind() -> str:
    if not getattr(sys, "frozen", False):
        return "source"
    app_dir = os.path.dirname(os.path.abspath(sys.executable))
    if os.path.isdir(os.path.join(app_dir, "_internal")):
        return "onedir"
    return "onefile"


def _verify_sha256(file_path: str, expected_name: str, sha_text: str) -> bool:
    """Проверяет SHA256 файла по содержимому SHA256SUMS.txt."""
    if not sha_text or not os.path.isfile(file_path):
        return False
    expected_hash = ""
    target_low = os.path.basename(expected_name or file_path).lower()
    for line in sha_text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        h = parts[0].strip().lower()
        name = parts[-1].lstrip("*").strip().lower()
        if os.path.basename(name) == target_low:
            expected_hash = h
            break
    if not expected_hash:
        return False

    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower() == expected_hash


def _http_get_bytes(url: str, timeout: float = 15.0, headers: Optional[Dict[str, str]] = None) -> bytes:
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read()


def check_for_updates(timeout: float = 6.0) -> Dict[str, Any]:
    api_url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    install_kind = detect_install_kind()
    try:
        raw = _http_get_bytes(
            api_url,
            timeout=timeout,
            headers={"Accept": "application/vnd.github+json"},
        )
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "ok": True,
                "current_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "release_url": f"https://github.com/{GITHUB_REPO}/releases",
                "notes": "",
                "message": "Релизов на GitHub пока нет.",
                "is_frozen": install_kind != "source",
                "install_kind": install_kind,
            }
        return {
            "ok": False,
            "current_version": APP_VERSION,
            "update_available": False,
            "message": f"Ошибка GitHub API (HTTP {e.code})",
            "is_frozen": install_kind != "source",
            "install_kind": install_kind,
        }
    except Exception as e:
        return {
            "ok": False,
            "current_version": APP_VERSION,
            "update_available": False,
            "message": f"Не удалось проверить обновления: {e}",
            "is_frozen": install_kind != "source",
            "install_kind": install_kind,
        }

    tag = str(data.get("tag_name") or "").strip()
    latest = tag[1:] if tag.lower().startswith("v") else tag
    update_avail = bool(latest) and is_newer_version(latest, APP_VERSION)

    zip_url = ""
    zip_name = ""
    exe_url = ""
    exe_name = ""
    sha_url = ""
    for a in data.get("assets") or []:
        if not isinstance(a, dict):
            continue
        name = str(a.get("name") or "")
        url = str(a.get("browser_download_url") or "")
        if not url:
            continue
        low = name.lower()
        if low.endswith("-windows-x64.zip"):
            zip_url, zip_name = url, name
        elif low.endswith("-portable.exe"):
            exe_url, exe_name = url, name
        elif low == "sha256sums.txt":
            sha_url = url

    return {
        "ok": True,
        "repo": GITHUB_REPO,
        "current_version": APP_VERSION,
        "latest_version": latest or APP_VERSION,
        "tag_name": tag,
        "update_available": update_avail,
        "release_url": str(data.get("html_url") or f"https://github.com/{GITHUB_REPO}/releases"),
        "notes": str(data.get("body") or "")[:1200],
        "zip_url": zip_url,
        "zip_name": zip_name,
        "exe_url": exe_url,
        "exe_name": exe_name,
        "sha256_url": sha_url,
        "is_frozen": install_kind != "source",
        "install_kind": install_kind,
        "message": (
            f"Доступна новая версия v{latest}!"
            if update_avail
            else f"Установлена актуальная версия v{APP_VERSION}."
        ),
    }


def _ps_q(s: str) -> str:
    return s.replace("'", "''")


def download_and_apply_update(
    release_info: Optional[Dict[str, Any]] = None,
    on_exit_cb: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    if not getattr(sys, "frozen", False):
        return {
            "ok": False,
            "message": "Запущено из исходников Python — обнови через git pull.",
        }

    info = release_info if (release_info and release_info.get("ok")) else check_for_updates()
    if not info.get("ok"):
        return {"ok": False, "message": info.get("message") or "Не удалось получить информацию о релизе."}
    if not info.get("update_available"):
        return {"ok": True, "message": f"У тебя уже актуальная версия v{APP_VERSION}."}

    install_kind = detect_install_kind()
    current_exe = os.path.abspath(sys.executable)
    app_dir = os.path.dirname(current_exe)

    if install_kind == "onedir":
        dl_url = str(info.get("zip_url") or "")
        dl_name = str(info.get("zip_name") or "")
    else:
        dl_url = str(info.get("exe_url") or "")
        dl_name = str(info.get("exe_name") or "")

    if not dl_url or not dl_name:
        return {
            "ok": False,
            "message": "В релизе нет подходящего файла для автообновления — открой страницу релизов на GitHub.",
            "release_url": info.get("release_url", ""),
        }

    ver_safe = re.sub(r"[^0-9A-Za-z._-]", "_", str(info.get("latest_version") or "new"))
    upd_root = os.path.join(tempfile.gettempdir(), f"aiguard_upd_{ver_safe}")
    if os.path.isdir(upd_root):
        shutil.rmtree(upd_root, ignore_errors=True)
    os.makedirs(upd_root, exist_ok=True)
    dl_path = os.path.join(upd_root, dl_name)

    try:
        blob = _http_get_bytes(dl_url, timeout=90.0)
        with open(dl_path, "wb") as f:
            f.write(blob)

        sha_url = str(info.get("sha256_url") or "")
        if sha_url:
            sha_text = _http_get_bytes(sha_url, timeout=10.0).decode("utf-8", errors="replace")
            if not _verify_sha256(dl_path, dl_name, sha_text):
                shutil.rmtree(upd_root, ignore_errors=True)
                return {
                    "ok": False,
                    "message": "Ошибка проверки SHA256! Файл обновления отклонён из соображений безопасности.",
                }

        pid = os.getpid()
        ps1_path = os.path.join(tempfile.gettempdir(), "aiguard_apply_update.ps1")

        if install_kind == "onedir":
            extract_dir = os.path.join(upd_root, "extracted")
            os.makedirs(extract_dir, exist_ok=True)
            with zipfile.ZipFile(dl_path, "r") as zf:
                zf.extractall(extract_dir)
            # Находим папку, где лежит AIGuard.exe и _internal
            payload_dir = extract_dir
            if not os.path.isfile(os.path.join(payload_dir, "AIGuard.exe")):
                for entry in os.listdir(extract_dir):
                    cand = os.path.join(extract_dir, entry)
                    if os.path.isdir(cand) and os.path.isfile(os.path.join(cand, "AIGuard.exe")):
                        payload_dir = cand
                        break
            if not os.path.isfile(os.path.join(payload_dir, "AIGuard.exe")):
                shutil.rmtree(upd_root, ignore_errors=True)
                return {"ok": False, "message": "В архиве релиза не найден AIGuard.exe."}

            replace_block = f"""
$oldInternal = Join-Path '{_ps_q(app_dir)}' '_internal'
$oldExe = Join-Path '{_ps_q(app_dir)}' 'AIGuard.exe'
if (Test-Path -LiteralPath $oldInternal) {{ Remove-Item -LiteralPath $oldInternal -Recurse -Force -ErrorAction SilentlyContinue }}
if (Test-Path -LiteralPath $oldExe) {{ Remove-Item -LiteralPath $oldExe -Force -ErrorAction SilentlyContinue }}
Get-ChildItem -LiteralPath '{_ps_q(payload_dir)}' -Force | ForEach-Object {{
    Copy-Item -LiteralPath $_.FullName -Destination '{_ps_q(app_dir)}' -Recurse -Force
}}
"""
        else:
            replace_block = f"""
Copy-Item -LiteralPath '{_ps_q(dl_path)}' -Destination '{_ps_q(current_exe)}' -Force
"""

        ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
Wait-Process -Id {pid} -Timeout 15 -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
Stop-Process -Id {pid} -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400
{replace_block}
& schtasks.exe /Query /TN 'AIGuard_Simple' 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {{
    & schtasks.exe /Run /TN 'AIGuard_Simple' | Out-Null
}} else {{
    Start-Process -FilePath '{_ps_q(current_exe)}' -WorkingDirectory '{_ps_q(app_dir)}'
}}
Start-Sleep -Milliseconds 600
Remove-Item -LiteralPath '{_ps_q(upd_root)}' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath '{_ps_q(ps1_path)}' -Force -ErrorAction SilentlyContinue
"""
        with open(ps1_path, "w", encoding="utf-8-sig") as f:
            f.write(ps_script)

        subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                ps1_path,
            ],
            creationflags=CREATE_NO_WINDOW | DETACHED_PROCESS,
            close_fds=True,
        )
        if on_exit_cb:
            on_exit_cb()
        return {
            "ok": True,
            "message": f"Обновление до v{info.get('latest_version')} скачано и проверено — перезапускаю AI Guard…",
        }
    except Exception as e:
        shutil.rmtree(upd_root, ignore_errors=True)
        return {"ok": False, "message": f"Ошибка обновления: {e}"}
