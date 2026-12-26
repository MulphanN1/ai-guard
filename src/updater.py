"""Встроенный автообновлятор AI Guard из публичных GitHub Releases (SHA256 + атомарная замена + fallback при 403)."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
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
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
USER_AGENT = f"AIGuard/{APP_VERSION} (+https://github.com/{GITHUB_REPO})"
UPDATE_LOG_PATH = os.path.join(tempfile.gettempdir(), "aiguard_update.log")
RELEASES_LATEST_WEB = f"https://github.com/{GITHUB_REPO}/releases/latest"

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TH32CS_SNAPPROCESS = 0x00000002

_PS_UPDATER_SCRIPT = r"""param(
    [Parameter(Mandatory = $true)]
    [string]$JobPath
)

$ErrorActionPreference = 'Stop'
$job = Get-Content -LiteralPath $JobPath -Raw -Encoding UTF8 | ConvertFrom-Json
$logPath = [string]$job.log_path

function Write-Log([string]$msg) {
    try {
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Add-Content -LiteralPath $logPath -Value "[$ts] $msg" -Encoding UTF8
    } catch {}
}

function Show-UpdateError([string]$msg) {
    if (-not $job.show_error_popup) { return }
    try {
        $ws = New-Object -ComObject WScript.Shell
        $null = $ws.Popup("AI Guard update failed:`n$msg`n`nLog: $logPath", 0, "AI Guard - Update Error", 16)
    } catch {}
}

function Get-ProcPath([int]$procId) {
    try {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction Stop
        if ($p -and $p.ExecutablePath) { return [string]$p.ExecutablePath }
    } catch {}
    try {
        $gp = Get-Process -Id $procId -ErrorAction Stop
        if ($gp.Path) { return [string]$gp.Path }
    } catch {}
    return ""
}

function Wait-ExitSafe([int]$targetPid, [string]$expectedExe, [int]$timeoutSec) {
    if ($targetPid -le 0) { return }
    if ($expectedExe) {
        $pPath = Get-ProcPath $targetPid
        if ($pPath -and ($pPath.ToLowerInvariant() -ne $expectedExe.ToLowerInvariant())) {
            Write-Log "Skip PID $targetPid (path mismatch: $pPath)"
            return
        }
    }
    Write-Log "Waiting for PID $targetPid (timeout ${timeoutSec}s)"
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {
            Write-Log "PID $targetPid exited cleanly"
            return
        }
        Start-Sleep -Milliseconds 300
    }
    if ($expectedExe) {
        $pPath = Get-ProcPath $targetPid
        if ($pPath -and ($pPath.ToLowerInvariant() -ne $expectedExe.ToLowerInvariant())) {
            Write-Log "Skip force-stop PID $targetPid (path changed: $pPath)"
            return
        }
    }
    try {
        Write-Log "Force-stopping PID $targetPid"
        Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
    } catch {}
    for ($i = 0; $i -lt 15; $i++) {
        if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 250
    }
}

function Move-Or-Copy([string]$src, [string]$dst) {
    try {
        Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
    } catch {
        Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
        Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-Relaunch($jobObj) {
    if (-not $jobObj.relaunch) { return }
    $curExe = [string]$jobObj.current_exe
    $appDir = [string]$jobObj.app_dir
    $taskName = [string]$jobObj.task_name
    $useTask = $false
    if ($taskName) {
        try {
            $xmlRaw = & schtasks.exe /Query /TN $taskName /XML 2>$null
            if ($LASTEXITCODE -eq 0 -and $xmlRaw) {
                [xml]$xmlDoc = ($xmlRaw -join "`n")
                $cmd = [string]$xmlDoc.Task.Actions.Exec.Command
                if ($cmd) {
                    $normTask = [System.IO.Path]::GetFullPath($cmd.Trim('"')).ToLowerInvariant()
                    $normCur = [System.IO.Path]::GetFullPath($curExe).ToLowerInvariant()
                    if ($normTask -eq $normCur) { $useTask = $true }
                }
            }
        } catch {
            Write-Log "Task check warning: $($_.Exception.Message)"
        }
    }
    if ($useTask) {
        Write-Log "Relaunching via scheduled task $taskName"
        & schtasks.exe /Run /TN $taskName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Log "Scheduled task relaunch failed (exit=$LASTEXITCODE), falling back to Start-Process"
            Start-Process -FilePath $curExe -WorkingDirectory $appDir | Out-Null
        } else {
            Write-Log "Scheduled task $taskName triggered (exit=0)"
        }
    } else {
        Write-Log "Relaunching directly: $curExe"
        Start-Process -FilePath $curExe -WorkingDirectory $appDir | Out-Null
    }
}

try {
    Write-Log "=== Update job started: kind=$($job.kind) target=$($job.current_exe) ==="
    $curExe = [string]$job.current_exe
    $appDir = [string]$job.app_dir
    $normCur = [System.IO.Path]::GetFullPath($curExe)

    Wait-ExitSafe ([int]$job.pid) $normCur 20
    if ([int]$job.parent_pid -gt 0) {
        Wait-ExitSafe ([int]$job.parent_pid) $normCur 15
    }
    Start-Sleep -Milliseconds 600

    $backupExe = "$curExe.old"
    $backupInternal = Join-Path $appDir '_internal.old'

    if ($job.kind -eq 'onedir') {
        $payloadDir = [string]$job.payload_dir
        $targetExe = Join-Path $appDir 'AIGuard.exe'
        $targetInternal = Join-Path $appDir '_internal'
        $swappedExe = $false
        $swappedInternal = $false

        $lastErr = ""
        for ($try = 1; $try -le 25; $try++) {
            try {
                if (Test-Path -LiteralPath $backupExe) { Remove-Item -LiteralPath $backupExe -Force -ErrorAction SilentlyContinue }
                if (Test-Path -LiteralPath $backupInternal) { Remove-Item -LiteralPath $backupInternal -Recurse -Force -ErrorAction SilentlyContinue }
                if (Test-Path -LiteralPath $targetExe) {
                    Rename-Item -LiteralPath $targetExe -NewName 'AIGuard.exe.old' -Force -ErrorAction Stop
                    $swappedExe = $true
                }
                if (Test-Path -LiteralPath $targetInternal) {
                    Rename-Item -LiteralPath $targetInternal -NewName '_internal.old' -Force -ErrorAction Stop
                    $swappedInternal = $true
                }
                $lastErr = ""
                break
            } catch {
                $lastErr = $_.Exception.Message
                Write-Log "onedir rename attempt $try failed: $lastErr"
                if ($swappedExe -and -not $swappedInternal -and (Test-Path -LiteralPath $backupExe)) {
                    try { Rename-Item -LiteralPath $backupExe -NewName 'AIGuard.exe' -Force -ErrorAction Stop } catch {}
                    $swappedExe = $false
                }
                Start-Sleep -Milliseconds 1000
            }
        }
        if ($lastErr) { throw "Failed to move old files aside: $lastErr" }

        try {
            $items = Get-ChildItem -LiteralPath $payloadDir -Force
            foreach ($it in $items) {
                $lowName = $it.Name.ToLowerInvariant()
                if ($lowName -eq 'data' -or $lowName -eq 'portable.flag') { continue }
                Copy-Item -LiteralPath $it.FullName -Destination $appDir -Recurse -Force -ErrorAction Stop
            }
            if (-not (Test-Path -LiteralPath $targetExe)) {
                throw "New AIGuard.exe missing after copy"
            }
            Write-Log "onedir swap succeeded"
        } catch {
            Write-Log "onedir copy failed, rolling back: $($_.Exception.Message)"
            if (Test-Path -LiteralPath $targetExe) { Remove-Item -LiteralPath $targetExe -Force -ErrorAction SilentlyContinue }
            if (Test-Path -LiteralPath $targetInternal) { Remove-Item -LiteralPath $targetInternal -Recurse -Force -ErrorAction SilentlyContinue }
            if ($swappedExe -and (Test-Path -LiteralPath $backupExe)) {
                Rename-Item -LiteralPath $backupExe -NewName 'AIGuard.exe' -Force -ErrorAction SilentlyContinue
            }
            if ($swappedInternal -and (Test-Path -LiteralPath $backupInternal)) {
                Rename-Item -LiteralPath $backupInternal -NewName '_internal' -Force -ErrorAction SilentlyContinue
            }
            throw
        }
    } else {
        $newFile = [string]$job.new_file
        $curName = [System.IO.Path]::GetFileName($curExe)
        $bakName = "$curName.old"
        $swapped = $false
        $lastErr = ""
        for ($try = 1; $try -le 25; $try++) {
            try {
                if (Test-Path -LiteralPath $backupExe) { Remove-Item -LiteralPath $backupExe -Force -ErrorAction SilentlyContinue }
                if (Test-Path -LiteralPath $curExe) {
                    Rename-Item -LiteralPath $curExe -NewName $bakName -Force -ErrorAction Stop
                    $swapped = $true
                }
                $lastErr = ""
                break
            } catch {
                $lastErr = $_.Exception.Message
                Write-Log "onefile rename attempt $try failed: $lastErr"
                Start-Sleep -Milliseconds 1000
            }
        }
        if ($lastErr) { throw "Failed to rename running EXE: $lastErr" }

        try {
            Move-Or-Copy $newFile $curExe
            if (-not (Test-Path -LiteralPath $curExe)) {
                throw "New EXE missing after swap"
            }
            Write-Log "onefile swap succeeded"
        } catch {
            Write-Log "onefile move failed, rolling back: $($_.Exception.Message)"
            if ($swapped -and (Test-Path -LiteralPath $backupExe)) {
                Rename-Item -LiteralPath $backupExe -NewName $curName -Force -ErrorAction SilentlyContinue
            }
            throw
        }
    }

    Invoke-Relaunch $job
    Start-Sleep -Milliseconds 2000

    try {
        if (Test-Path -LiteralPath $backupExe) { Remove-Item -LiteralPath $backupExe -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $backupInternal) { Remove-Item -LiteralPath $backupInternal -Recurse -Force -ErrorAction SilentlyContinue }
        if ($job.upd_root -and (Test-Path -LiteralPath ([string]$job.upd_root))) {
            Remove-Item -LiteralPath ([string]$job.upd_root) -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch {}
    Write-Log "=== Update job completed ==="
    exit 0
} catch {
    Write-Log "FATAL: $($_.Exception.Message)"
    Show-UpdateError $_.Exception.Message
    exit 1
} finally {
    try {
        if ($JobPath -and (Test-Path -LiteralPath $JobPath)) {
            Remove-Item -LiteralPath $JobPath -Force -ErrorAction SilentlyContinue
        }
    } catch {}
    try {
        if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
            Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}
"""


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


def cleanup_old_backups() -> None:
    """Тихо подчищает оставшиеся .old файлы после успешного самообновления."""
    if not getattr(sys, "frozen", False):
        return
    try:
        exe = os.path.abspath(sys.executable)
        app_dir = os.path.dirname(exe)
        for p in (f"{exe}.old", os.path.join(app_dir, "AIGuard.exe.old")):
            if os.path.isfile(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        old_internal = os.path.join(app_dir, "_internal.old")
        if os.path.isdir(old_internal):
            shutil.rmtree(old_internal, ignore_errors=True)
    except Exception:
        pass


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


def _download_stream(url: str, dest_path: str, timeout: float = 90.0) -> int:
    """Скачивает файл потоком (не грузит 15+ МБ целиком в ОЗУ) с 1 повтором."""
    last_err: Optional[Exception] = None
    ctx = ssl.create_default_context()
    part_path = dest_path + ".part"
    for attempt in range(2):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": USER_AGENT, "Accept": "application/octet-stream"},
            )
            total = 0
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp, open(part_path, "wb") as out:
                while True:
                    chunk = resp.read(128 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    total += len(chunk)
            if total < 1_000_000:
                raise RuntimeError(f"Скачанный файл слишком мал ({total} байт)")
            os.replace(part_path, dest_path)
            return total
        except Exception as exc:
            last_err = exc
            try:
                if os.path.exists(part_path):
                    os.unlink(part_path)
            except OSError:
                pass
            if attempt == 1:
                break
    raise RuntimeError(f"Не удалось скачать файл обновления: {last_err}")


def _resolve_latest_tag_redirect(timeout: float = 6.0) -> str:
    """Fallback без API rate-limit (актуально на общих VPN IP): читает редирект /releases/latest."""
    req = urllib.request.Request(
        RELEASES_LATEST_WEB,
        method="HEAD",
        headers={"User-Agent": USER_AGENT},
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        final_url = resp.geturl() or ""
    m = re.search(r"/releases/tag/([^/?#]+)", final_url)
    return m.group(1) if m else ""


def _build_info_from_tag(tag: str, install_kind: str, source: str = "redirect_fallback") -> Dict[str, Any]:
    latest = tag[1:] if tag.lower().startswith("v") else tag
    update_avail = bool(latest) and is_newer_version(latest, APP_VERSION)
    zip_name = f"AIGuard-{tag}-Windows-x64.zip"
    exe_name = f"AIGuard-{tag}-Windows-x64-Portable.exe"
    base = f"https://github.com/{GITHUB_REPO}/releases/download/{tag}"
    return {
        "ok": True,
        "repo": GITHUB_REPO,
        "source": source,
        "current_version": APP_VERSION,
        "latest_version": latest or APP_VERSION,
        "tag_name": tag,
        "update_available": update_avail,
        "release_url": f"https://github.com/{GITHUB_REPO}/releases/tag/{tag}",
        "notes": "",
        "zip_url": f"{base}/{zip_name}",
        "zip_name": zip_name,
        "exe_url": f"{base}/{exe_name}",
        "exe_name": exe_name,
        "sha256_url": f"{base}/SHA256SUMS.txt",
        "is_frozen": install_kind != "source",
        "install_kind": install_kind,
        "message": (
            f"Доступна новая версия v{latest}!"
            if update_avail
            else f"Установлена актуальная версия v{APP_VERSION}."
        ),
    }


def check_for_updates(timeout: float = 6.0) -> Dict[str, Any]:
    api_url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    install_kind = detect_install_kind()
    api_err_msg = ""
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
        api_err_msg = f"GitHub API HTTP {e.code}"
        data = None
    except Exception as e:
        api_err_msg = str(e)
        data = None

    if data is None:
        try:
            tag = _resolve_latest_tag_redirect(timeout=timeout)
            if tag:
                return _build_info_from_tag(tag, install_kind, source="redirect_fallback")
        except Exception:
            pass
        return {
            "ok": False,
            "current_version": APP_VERSION,
            "update_available": False,
            "message": f"Не удалось проверить обновления: {api_err_msg}",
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
        "source": "github_api",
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


def _get_process_image_path(pid: int) -> str:
    if os.name != "nt" or pid <= 0:
        return ""
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return buf.value
            return ""
        finally:
            k32.CloseHandle(h)
    except Exception:
        return ""


def _get_matching_parent_pid(current_exe: str) -> int:
    """Возвращает PID родителя ТОЛЬКО если это тот же EXE (PyInstaller --onefile bootloader)."""
    if os.name != "nt":
        return 0
    try:
        ppid = os.getppid()
        if ppid <= 0 or ppid == os.getpid():
            return 0
        parent_path = _get_process_image_path(ppid)
        if parent_path and os.path.normcase(os.path.abspath(parent_path)) == os.path.normcase(os.path.abspath(current_exe)):
            return ppid
    except Exception:
        pass
    return 0


def write_update_job_and_script(
    *,
    kind: str,
    current_exe: str,
    app_dir: str,
    pid: int,
    parent_pid: int = 0,
    new_file: str = "",
    payload_dir: str = "",
    upd_root: str = "",
    log_path: str = UPDATE_LOG_PATH,
    task_name: str = "AIGuard_Simple",
    relaunch: bool = True,
    show_error_popup: bool = True,
    script_dir: Optional[str] = None,
) -> Tuple[str, str]:
    """Пишет чистый ASCII PowerShell-скрипт + JSON-задание (безопасно для кириллицы и пробелов)."""
    base_dir = script_dir or tempfile.gettempdir()
    os.makedirs(base_dir, exist_ok=True)
    ps1_path = os.path.join(base_dir, "aiguard_apply_update.ps1")
    job_path = os.path.join(base_dir, "aiguard_update_job.json")
    job = {
        "kind": kind,
        "current_exe": os.path.abspath(current_exe),
        "app_dir": os.path.abspath(app_dir),
        "new_file": os.path.abspath(new_file) if new_file else "",
        "payload_dir": os.path.abspath(payload_dir) if payload_dir else "",
        "pid": int(pid),
        "parent_pid": int(parent_pid),
        "upd_root": os.path.abspath(upd_root) if upd_root else "",
        "log_path": os.path.abspath(log_path),
        "task_name": task_name,
        "relaunch": bool(relaunch),
        "show_error_popup": bool(show_error_popup),
    }
    with open(job_path, "w", encoding="utf-8") as f:
        json.dump(job, f, ensure_ascii=False, indent=2)
    with open(ps1_path, "w", encoding="utf-8-sig") as f:
        f.write(_PS_UPDATER_SCRIPT)
    return ps1_path, job_path


def _spawn_detached_updater(cmd_args: List[str]) -> str:
    """Запускает powershell-апдейтер вне Job Object задачи Планировщика (WMI -> breakaway -> Popen)."""
    if sys.platform == "win32":
        env = dict(os.environ)
        env["AIG_UPD_CMD"] = subprocess.list2cmdline(cmd_args)
        ps_wmi = (
            "$si = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0 }; "
            "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
            "-Arguments @{ CommandLine = $env:AIG_UPD_CMD; ProcessStartupInformation = $si }; "
            "if ($r.ReturnValue -ne 0 -or -not $r.ProcessId) { exit 2 }; "
            "Write-Output $r.ProcessId"
        )
        try:
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    ps_wmi,
                ],
                env=env,
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
                timeout=10,
            )
            if res.returncode == 0 and (res.stdout or "").strip().isdigit():
                return "wmi"
        except Exception:
            pass

        try:
            subprocess.Popen(
                cmd_args,
                creationflags=CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
                close_fds=True,
            )
            return "breakaway"
        except OSError:
            pass

    subprocess.Popen(
        cmd_args,
        creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        close_fds=True,
    )
    return "popen"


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
        _download_stream(dl_url, dl_path, timeout=90.0)

        sha_url = str(info.get("sha256_url") or "")
        if sha_url:
            sha_text = _http_get_bytes(sha_url, timeout=15.0).decode("utf-8", errors="replace")
            if not _verify_sha256(dl_path, dl_name, sha_text):
                shutil.rmtree(upd_root, ignore_errors=True)
                return {
                    "ok": False,
                    "message": "Ошибка проверки SHA256! Файл обновления отклонён из соображений безопасности.",
                }

        payload_dir = ""
        if install_kind == "onedir":
            extract_dir = os.path.join(upd_root, "extracted")
            os.makedirs(extract_dir, exist_ok=True)
            with zipfile.ZipFile(dl_path, "r") as zf:
                zf.extractall(extract_dir)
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

        ps1_path, job_path = write_update_job_and_script(
            kind=install_kind,
            current_exe=current_exe,
            app_dir=app_dir,
            pid=os.getpid(),
            parent_pid=_get_matching_parent_pid(current_exe),
            new_file=dl_path if install_kind != "onedir" else "",
            payload_dir=payload_dir,
            upd_root=upd_root,
            log_path=UPDATE_LOG_PATH,
            task_name="AIGuard_Simple",
            relaunch=True,
            show_error_popup=True,
        )

        _spawn_detached_updater(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                ps1_path,
                "-JobPath",
                job_path,
            ]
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
