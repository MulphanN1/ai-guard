"""Управление постоянными правами администратора без UAC через Планировщик Windows."""
from __future__ import annotations

import ctypes
import getpass
import os
import re
import subprocess
import sys
import tempfile
import xml.sax.saxutils as saxutils
from typing import Any, Dict, List, Optional

CREATE_NO_WINDOW = 0x08000000

TASK_SIMPLE = "AIGuard_Simple"
TASK_PRO = "AIGuard_Pro"
TASK_TRAY = "AIGuard_Tray"
TASK_KILL = "AIGuard_Kill"
ALL_TASKS = (TASK_SIMPLE, TASK_PRO, TASK_TRAY, TASK_KILL)

MODE_TO_TASK = {
    "simple": TASK_SIMPLE,
    "advanced": TASK_PRO,
    "pro": TASK_PRO,
    "tray": TASK_TRAY,
    "kill": TASK_KILL,
}


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_current_exe_and_base_args() -> tuple[str, str, str]:
    """Возвращает (command, base_args, working_dir) для задач Планировщика."""
    if getattr(sys, "frozen", False):
        exe = os.path.abspath(sys.executable)
        return exe, "", os.path.dirname(exe)
    py = os.path.abspath(sys.executable)
    pyw = py.replace("python.exe", "pythonw.exe")
    if os.path.isfile(pyw):
        py = pyw
    main_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py")
    return py, f'"{main_py}"', os.path.dirname(os.path.dirname(main_py))


def _current_user_id() -> str:
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME") or getpass.getuser()
    if domain and "\\" not in user:
        return f"{domain}\\{user}"
    return user


def _ps_quote(s: str) -> str:
    return s.replace("'", "''")


def run_ps_plain(script: str, timeout: int = 15) -> subprocess.CompletedProcess:
    """Выполняет PowerShell-скрипт через временный UTF-8-BOM файл (фикс кириллицы на EN Windows)."""
    fd, ps1_path = tempfile.mkstemp(prefix="aiguard_ps_", suffix=".ps1")
    try:
        content = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n" + script + "\n"
        with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
            f.write(content)
        return subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
    finally:
        try:
            if os.path.exists(ps1_path):
                os.unlink(ps1_path)
        except OSError:
            pass


def run_ps_admin(script_body: str, timeout: int = 45) -> Dict[str, Any]:
    """Выполняет PowerShell-скрипт с правами администратора.

    Если текущий процесс уже запущен от администратора — выполняет напрямую
    с CREATE_NO_WINDOW (0 окон UAC!).
    """
    fd, ps1_path = tempfile.mkstemp(prefix="aiguard_adm_", suffix=".ps1")
    err_path = ps1_path + ".err.txt"
    safe_err = _ps_quote(err_path)
    wrapped = (
        "$ErrorActionPreference = 'Stop'\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "try {\n"
        f"{script_body}\n"
        "  exit 0\n"
        "} catch {\n"
        f"  Set-Content -Path '{safe_err}' -Value ($_.Exception.Message) -Encoding UTF8\n"
        "  exit 1\n"
        "}\n"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
            f.write(wrapped)

        if is_admin():
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    ps1_path,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                timeout=timeout,
            )
        else:
            safe_path = _ps_quote(ps1_path)
            wrapper = (
                "try { "
                f"$p = Start-Process -FilePath 'powershell.exe' "
                f"-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{safe_path}' "
                "-Verb RunAs -Wait -PassThru -WindowStyle Hidden; "
                "exit $p.ExitCode "
                "} catch { Write-Error $_.Exception.Message; exit 1223 }"
            )
            res = run_ps_plain(wrapper, timeout=max(timeout, 45))

        if res.returncode == 0:
            return {"ok": True, "error": "", "stdout": (res.stdout or "").strip()}

        detail = ""
        if os.path.exists(err_path):
            try:
                with open(err_path, "r", encoding="utf-8", errors="replace") as ef:
                    detail = ef.read().strip()
            except Exception:
                pass
        if not detail:
            detail = (res.stderr or res.stdout or "").strip()
        if res.returncode == 1223:
            detail = "Отменено в окне UAC"
        elif not detail:
            detail = f"Ошибка PowerShell (код {res.returncode})"
        return {"ok": False, "error": detail, "code": res.returncode}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Таймаут выполнения ({timeout} с)"}
    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        for p in (ps1_path, err_path):
            try:
                if os.path.exists(p):
                    os.unlink(p)
            except OSError:
                pass


def build_task_xml(
    command: str,
    arguments: str,
    working_dir: str,
    description: str,
    user_id: Optional[str] = None,
    logon_trigger: bool = False,
) -> str:
    """Генерирует UTF-16 совместимый XML для Планировщика Windows с RunLevel HighestAvailable."""
    uid = saxutils.escape(user_id or _current_user_id())
    cmd_e = saxutils.escape(command)
    arg_e = saxutils.escape(arguments)
    dir_e = saxutils.escape(working_dir)
    desc_e = saxutils.escape(description)

    if logon_trigger:
        triggers_xml = (
            "  <Triggers>\n"
            "    <LogonTrigger>\n"
            "      <Enabled>true</Enabled>\n"
            f"      <UserId>{uid}</UserId>\n"
            "    </LogonTrigger>\n"
            "  </Triggers>\n"
        )
    else:
        triggers_xml = "  <Triggers />\n"

    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        f"    <Description>{desc_e}</Description>\n"
        "  </RegistrationInfo>\n"
        f"{triggers_xml}"
        "  <Principals>\n"
        '    <Principal id="Author">\n'
        f"      <UserId>{uid}</UserId>\n"
        "      <LogonType>InteractiveToken</LogonType>\n"
        "      <RunLevel>HighestAvailable</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <AllowHardTerminate>true</AllowHardTerminate>\n"
        "    <StartWhenAvailable>false</StartWhenAvailable>\n"
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n"
        "    <IdleSettings>\n"
        "      <StopOnIdleEnd>false</StopOnIdleEnd>\n"
        "      <RestartOnIdle>false</RestartOnIdle>\n"
        "    </IdleSettings>\n"
        "    <AllowStartOnDemand>true</AllowStartOnDemand>\n"
        "    <Enabled>true</Enabled>\n"
        "    <Hidden>false</Hidden>\n"
        "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n"
        "    <DisallowStartOnRemoteAppSession>false</DisallowStartOnRemoteAppSession>\n"
        "    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>\n"
        "    <WakeToRun>false</WakeToRun>\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
        "    <Priority>5</Priority>\n"
        "  </Settings>\n"
        '  <Actions Context="Author">\n'
        "    <Exec>\n"
        f"      <Command>{cmd_e}</Command>\n"
        f"      <Arguments>{arg_e}</Arguments>\n"
        f"      <WorkingDirectory>{dir_e}</WorkingDirectory>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )


def _query_task_xml(task_name: str) -> Optional[str]:
    try:
        res = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", task_name, "/XML"],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        if res.returncode != 0 or not res.stdout:
            return None
        raw = res.stdout
        if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
            return raw.decode("utf-16", errors="replace")
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


def _extract_xml_command(xml_text: str) -> str:
    m = re.search(r"<Command>(.*?)</Command>", xml_text, flags=re.IGNORECASE | re.DOTALL)
    return saxutils.unescape(m.group(1).strip()) if m else ""


def _xml_has_logon_trigger(xml_text: str) -> bool:
    return bool(re.search(r"<LogonTrigger>", xml_text, flags=re.IGNORECASE))


def get_admin_task_status(exe_path: Optional[str] = None) -> Dict[str, Any]:
    cmd, _, _ = get_current_exe_and_base_args()
    target_cmd = os.path.normcase(os.path.abspath(exe_path or cmd))
    admin_now = is_admin()

    found_tasks: List[str] = []
    simple_xml = _query_task_xml(TASK_SIMPLE)
    if simple_xml:
        found_tasks.append(TASK_SIMPLE)
    pro_xml = _query_task_xml(TASK_PRO)
    if pro_xml:
        found_tasks.append(TASK_PRO)
    tray_xml = _query_task_xml(TASK_TRAY)
    if tray_xml:
        found_tasks.append(TASK_TRAY)
    kill_xml = _query_task_xml(TASK_KILL)
    if kill_xml:
        found_tasks.append(TASK_KILL)

    installed = TASK_SIMPLE in found_tasks and TASK_PRO in found_tasks
    target_matches = False
    if simple_xml:
        xml_cmd = _extract_xml_command(simple_xml)
        if xml_cmd:
            target_matches = os.path.normcase(os.path.abspath(xml_cmd)) == target_cmd

    autostart_task_enabled = bool(tray_xml and _xml_has_logon_trigger(tray_xml))
    return {
        "is_admin": admin_now,
        "installed": installed,
        "target_matches": target_matches,
        "tasks": found_tasks,
        "autostart_task_enabled": autostart_task_enabled,
        "exe_path": exe_path or cmd,
    }


def install_admin_tasks(
    exe_path: Optional[str] = None,
    enable_autostart: Optional[bool] = None,
) -> Dict[str, Any]:
    """Создаёт 4 задачи Планировщика (Simple / Pro / Tray / Kill) одним UAC-запросом."""
    cmd, base_args, work_dir = get_current_exe_and_base_args()
    if exe_path:
        cmd = os.path.abspath(exe_path)
        work_dir = os.path.dirname(cmd)
        base_args = ""

    if enable_autostart is None:
        cur = get_admin_task_status(cmd)
        enable_autostart = bool(cur.get("autostart_task_enabled", False))

    prefix = (base_args + " ").strip()
    if prefix:
        prefix += " "

    specs = [
        (TASK_SIMPLE, f"{prefix}--simple --no-elevate", "AI Guard v6.0 — Простой режим (права админа без UAC)", False),
        (TASK_PRO, f"{prefix}--advanced --no-elevate", "AI Guard v6.0 — Расширенный режим (права админа без UAC)", False),
        (TASK_TRAY, f"{prefix}--tray --no-elevate", "AI Guard v6.0 — Фон в трее (права админа без UAC)", bool(enable_autostart)),
        (TASK_KILL, f"{prefix}--kill --silent --no-elevate", "AI Guard v6.0 — Экстренный Kill-Switch", False),
    ]

    temp_files: List[str] = []
    ps_lines: List[str] = []
    user_id = _current_user_id()

    try:
        for task_name, args, desc, logon in specs:
            xml = build_task_xml(cmd, args, work_dir, desc, user_id=user_id, logon_trigger=logon)
            fd, xml_path = tempfile.mkstemp(prefix=f"aig_{task_name}_", suffix=".xml")
            with os.fdopen(fd, "w", encoding="utf-16") as f:
                f.write(xml)
            temp_files.append(xml_path)
            safe_xml = _ps_quote(xml_path)
            ps_lines.append(
                f"  $out = & schtasks.exe /Create /TN '{task_name}' /XML '{safe_xml}' /F 2>&1; "
                "if ($LASTEXITCODE -ne 0) { throw \"schtasks "
                + task_name
                + " failed: $out\" }"
            )

        res = run_ps_admin("\n".join(ps_lines), timeout=45)
        st = get_admin_task_status(cmd)
        if res.get("ok") and st.get("installed"):
            return {
                "ok": True,
                "status": st,
                "message": "Режим прав администратора без UAC включён (4 задачи Планировщика готовы).",
            }
        err = res.get("error") or "задачи не созданы"
        return {
            "ok": False,
            "status": st,
            "message": f"Не удалось включить режим без UAC: {err}",
        }
    finally:
        for p in temp_files:
            try:
                if os.path.exists(p):
                    os.unlink(p)
            except OSError:
                pass


def uninstall_admin_tasks() -> Dict[str, Any]:
    ps_lines = [
        f"  & schtasks.exe /Delete /TN '{name}' /F 2>$null | Out-Null"
        for name in ALL_TASKS
    ]
    res = run_ps_admin("\n".join(ps_lines), timeout=30)
    st = get_admin_task_status()
    if res.get("ok") and not st.get("installed"):
        return {
            "ok": True,
            "status": st,
            "message": "Задачи Планировщика AI Guard удалены.",
        }
    return {
        "ok": False,
        "status": st,
        "message": f"Не удалось удалить задачи: {res.get('error', 'отменено в UAC')}",
    }


def try_launch_via_admin_task(mode_key: str, exe_path: Optional[str] = None) -> bool:
    """Мгновенно запускает задачу Планировщика с правами админа (без UAC)."""
    task_name = MODE_TO_TASK.get(mode_key, TASK_SIMPLE)
    st = get_admin_task_status(exe_path)
    if not (st.get("installed") and st.get("target_matches")):
        return False
    if task_name not in st.get("tasks", []):
        return False
    try:
        res = subprocess.run(
            ["schtasks.exe", "/Run", "/TN", task_name],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        return res.returncode == 0
    except Exception:
        return False


def relaunch_elevated_uac(args: Optional[List[str]] = None) -> bool:
    """Одноразовый перезапуск с UAC (если задачи Планировщика ещё не установлены)."""
    cmd, base_args, work_dir = get_current_exe_and_base_args()
    parts = [base_args] if base_args else []
    if args:
        parts.extend(f'"{a}"' if " " in a else a for a in args)
    params = " ".join(p for p in parts if p)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", cmd, params, work_dir, 1)
        return int(rc) > 32
    except Exception:
        return False
