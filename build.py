"""Сборка AI Guard Windows x64 (--onedir, --onefile, --all) + privacy-аудит + SHA256SUMS.txt."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from typing import List

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(ROOT, "src")
DIST_ROOT = os.path.join(ROOT, "dist")
DIST_ONEDIR = os.path.join(DIST_ROOT, "AIGuard")
INTERNAL_DIR = os.path.join(DIST_ONEDIR, "_internal")

PRIVACY_PATTERNS = [
    r"\bpotro\b",
    r"82\.38\.67\.131",
    r"109\.188\.",
    r"боткин",
    r"\bмиша\b",
    r"\bmisha\b",
    r"\bsonya\b",
    r"соня",
    r"beacon",
    r"кудин",
]
PRIVACY_IGNORE_DIRS = {".venv", "build", "dist", "__pycache__", ".git", ".pytest_cache"}
PRIVACY_IGNORE_FILES = {"build.py", "check_out.json"}
PRIVACY_EXTS = {".py", ".js", ".html", ".css", ".md", ".txt", ".yml", ".yaml", ".json"}


def get_app_version() -> str:
    cfg_py = os.path.join(SRC_DIR, "config_manager.py")
    with open(cfg_py, "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', text)
    return m.group(1) if m else "6.0.0"


def run_privacy_check() -> bool:
    compiled = [re.compile(p, re.IGNORECASE) for p in PRIVACY_PATTERNS]
    hits: List[str] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in PRIVACY_IGNORE_DIRS]
        for fn in filenames:
            if fn in PRIVACY_IGNORE_FILES:
                continue
            ext = os.path.splitext(fn)[1].lower()
            if ext not in PRIVACY_EXTS:
                continue
            full = os.path.join(dirpath, fn)
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    for lineno, line in enumerate(f, 1):
                        for rx in compiled:
                            if rx.search(line):
                                rel = os.path.relpath(full, ROOT)
                                hits.append(f"{rel}:{lineno}: matched /{rx.pattern}/")
            except OSError:
                continue
    if hits:
        print("PRIVACY CHECK FAILED:")
        for h in hits:
            print("  -", h)
        return False
    print("PRIVACY: CLEAN")
    return True


def _common_pyinstaller_args() -> List[str]:
    return [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--noconsole",
        "--icon",
        os.path.join(ROOT, "assets", "app_icon.ico"),
        "--paths",
        SRC_DIR,
        "--add-data",
        f"{os.path.join(SRC_DIR, 'ui')};src/ui",
        "--add-data",
        f"{os.path.join(ROOT, 'assets')};assets",
        "--collect-all",
        "webview",
        "--collect-all",
        "pythonnet",
        "--collect-all",
        "clr_loader",
    ]


def build_onedir(version: str) -> str:
    if os.path.isdir(DIST_ONEDIR):
        shutil.rmtree(DIST_ONEDIR, ignore_errors=True)
    cmd = _common_pyinstaller_args() + ["--onedir", "--name", "AIGuard", os.path.join(SRC_DIR, "main.py")]
    print("Running (onedir):", " ".join(cmd))
    res = subprocess.run(cmd, cwd=ROOT)
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller --onedir failed with code {res.returncode}")

    must_exist = [
        os.path.join(DIST_ONEDIR, "AIGuard.exe"),
        os.path.join(INTERNAL_DIR, "src", "ui", "index.html"),
        os.path.join(INTERNAL_DIR, "src", "ui", "styles.css"),
        os.path.join(INTERNAL_DIR, "src", "ui", "app.js"),
        os.path.join(INTERNAL_DIR, "assets", "app_icon.ico"),
        os.path.join(INTERNAL_DIR, "pythonnet", "runtime", "Python.Runtime.dll"),
    ]
    missing = [p for p in must_exist if not os.path.exists(p)]
    if missing:
        raise RuntimeError("Missing critical files in onedir:\n" + "\n".join(missing))

    readme = os.path.join(ROOT, "КАК_ПОЛЬЗОВАТЬСЯ.txt")
    if os.path.isfile(readme):
        shutil.copy2(readme, os.path.join(DIST_ONEDIR, "КАК_ПОЛЬЗОВАТЬСЯ.txt"))

    zip_path = os.path.join(DIST_ROOT, f"AIGuard-v{version}-Windows-x64.zip")
    if os.path.exists(zip_path):
        os.unlink(zip_path)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for dirpath, _, filenames in os.walk(DIST_ONEDIR):
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                arc = os.path.relpath(full, DIST_ROOT)
                zf.write(full, arc)
    print(f"ONEDIR OK: {DIST_ONEDIR}")
    print(f"ZIP OK: {zip_path} ({os.path.getsize(zip_path) / (1024 * 1024):.2f} MB)")
    return zip_path


def build_onefile(version: str) -> str:
    out_name = f"AIGuard-v{version}-Windows-x64-Portable"
    cmd = _common_pyinstaller_args() + ["--onefile", "--name", out_name, os.path.join(SRC_DIR, "main.py")]
    print("Running (onefile):", " ".join(cmd))
    res = subprocess.run(cmd, cwd=ROOT)
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller --onefile failed with code {res.returncode}")
    exe_path = os.path.join(DIST_ROOT, out_name + ".exe")
    if not os.path.isfile(exe_path):
        raise RuntimeError(f"Expected portable exe not found: {exe_path}")
    print(f"ONEFILE OK: {exe_path} ({os.path.getsize(exe_path) / (1024 * 1024):.2f} MB)")
    return exe_path


def write_sha256sums(paths: List[str]) -> str:
    out = os.path.join(DIST_ROOT, "SHA256SUMS.txt")
    lines: List[str] = []
    for p in paths:
        if not p or not os.path.isfile(p):
            continue
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {os.path.basename(p)}")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"SHA256SUMS OK: {out}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Guard Windows x64 builder")
    parser.add_argument("--onedir", action="store_true", help="Собрать папку AIGuard/ и .zip")
    parser.add_argument("--onefile", action="store_true", help="Собрать монолитный Portable .exe")
    parser.add_argument("--all", action="store_true", help="Собрать оба формата + SHA256SUMS.txt")
    parser.add_argument("--check-privacy", action="store_true", help="Проверить код на личные данные")
    args = parser.parse_args()

    if args.check_privacy and not (args.onedir or args.onefile or args.all):
        return 0 if run_privacy_check() else 3

    if args.check_privacy and not run_privacy_check():
        return 3

    want_onedir = args.all or args.onedir or not (args.onedir or args.onefile or args.all)
    want_onefile = args.all or args.onefile

    version = get_app_version()
    os.makedirs(DIST_ROOT, exist_ok=True)
    artifacts: List[str] = []
    try:
        if want_onedir:
            artifacts.append(build_onedir(version))
        if want_onefile:
            artifacts.append(build_onefile(version))
        if artifacts:
            write_sha256sums(artifacts)
    except Exception as e:
        print("BUILD ERROR:", e)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
