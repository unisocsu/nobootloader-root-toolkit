"""סקריפט אריזה עצמאי (PyInstaller) לאפליקציית הדסקטופ + SHA256SUMS ומניפסט.

מייצר קובץ הפעלה עצמאי (Windows .exe / Linux / macOS) כך שמשתמשים יוכלו
להריץ את האפליקציה בלי להתקין Python. מצרף אוטומטית את finder_dataset.json
כאשר הוא קיים, וכותב SHA256SUMS.txt ומניפסט JSON.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DESKTOP_DIR = Path(__file__).resolve().parent
DEFAULT_DIST_DIR = DESKTOP_DIR / "dist"
DEFAULT_BUILD_DIR = DESKTOP_DIR / "build"
BUILD_TIMEOUT_SECONDS = 600
_VERSION_RE = re.compile(r'^VERSION\s*=\s*"([^"]+)"', re.MULTILINE)


def read_app_version(main_py: Path = DESKTOP_DIR / "main.py") -> str:
    """קורא את מחרוזת VERSION מתוך main.py בלי לייבא PySide6."""
    text = main_py.read_text(encoding="utf-8")
    match = _VERSION_RE.search(text)
    if not match:
        raise ValueError(f"לא נמצא שדה VERSION בקובץ {main_py}.")
    return match.group(1).strip()


def platform_tag(system_name: str | None = None, machine: str | None = None) -> str:
    """מחזיר תגית פלטפורמה אחידה לשם הארטיפקט (למשל windows-x86_64)."""
    sys_raw = (system_name or platform.system()).lower()
    if sys_raw.startswith("win"):
        os_name = "windows"
    elif sys_raw.startswith("darwin") or sys_raw.startswith("mac"):
        os_name = "macos"
    else:
        os_name = "linux"

    arch_raw = (machine or platform.machine()).lower()
    if arch_raw in ("amd64", "x86_64", "x64"):
        arch = "x86_64"
    elif arch_raw in ("arm64", "aarch64"):
        arch = "arm64"
    else:
        arch = arch_raw or "unknown"
    return f"{os_name}-{arch}"


def artifact_basename(version: str, tag: str) -> str:
    """מייצר שם קובץ דטרמיניסטי לגרסה ולפלטפורמה."""
    safe_ver = re.sub(r"[^A-Za-z0-9._-]", "-", version)
    return f"root-toolkit-desktop-{safe_ver}-{tag}"


def build_pyinstaller_command(
    desktop_dir: Path,
    dist_dir: Path,
    work_dir: Path,
    name: str,
    *,
    is_windows: bool | None = None,
    windowed: bool = False,
) -> list[str]:
    """מרכיב פקודת PyInstaller מלאה כולל קבצי נתונים אופציונליים."""
    windows = (os.name == "nt") if is_windows is None else is_windows
    sep = ";" if windows else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        name,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(work_dir),
        "--paths",
        str(desktop_dir),
    ]
    if windowed:
        cmd.append("--windowed")
    dataset = desktop_dir / "finder_dataset.json"
    if dataset.is_file():
        cmd.extend(["--add-data", f"{dataset}{sep}."])
    cmd.append(str(desktop_dir / "main.py"))
    return cmd


def sha256_file(path: Path) -> str:
    """מחשב SHA-256 לקובץ ב-chunks קבועים."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums_and_manifest(
    artifact: Path,
    version: str,
    tag: str,
) -> dict[str, Any]:
    """כותב SHA256SUMS.txt ו-release-manifest.json ליד קובץ הארטיפקט."""
    digest = sha256_file(artifact)
    size = artifact.stat().st_size
    sums_path = artifact.parent / "SHA256SUMS.txt"
    sums_path.write_text(f"{digest}  {artifact.name}\n", encoding="utf-8")
    manifest = {
        "schema": 1,
        "name": "root-toolkit-desktop",
        "version": version,
        "platform": tag,
        "artifact": artifact.name,
        "bytes": size,
        "sha256": digest,
    }
    manifest_path = artifact.parent / f"{artifact.stem}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def run_build(
    dist_dir: Path = DEFAULT_DIST_DIR,
    work_dir: Path = DEFAULT_BUILD_DIR,
    *,
    windowed: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """מבצע אריזת Release מלאה או מחזיר תוכנית הרצה במצב dry-run."""
    version = read_app_version(DESKTOP_DIR / "main.py")
    tag = platform_tag()
    name = artifact_basename(version, tag)
    cmd = build_pyinstaller_command(
        DESKTOP_DIR, dist_dir, work_dir, name, windowed=windowed
    )
    if dry_run:
        return {"dry_run": True, "version": version, "platform": tag, "name": name, "command": cmd}

    dist_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(cmd, timeout=BUILD_TIMEOUT_SECONDS, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"PyInstaller נכשל עם קוד יציאה {proc.returncode}.")

    suffix = ".exe" if os.name == "nt" else ""
    artifact = dist_dir / f"{name}{suffix}"
    if not artifact.is_file():
        raise FileNotFoundError(f"הארטיפקט הצפוי לא נוצר: {artifact}")
    return write_checksums_and_manifest(artifact, version, tag)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_release.py",
        description="אריזת אפליקציית הדסקטופ לקובץ הפעלה עצמאי + SHA256SUMS",
    )
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST_DIR, help="תיקיית פלט")
    parser.add_argument("--work", type=Path, default=DEFAULT_BUILD_DIR, help="תיקיית עבודה זמנית")
    parser.add_argument("--windowed", action="store_true", help="בנייה ללא חלון מסוף (GUI בלבד)")
    parser.add_argument("--dry-run", action="store_true", help="הדפסת תוכנית הבנייה בלי להריץ PyInstaller")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = run_build(args.dist, args.work, windowed=args.windowed, dry_run=args.dry_run)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"שגיאה: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
