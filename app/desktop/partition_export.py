"""ייצוא מבוקר ובקריאה בלבד של תמונת מחיצה דרך ADB exec-out dd.

הייצוא מאמת את שם המחיצה מול רשימת /dev/block/by-name שזוהתה מהמכשיר,
מציג תצוגה מקדימה לפני הרצה, מחשב SHA-256 בזמן הזרמה ואינו כותב דבר למכשיר.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

EXPORT_METHOD = "adb-exec-out-dd"
EXPORT_BLOCK_SIZE = 65536
DEFAULT_EXPORT_TIMEOUT = 120
METADATA_SCHEMA = 1

_SAFE_PARTITION_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_BLOCK_TARGET_RE = re.compile(r"^/dev/block/[A-Za-z0-9._/-]+$")


def _human_size(value: int | None) -> str:
    if value is None or value < 0:
        return "לא ידוע"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def validate_partition_target(partition_name: str, entries: dict[str, object]) -> str:
    """מאמת ששם המחיצה והיעד שלה בטוחים וקיימים ברשימת by-name."""
    cleaned = (partition_name or "").strip()
    if not cleaned or ".." in cleaned or not _SAFE_PARTITION_NAME_RE.match(cleaned):
        raise ValueError("שם מחיצה לא תקין.")
    raw_target = entries.get(cleaned)
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError(f"המחיצה '{cleaned}' לא נמצאה ברשימת /dev/block/by-name.")
    target = raw_target.strip()
    if ".." in target or not _SAFE_BLOCK_TARGET_RE.match(target):
        raise ValueError(f"נתיב התקן בלוק לא תקין עבור '{cleaned}'.")
    return target


def build_export_preview(
    partition_name: str,
    partitions: dict[str, object],
    destination: Path,
) -> dict[str, object]:
    """בונה תצוגה מקדימה מפורשת לפני קריאת המחיצה."""
    entries = partitions.get("entries")
    if not isinstance(entries, dict) or not entries:
        raise ValueError("לא זוהו מחיצות. יש להריץ סריקה עמוקה (--deep) קודם.")
    target = validate_partition_target(partition_name, entries)
    sizes = partitions.get("sizes")
    expected_bytes: int | None = None
    if isinstance(sizes, dict) and isinstance(sizes.get(partition_name), int):
        expected_bytes = int(sizes[partition_name])
    return {
        "read_only": True,
        "method": EXPORT_METHOD,
        "partition": partition_name,
        "target": target,
        "expected_bytes": expected_bytes,
        "command_shape": [
            "adb",
            "-s",
            "<serial>",
            "exec-out",
            "dd",
            f"if={target}",
            f"bs={EXPORT_BLOCK_SIZE}",
        ],
        "destination": str(destination),
    }


def format_export_preview(preview: dict[str, object]) -> str:
    """מפרמט תצוגה מקדימה קריאה בעברית לפני אישור ייצוא."""
    expected = preview.get("expected_bytes")
    size_text = _human_size(expected if isinstance(expected, int) else None)
    command_shape = preview.get("command_shape") or []
    command_text = " ".join(str(part) for part in command_shape)
    return "\n".join(
        [
            "תצוגה מקדימה לייצוא מחיצה (קריאה בלבד):",
            f"מחיצה: {preview.get('partition', '')}",
            f"התקן מקור: {preview.get('target', '')}",
            f"גודל צפוי: {size_text}",
            f"שיטה: {preview.get('method', EXPORT_METHOD)}",
            f"תבנית פקודה: {command_text}",
            f"קובץ יעד: {preview.get('destination', '')}",
            "פעולה זו קוראת בלבד ואינה כותבת למכשיר. ייתכן שנדרשות הרשאות קריאה להתקן.",
        ]
    )


def metadata_path_for(destination: Path) -> Path:
    """מחזיר את נתיב קובץ המטא-דאטה וה-SHA-256 הנלווה לתמונת המחיצה."""
    return destination.with_name(destination.name + ".meta.json")


def _stream_process_to_file(
    process: subprocess.Popen[bytes],
    temp_path: Path,
    timeout: int,
) -> tuple[int, str]:
    """מזרים את פלט התהליך לקובץ זמני תוך חישוב SHA-256 ואכיפת timeout."""
    digest = hashlib.sha256()
    total_bytes = 0
    deadline = time.monotonic() + timeout
    assert process.stdout is not None
    with temp_path.open("wb") as sink:
        while True:
            if time.monotonic() > deadline:
                process.kill()
                raise RuntimeError("פג הזמן המוקצב לקריאת המחיצה.")
            chunk = process.stdout.read(EXPORT_BLOCK_SIZE)
            if not chunk:
                break
            sink.write(chunk)
            digest.update(chunk)
            total_bytes += len(chunk)
    remaining = max(0.1, deadline - time.monotonic())
    try:
        stderr_bytes = process.stderr.read() if process.stderr is not None else b""
        return_code = process.wait(timeout=remaining)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        raise RuntimeError("פג הזמן המוקצב בסיום קריאת המחיצה.") from exc
    if return_code != 0:
        detail = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(detail or f"קריאת המחיצה נכשלה (קוד יציאה {return_code}).")
    if total_bytes == 0:
        detail = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            detail or "לא נקראו נתונים מהמחיצה (ייתכן שאין הרשאת קריאה מה-shell)."
        )
    return total_bytes, digest.hexdigest()


def _write_metadata(destination: Path, metadata: dict[str, object]) -> None:
    meta_path = metadata_path_for(destination)
    meta_path.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def export_partition_image(
    serial: str,
    partition_name: str,
    partitions: dict[str, object],
    destination: Path,
    adb_binary: str,
    timeout: int = DEFAULT_EXPORT_TIMEOUT,
) -> dict[str, object]:
    """מייצא מחיצה נבחרת לקובץ מקומי בקריאה בלבד, עם אימות גודל ו-SHA-256."""
    preview = build_export_preview(partition_name, partitions, destination)
    target = str(preview["target"])
    expected_bytes = preview["expected_bytes"]
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path = destination.with_name(destination.name + ".part")

    cmd = [
        adb_binary,
        "-s",
        serial,
        "exec-out",
        "dd",
        f"if={target}",
        f"bs={EXPORT_BLOCK_SIZE}",
    ]
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        total_bytes, sha256_hex = _stream_process_to_file(process, temp_path, timeout)
        os.replace(temp_path, destination)
    except Exception:
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise

    size_match = (
        None if not isinstance(expected_bytes, int) else (total_bytes == expected_bytes)
    )
    metadata: dict[str, object] = {
        "schema": METADATA_SCHEMA,
        "read_only": True,
        "method": EXPORT_METHOD,
        "partition": partition_name,
        "target": target,
        "bytes": total_bytes,
        "expected_bytes": expected_bytes,
        "size_match": size_match,
        "sha256": sha256_hex,
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    _write_metadata(destination, metadata)
    return metadata
