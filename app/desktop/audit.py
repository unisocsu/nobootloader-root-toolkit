"""יומן ביקורת מקומי ושומר פרטיות לפעולות של אפליקציית המחשב.

היומן שומר רק חותמת זמן, סוג פעולה, תקציר SHA-256 של המספר הסידורי ותבנית פקודה —
ללא מספר סידורי גולמי, ללא סודות וללא פלט מכשיר.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

SERIAL_HASH_LENGTH = 12


def hash_serial(serial: str) -> str:
    """מחזיר מזהה מקוצר וחד-כיווני של מספר סידורי כדי למנוע חשיפת מזהה גולמי."""
    cleaned = (serial or "").strip()
    if not cleaned:
        return ""
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:SERIAL_HASH_LENGTH]
    return f"sha256:{digest}"


def build_audit_entry(
    action: str,
    serial: str,
    command_shape: str,
    ok: bool,
    detail_code: str = "",
) -> dict[str, object]:
    """בונה רשומת ביקורת מובנית ללא פרטים רגישים."""
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": action,
        "serial_hash": hash_serial(serial),
        "command_shape": command_shape,
        "ok": bool(ok),
        "detail_code": detail_code,
    }


def append_audit_entry(log_path: Path, entry: dict[str, object]) -> None:
    """מוסיף שורת JSON אחת לקובץ היומן המקומי."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(line)


class AuditLogger:
    """עטיפה בטוחה ליומן ביקורת אופציונלי שאינה מכשילה פעולות אבחון."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path

    def record(
        self,
        action: str,
        serial: str,
        command_shape: str,
        ok: bool,
        detail_code: str = "",
    ) -> bool:
        """מתעד פעולה אם הוגדר קובץ יומן; מחזיר False בכישלון כתיבה."""
        if self.log_path is None:
            return False
        entry = build_audit_entry(action, serial, command_shape, ok, detail_code)
        try:
            append_audit_entry(self.log_path, entry)
        except OSError:
            return False
        return True
