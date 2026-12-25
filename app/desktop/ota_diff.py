"""השוואת שני דוחות אבחון (OTA Diff) — זיהוי שינויי גרסה, קרנל, מחיצות ו-CVEs.

משווה דוח 'לפני עדכון' מול דוח 'אחרי עדכון' בקריאה בלבד. כאשר local_matcher זמין,
מחשב גם אילו פרצות נסגרו או שינו סטטוס בעקבות עדכון ה-OTA.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

TRACKED_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("אנדרואיד", ("android", "release")),
    ("SDK", ("android", "sdk")),
    ("טלאי אבטחה (SPL)", ("android", "security_patch")),
    ("Build ID", ("android", "build_id")),
    ("קרנל גולמי", ("kernel", "raw")),
    ("גרסת קרנל", ("kernel", "version")),
    ("KMI", ("kernel", "kmi")),
    ("SELinux", ("security", "selinux")),
    ("Verified Boot", ("security", "verified_boot_state")),
    ("Bootloader נעול", ("security", "bootloader_locked")),
    ("סלוט פעיל", ("intelligence", "current_slot")),
)


def _get_nested(report: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = report
    for key in path:
        if not isinstance(current, dict):
            return ""
        current = current.get(key, "")
    return "" if current is None else current


def _diff_fields(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for label, path in TRACKED_FIELDS:
        old_val = _get_nested(before, path)
        new_val = _get_nested(after, path)
        if str(old_val) != str(new_val):
            changes.append({
                "field": ".".join(path),
                "label": label,
                "before": old_val,
                "after": new_val,
            })
    return changes


def _diff_partitions(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    before_parts = before.get("partitions") or {}
    after_parts = after.get("partitions") or {}
    before_entries = before_parts.get("entries") or {}
    after_entries = after_parts.get("entries") or {}
    before_sizes = before_parts.get("sizes") or {}
    after_sizes = after_parts.get("sizes") or {}

    before_names = set(before_entries.keys())
    after_names = set(after_entries.keys())
    resized: list[dict[str, Any]] = []
    for name in sorted(before_names & after_names):
        if name in before_sizes and name in after_sizes and before_sizes[name] != after_sizes[name]:
            resized.append({
                "name": name,
                "before_bytes": before_sizes[name],
                "after_bytes": after_sizes[name],
            })
    return {
        "added": sorted(after_names - before_names),
        "removed": sorted(before_names - after_names),
        "resized": resized,
    }


def _diff_vulnerabilities(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    try:
        import local_matcher
    except ImportError:
        return {"available": False, "closed": [], "opened": [], "changed": []}

    before_eval = local_matcher.match_report(before)
    after_eval = local_matcher.match_report(after)
    before_map = {item["meta"]["id"]: item for item in before_eval.get("exploits", [])}
    after_map = {item["meta"]["id"]: item for item in after_eval.get("exploits", [])}

    closed: list[dict[str, str]] = []
    opened: list[dict[str, str]] = []
    changed: list[dict[str, str]] = []
    for item_id in sorted(set(before_map) | set(after_map)):
        old_item = before_map.get(item_id)
        new_item = after_map.get(item_id)
        if not old_item or not new_item:
            continue
        old_st = old_item["status"]
        new_st = new_item["status"]
        if old_st == new_st:
            continue
        entry = {
            "id": item_id,
            "name": new_item["meta"]["name"],
            "before": old_st,
            "after": new_st,
        }
        changed.append(entry)
        if old_st in ("likely", "unknown") and new_st in ("patched", "na"):
            closed.append(entry)
        elif old_st in ("patched", "na") and new_st in ("likely", "unknown"):
            opened.append(entry)
    return {"available": True, "closed": closed, "opened": opened, "changed": changed}


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """משווה שני דוחות אבחון ומחזיר אובייקט diff מובנה."""
    before_dev = before.get("device") or {}
    after_dev = after.get("device") or {}
    same_model = (
        str(before_dev.get("model", "")).strip().lower()
        == str(after_dev.get("model", "")).strip().lower()
    )
    return {
        "schema": 1,
        "same_model": same_model,
        "before_model": f"{before_dev.get('manufacturer_raw', '')} {before_dev.get('model', '')}".strip(),
        "after_model": f"{after_dev.get('manufacturer_raw', '')} {after_dev.get('model', '')}".strip(),
        "field_changes": _diff_fields(before, after),
        "partition_changes": _diff_partitions(before, after),
        "vulnerability_changes": _diff_vulnerabilities(before, after),
    }


def format_diff_summary(diff: dict[str, Any]) -> str:
    """מעצב דוח השוואת OTA קריא בעברית."""
    lines = ["=== השוואת דוחות (OTA Diff) ==="]
    if not diff.get("same_model"):
        lines.append(
            f"אזהרה: הדגמים שונים ({diff.get('before_model') or 'לא ידוע'} -> "
            f"{diff.get('after_model') or 'לא ידוע'})."
        )
    elif diff.get("after_model"):
        lines.append(f"מכשיר: {diff['after_model']}")

    field_changes = diff.get("field_changes") or []
    if field_changes:
        lines.append("שינויי מערכת וקרנל:")
        for item in field_changes:
            lines.append(f"  - {item['label']}: {item['before'] or 'לא ידוע'} -> {item['after'] or 'לא ידוע'}")
    else:
        lines.append("לא נמצאו שינויים בשדות המערכת והקרנל.")

    part_changes = diff.get("partition_changes") or {}
    if part_changes.get("added") or part_changes.get("removed") or part_changes.get("resized"):
        lines.append("שינויי מחיצות:")
        if part_changes.get("added"):
            lines.append(f"  + נוספו: {', '.join(part_changes['added'])}")
        if part_changes.get("removed"):
            lines.append(f"  - הוסרו: {', '.join(part_changes['removed'])}")
        for item in part_changes.get("resized") or []:
            lines.append(
                f"  ~ שונה גודל {item['name']}: {item['before_bytes']:,} -> {item['after_bytes']:,} בייט"
            )

    vulns = diff.get("vulnerability_changes") or {}
    if vulns.get("available"):
        if vulns.get("closed"):
            lines.append("פרצות שנסגרו בעדכון:")
            for item in vulns["closed"]:
                lines.append(f"  * {item['name']}: {item['before']} -> {item['after']}")
        elif vulns.get("changed"):
            lines.append("שינויי סטטוס התאמה:")
            for item in vulns["changed"]:
                lines.append(f"  * {item['name']}: {item['before']} -> {item['after']}")
        else:
            lines.append("לא חל שינוי בסטטוס הפרצות המתועדות.")
    return "\n".join(lines)


def load_report(path: Path) -> dict[str, Any]:
    """טוען קובץ דוח JSON ומוודא שמדובר באובייקט תקין."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"הקובץ {path} אינו אובייקט דוח JSON תקין.")
    return raw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ota_diff.py",
        description="השוואת שני דוחות אבחון JSON (לפני ואחרי עדכון OTA)",
    )
    parser.add_argument("before", type=Path, help="קובץ דוח JSON לפני העדכון")
    parser.add_argument("after", type=Path, help="קובץ דוח JSON אחרי העדכון")
    parser.add_argument("--json", action="store_true", help="הדפסת פלט JSON מלא")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        before = load_report(args.before)
        after = load_report(args.after)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"שגיאה: {exc}", file=sys.stderr)
        return 1
    diff = compare_reports(before, after)
    if args.json:
        print(json.dumps(diff, indent=2, ensure_ascii=False))
    else:
        print(format_diff_summary(diff))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
