"""אשף חכם צעד-אחר-צעד (Guided Wizard) למכשירי Android.

מתרגם דוח אבחון (ואופציונלית תוצאות התאמה מקומית) לרשימת שלבים מסודרת,
בטוחה וכנה בעברית, עם אזהרות ופקודות קריאה-בלבד מוכנות להעתקה.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _profile_from_report(report: dict[str, Any]) -> dict[str, Any]:
    device = report.get("device") or {}
    android = report.get("android") or {}
    kernel = report.get("kernel") or {}
    security = report.get("security") or {}
    partitions = report.get("partitions") or {}
    return {
        "display_name": f"{device.get('manufacturer_raw') or ''} {device.get('model') or ''}".strip() or "מכשיר לא מזוהה",
        "android": str(android.get("release") or ""),
        "sdk": android.get("sdk"),
        "spl": str(android.get("security_patch") or ""),
        "kernel": str(kernel.get("version") or kernel.get("raw") or ""),
        "kmi": str(kernel.get("kmi") or ""),
        "selinux": str(security.get("selinux") or ""),
        "bootloader_locked": security.get("bootloader_locked"),
        "has_partitions": bool(partitions.get("entries")),
        "boot_related": list(partitions.get("boot_related") or []),
    }


def _try_local_match(report: dict[str, Any], match_result: dict[str, Any] | None) -> dict[str, Any] | None:
    if match_result is not None:
        return match_result
    try:
        import local_matcher
    except ImportError:
        return None
    try:
        return local_matcher.match_report(report)
    except (OSError, ValueError):
        return None


def _build_assessment_step(profile: dict[str, Any]) -> dict[str, Any]:
    missing: list[str] = []
    if not profile["kernel"]:
        missing.append("גרסת קרנל")
    if not profile["spl"]:
        missing.append("טלאי אבטחה (SPL)")
    if not profile["has_partitions"]:
        missing.append("סריקת מחיצות (--deep)")
    status = "complete" if not missing else "action_needed"
    summary = (
        "כל שדות הליבה של המכשיר נאספו בהצלחה בקריאה בלבד."
        if not missing
        else f"חסרים נתוני אבחון להשלמת התמונה: {', '.join(missing)}."
    )
    commands = ["python app/desktop/main.py --cli --deep --summary"] if missing else [
        "adb shell uname -r",
        "adb shell getprop ro.build.version.security_patch",
    ]
    return {
        "id": "diagnostics",
        "title": "שלב 1 — אימות נתוני מכשיר ואבטחה",
        "status": status,
        "risk": "low",
        "summary": summary,
        "commands": commands,
        "warning": "לעולם אל תריצו כלי או פורט לפני שווידאתם התאמה מדויקת של קרנל, SPL ו-build.",
    }


def _build_bootloader_step(profile: dict[str, Any]) -> dict[str, Any]:
    locked = profile.get("bootloader_locked")
    if locked is False:
        return {
            "id": "bootloader",
            "title": "שלב 2 — מצב Bootloader (פתוח!)",
            "status": "recommended",
            "risk": "medium",
            "summary": (
                "ה-Bootloader מדווח כפתוח. במסלול זה עדיף להשתמש בשיטה הסטנדרטית "
                "(טלאי boot/init_boot דרך Magisk / KernelSU) במקום להסתמך על ניצול קרנל זמני."
            ),
            "commands": ["adb shell getprop ro.boot.flash.locked", "adb shell getprop ro.boot.verifiedbootstate"],
            "warning": "גבו תמונת boot/init_boot מקורית של ה-build המדויק לפני כל צריבה.",
        }
    return {
        "id": "bootloader",
        "title": "שלב 2 — Bootloader נעול / לא ידוע (מסלול No-Bootloader)",
        "status": "info",
        "risk": "low",
        "summary": (
            "ה-Bootloader נעול או שמצבו לא נחשף. כל מסלול רלוונטי כאן הוא Root זמני "
            "(נעלם ב-reboot) ותלוי בדיוק בענף הקרנל, ב-SPL ובפורט התואם לדגם."
        ),
        "commands": ["adb shell getenforce", "adb shell zcat /proc/config.gz | grep CONFIG_FUTEX_PI"],
        "warning": "אין להעתיק פורט או offsets של מכשיר אחר — סכנת kernel panic או bootloop.",
    }


def _build_matching_step(match_result: dict[str, Any] | None) -> dict[str, Any]:
    if not match_result:
        return {
            "id": "matching",
            "title": "שלב 3 — הצלבה מול מנוע ה-Finder",
            "status": "action_needed",
            "risk": "low",
            "summary": "לא סופקה תוצאת התאמה מקומית. פתחו את קישור ה-Finder בדפדפן או הריצו --match.",
            "commands": ["python app/desktop/main.py --cli --open-finder"],
            "warning": "בדקו תמיד את עמודת 'ערוץ הרצה' (אפליקציה מול ADB/Shizuku מול מחשב).",
        }
    exploits = match_result.get("exploits") or []
    likely = [item["meta"]["name"] for item in exploits if item.get("status") == "likely"]
    unknown = [item["meta"]["name"] for item in exploits if item.get("status") == "unknown"]
    ports = match_result.get("ports") or []
    if likely:
        summary = (
            f"נמצאו {len(likely)} מועמדים סבירים: {', '.join(likely[:4])}. "
            f"פורטים מתועדים תואמים: {len(ports)}."
        )
        status = "recommended"
        risk = "high"
    elif unknown:
        summary = (
            f"אין התאמה ודאית, אך יש {len(unknown)} כלים בסטטוס 'דורש בדיקה': "
            f"{', '.join(unknown[:4])}."
        )
        status = "action_needed"
        risk = "medium"
    else:
        summary = "נראה שכל הכלים המתועדים מתוקנים או לא רלוונטיים ל-build הנוכחי. אין להריץ ניצולים."
        status = "blocked"
        risk = "low"
    return {
        "id": "matching",
        "title": "שלב 3 — תוצאות התאמה ומסלול מומלץ",
        "status": status,
        "risk": risk,
        "summary": summary,
        "commands": ["python app/desktop/main.py --cli --match"],
        "warning": "גם כשכלי מופיע כ'סביר', קראו את דף התיעוד שלו ב-docs/ ואמתו תאימות build לפני הרצה.",
    }


def _build_backup_step(profile: dict[str, Any]) -> dict[str, Any]:
    commands = ["python app/desktop/main.py --cli --deep --export device-report.json"]
    if profile["boot_related"]:
        first_boot = profile["boot_related"][0]
        commands.append(
            f"python app/desktop/main.py --cli --deep --export-partition {first_boot} --output {first_boot}.img"
        )
    return {
        "id": "backup_and_audit",
        "title": "שלב 4 — תיעוד, גיבוי דוח ומעקב OTA",
        "status": "recommended",
        "risk": "low",
        "summary": (
            "שמרו דוח JSON מקומי (ללא הדפסה ללוגים) כדי להשוות שינויים לאחר עדכוני OTA "
            "ולתעד את מצב המחיצות."
        ),
        "commands": commands,
        "warning": "אל תשתפו דוחות גולמיים לפני בדיקה שאין בהם מזהה אישי או מספר סידורי.",
    }


def build_guided_plan(
    report: dict[str, Any],
    match_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """מייצר תוכנית אשף מובנית צעד-אחר-צעד עבור דוח אבחון נתון."""
    profile = _profile_from_report(report)
    resolved_match = _try_local_match(report, match_result)
    steps = [
        _build_assessment_step(profile),
        _build_bootloader_step(profile),
        _build_matching_step(resolved_match),
        _build_backup_step(profile),
    ]
    return {
        "schema": 1,
        "headline": f"אשף אבחון והכוונה עבור {profile['display_name']}",
        "profile": profile,
        "steps": steps,
    }


def format_guided_plan(plan: dict[str, Any]) -> str:
    """מעצב תוכנית אשף לטקסט קריא בעברית."""
    lines = [f"=== {plan.get('headline', 'אשף הכוונה')} ==="]
    for step in plan.get("steps") or []:
        lines.append("")
        lines.append(f"[{step['status']} | סיכון: {step['risk']}] {step['title']}")
        lines.append(step["summary"])
        for cmd in step.get("commands") or []:
            lines.append(f"  $ {cmd}")
        if step.get("warning"):
            lines.append(f"  אזהרה: {step['warning']}")
    return "\n".join(lines)


def create_guided_wizard_dialog(plan: dict[str, Any], parent: Any = None) -> Any:
    """יוצר חלון PySide6 RTL אינטראקטיבי לניווט בין שלבי האשף."""
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import (
        QApplication,
        QDialog,
        QHBoxLayout,
        QLabel,
        QPlainTextEdit,
        QPushButton,
        QVBoxLayout,
    )

    steps = list(plan.get("steps") or [])
    state = {"index": 0}

    dialog = QDialog(parent)
    dialog.setWindowTitle(plan.get("headline") or "אשף הכוונה")
    dialog.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    dialog.resize(620, 420)

    layout = QVBoxLayout(dialog)
    step_title = QLabel()
    step_title.setWordWrap(True)
    step_body = QLabel()
    step_body.setWordWrap(True)
    commands_box = QPlainTextEdit()
    commands_box.setReadOnly(True)
    warning_label = QLabel()
    warning_label.setWordWrap(True)

    for widget in (step_title, step_body, commands_box, warning_label):
        layout.addWidget(widget)

    nav = QHBoxLayout()
    prev_btn = QPushButton("הקודם")
    next_btn = QPushButton("הבא")
    copy_btn = QPushButton("העתקת פקודות")
    close_btn = QPushButton("סגירה")
    for btn in (prev_btn, next_btn, copy_btn, close_btn):
        nav.addWidget(btn)
    layout.addLayout(nav)

    def _render() -> None:
        if not steps:
            step_title.setText("אין שלבים להצגה.")
            prev_btn.setEnabled(False)
            next_btn.setEnabled(False)
            return
        idx = state["index"]
        step = steps[idx]
        step_title.setText(f"({idx + 1}/{len(steps)}) {step['title']}  [סיכון: {step['risk']}]")
        step_body.setText(step["summary"])
        commands_box.setPlainText("\n".join(step.get("commands") or []))
        warning_label.setText(f"אזהרה: {step.get('warning', '')}")
        prev_btn.setEnabled(idx > 0)
        next_btn.setEnabled(idx < len(steps) - 1)

    def _step_by(delta: int) -> None:
        state["index"] = max(0, min(len(steps) - 1, state["index"] + delta))
        _render()

    def _copy_commands() -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(commands_box.toPlainText())

    prev_btn.clicked.connect(lambda: _step_by(-1))
    next_btn.clicked.connect(lambda: _step_by(1))
    copy_btn.clicked.connect(_copy_commands)
    close_btn.clicked.connect(dialog.close)
    _render()
    return dialog


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="guided_wizard.py", description="אשף הכוונה צעד-אחר-צעד לפי דוח JSON")
    parser.add_argument("report", type=Path, help="נתיב לקובץ דוח JSON שיוצא מהמכשיר")
    parser.add_argument("--json", action="store_true", help="הדפסת תוכנית האשף בפורמט JSON")
    parser.add_argument("--gui", action="store_true", help="פתיחת האשף בחלון גרפי (PySide6)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("קובץ הדוח אינו אובייקט JSON תקין.")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"שגיאה: {exc}", file=sys.stderr)
        return 1
    plan = build_guided_plan(report)
    if args.gui:
        from PySide6.QtWidgets import QApplication
        app = QApplication(sys.argv)
        dlg = create_guided_wizard_dialog(plan)
        dlg.exec()
        return 0
    if args.json:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
    else:
        print(format_guided_plan(plan))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
