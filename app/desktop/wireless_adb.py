"""ניהול מאובטח של ADB אלחוטי (Wireless Debugging — pair / connect / disconnect).

מאמת כתובות ופורטים לפני הפעלת adb, מעביר את קוד הצימוד דרך stdin בלבד
(ללא חשיפה בארגומנטים או בלוגים), ומציע גם CLI וגם דיאלוג PySide6 RTL.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import shutil
import subprocess
import sys
from typing import Any

DEFAULT_PAIR_TIMEOUT = 20
DEFAULT_CONNECT_TIMEOUT = 15
DEFAULT_DISCONNECT_TIMEOUT = 10
MIN_PORT = 1
MAX_PORT = 65535
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_PAIRING_CODE_RE = re.compile(r"^\d{6}$")
_WIRELESS_SERIAL_RE = re.compile(r"^(?:\[[^\]]+\]|[^:\s]+):\d{1,5}$")


def validate_endpoint(endpoint: str) -> str:
    """מאמת כתובת host:port ל-ADB אלחוטי ומונע הזרקת ארגומנטים."""
    cleaned = (endpoint or "").strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError("כתובת היעד לא תקינה; יש להזין בפורמט IP:PORT (למשל 192.168.1.25:5555).")

    if cleaned.startswith("["):
        if "]:" not in cleaned:
            raise ValueError("כתובת IPv6 חייבת להיות בפורמט [address]:port.")
        host_part, port_str = cleaned[1:].rsplit("]:", 1)
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ValueError("כתובת IPv6 לא תקינה.") from exc
        normalized_host = f"[{host_part}]"
    else:
        if ":" not in cleaned:
            raise ValueError("חסר מספר פורט; יש להזין בפורמט host:port.")
        host_part, port_str = cleaned.rsplit(":", 1)
        if not host_part or host_part.startswith("-"):
            raise ValueError("שם מארח או IP לא תקין.")
        try:
            ipaddress.IPv4Address(host_part)
        except ValueError:
            if not _HOSTNAME_RE.match(host_part):
                raise ValueError("שם מארח לא תקין.")
        normalized_host = host_part

    if not port_str.isdigit():
        raise ValueError("מספר הפורט חייב להיות ספרות בלבד.")
    port = int(port_str)
    if not (MIN_PORT <= port <= MAX_PORT):
        raise ValueError(f"מספר הפורט חייב להיות בין {MIN_PORT} ל-{MAX_PORT}.")
    return f"{normalized_host}:{port}"


def validate_pairing_code(code: str) -> str:
    """מאמת קוד צימוד בן 6 ספרות מ-Wireless Debugging."""
    cleaned = (code or "").strip()
    if not _PAIRING_CODE_RE.match(cleaned):
        raise ValueError("קוד הצימוד חייב להכיל בדיוק 6 ספרות.")
    return cleaned


def _resolve_adb(adb_path: str | None = None) -> str:
    resolved = adb_path or shutil.which("adb")
    if not resolved:
        raise FileNotFoundError("adb לא נמצא ב-PATH. התקינו Android Platform-Tools.")
    return resolved


def _scrub_secret(text: str, secret: str) -> str:
    return text.replace(secret, "******") if secret else text


def pair_device(
    endpoint: str,
    pairing_code: str,
    adb_path: str | None = None,
    timeout: int = DEFAULT_PAIR_TIMEOUT,
) -> dict[str, Any]:
    """מבצע adb pair תוך העברת קוד הצימוד ב-stdin בלבד (ללא חשיפה בארגומנטים)."""
    target = validate_endpoint(endpoint)
    code = validate_pairing_code(pairing_code)
    adb = _resolve_adb(adb_path)
    try:
        proc = subprocess.run(
            [adb, "pair", target],
            input=f"{code}\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"פג הזמן בצימוד מול {target} ({timeout} שניות).") from exc

    combined = _scrub_secret(f"{proc.stdout}\n{proc.stderr}".strip(), code)
    ok = proc.returncode == 0 and "successfully paired" in combined.lower()
    return {"ok": ok, "endpoint": target, "message": combined or ("הצימוד הצליח." if ok else "הצימוד נכשל.")}


def connect_device(
    endpoint: str,
    adb_path: str | None = None,
    timeout: int = DEFAULT_CONNECT_TIMEOUT,
) -> dict[str, Any]:
    """מתחבר למכשיר Android דרך ADB אלחוטי (TCP/IP)."""
    target = validate_endpoint(endpoint)
    adb = _resolve_adb(adb_path)
    try:
        proc = subprocess.run(
            [adb, "connect", target],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"פג הזמן בחיבור אל {target} ({timeout} שניות).") from exc

    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    lowered = combined.lower()
    ok = proc.returncode == 0 and ("connected to" in lowered or "already connected" in lowered)
    return {"ok": ok, "endpoint": target, "message": combined or ("החיבור הצליח." if ok else "החיבור נכשל.")}


def disconnect_device(
    endpoint: str | None = None,
    adb_path: str | None = None,
    timeout: int = DEFAULT_DISCONNECT_TIMEOUT,
) -> dict[str, Any]:
    """מנתק מכשיר אלחוטי ספציפי (או את כל חיבורי ה-TCP אם לא נמסר יעד)."""
    adb = _resolve_adb(adb_path)
    cmd = [adb, "disconnect"]
    target = ""
    if endpoint:
        target = validate_endpoint(endpoint)
        cmd.append(target)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"פג הזמן בניתוק ADB ({timeout} שניות).") from exc
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    return {"ok": proc.returncode == 0, "endpoint": target, "message": combined or "הניתוק הושלם."}


def parse_wireless_devices(adb_devices_output: str) -> list[dict[str, str]]:
    """מסנן מתוך פלט adb devices -l רק מכשירים אלחוטיים (host:port)."""
    devices: list[dict[str, str]] = []
    for raw_line in adb_devices_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) >= 2 and _WIRELESS_SERIAL_RE.match(parts[0]):
            devices.append({"endpoint": parts[0], "state": parts[1]})
    return devices


def list_wireless_devices(adb_path: str | None = None, timeout: int = 10) -> list[dict[str, str]]:
    """מחזיר רשימת מכשירי ADB אלחוטיים פעילים."""
    adb = _resolve_adb(adb_path)
    proc = subprocess.run(
        [adb, "devices", "-l"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "קריאת adb devices נכשלה.")
    return parse_wireless_devices(proc.stdout)


def create_wireless_adb_dialog(parent: Any = None, adb_path: str | None = None) -> Any:
    """יוצר חלון PySide6 RTL לצימוד וחיבור ADB אלחוטי."""
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import (
        QDialog,
        QFormLayout,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QPushButton,
        QVBoxLayout,
    )

    dialog = QDialog(parent)
    dialog.setWindowTitle("חיבור ADB אלחוטי (Wireless Debugging)")
    dialog.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    dialog.resize(480, 300)

    layout = QVBoxLayout(dialog)
    intro = QLabel(
        "במכשיר (Android 11+): הגדרות -> אפשרויות מפתח -> איתור באגים אלחוטי.\n"
        "לצימוד ראשוני הזינו כתובת צימוד וקוד 6 ספרות; לחיבור הזינו כתובת חיבור."
    )
    intro.setWordWrap(True)
    layout.addWidget(intro)

    form = QFormLayout()
    pair_endpoint = QLineEdit()
    pair_endpoint.setPlaceholderText("192.168.1.25:37123")
    pair_code = QLineEdit()
    pair_code.setPlaceholderText("6 ספרות")
    pair_code.setEchoMode(QLineEdit.EchoMode.Password)
    connect_endpoint = QLineEdit()
    connect_endpoint.setPlaceholderText("192.168.1.25:41234")
    form.addRow("כתובת צימוד:", pair_endpoint)
    form.addRow("קוד צימוד:", pair_code)
    form.addRow("כתובת חיבור:", connect_endpoint)
    layout.addLayout(form)

    status = QLabel("מוכן.")
    status.setWordWrap(True)
    layout.addWidget(status)

    buttons = QHBoxLayout()
    pair_btn = QPushButton("צימוד (Pair)")
    connect_btn = QPushButton("התחברות (Connect)")
    disconnect_btn = QPushButton("ניתוק")
    close_btn = QPushButton("סגירה")
    for btn in (pair_btn, connect_btn, disconnect_btn, close_btn):
        buttons.addWidget(btn)
    layout.addLayout(buttons)

    def _on_pair() -> None:
        try:
            res = pair_device(pair_endpoint.text(), pair_code.text(), adb_path=adb_path)
            pair_code.clear()
            status.setText(res["message"])
        except (ValueError, FileNotFoundError, TimeoutError) as exc:
            status.setText(f"שגיאה: {exc}")

    def _on_connect() -> None:
        try:
            res = connect_device(connect_endpoint.text(), adb_path=adb_path)
            status.setText(res["message"])
        except (ValueError, FileNotFoundError, TimeoutError) as exc:
            status.setText(f"שגיאה: {exc}")

    def _on_disconnect() -> None:
        try:
            res = disconnect_device(connect_endpoint.text().strip() or None, adb_path=adb_path)
            status.setText(res["message"])
        except (ValueError, FileNotFoundError, TimeoutError) as exc:
            status.setText(f"שגיאה: {exc}")

    pair_btn.clicked.connect(_on_pair)
    connect_btn.clicked.connect(_on_connect)
    disconnect_btn.clicked.connect(_on_disconnect)
    close_btn.clicked.connect(dialog.close)
    return dialog


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wireless_adb.py", description="ניהול חיבורי ADB אלחוטיים")
    sub = parser.add_subparsers(dest="command")
    p_pair = sub.add_parser("pair", help="צימוד מול כתובת Wireless Debugging")
    p_pair.add_argument("endpoint", help="host:port")
    p_pair.add_argument("--code", required=True, help="קוד צימוד בן 6 ספרות")

    p_conn = sub.add_parser("connect", help="חיבור לכתובת TCP של ADB")
    p_conn.add_argument("endpoint", help="host:port")

    p_disc = sub.add_parser("disconnect", help="ניתוק מכשיר אלחוטי (או הכול)")
    p_disc.add_argument("endpoint", nargs="?", default=None, help="host:port אופציונלי")

    sub.add_parser("list", help="הצגת מכשירים אלחוטיים פעילים")
    sub.add_parser("gui", help="פתיחת חלון גרפי ל-ADB אלחוטי")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "pair":
            res = pair_device(args.endpoint, args.code)
            print(res["message"])
            return 0 if res["ok"] else 1
        if args.command == "connect":
            res = connect_device(args.endpoint)
            print(res["message"])
            return 0 if res["ok"] else 1
        if args.command == "disconnect":
            res = disconnect_device(args.endpoint)
            print(res["message"])
            return 0 if res["ok"] else 1
        if args.command == "list":
            devices = list_wireless_devices()
            if not devices:
                print("אין מכשירי ADB אלחוטיים מחוברים.")
            for dev in devices:
                print(f"{dev['endpoint']} ({dev['state']})")
            return 0
        if args.command == "gui":
            from PySide6.QtWidgets import QApplication
            app = QApplication(sys.argv)
            dlg = create_wireless_adb_dialog()
            dlg.exec()
            return 0
    except (ValueError, FileNotFoundError, TimeoutError, RuntimeError) as exc:
        print(f"שגיאה: {exc}", file=sys.stderr)
        return 1
    _build_parser().print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
