"""Root Toolkit desktop companion (v0.4.0).

Read-only ADB diagnostics for Android devices you own or are authorized to
service. This build does not unlock, root, flash, or write to arbitrary device
state. Optional read-only partition export requires explicit confirmation.
It collects public build properties, parses the kernel, discovers boot-related
partitions and basic security posture (all read-only), exports a JSON report,
matches offline against the Finder dataset, and hands metadata to the browser Finder:

    https://unisocsu.github.io/nobootloader-root-toolkit/finder.html

Usage:
    python main.py                      # PySide6 GUI (default)
    python main.py --cli                # print a JSON report
    python main.py --cli --deep         # include partitions + security
    python main.py --cli --finder       # print the matching Finder URL
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from audit import AuditLogger
import local_matcher
import partition_export

APP_NAME = "Root Toolkit"
VERSION = "0.4.0"
SCHEMA = 2
FINDER_BASE = "https://unisocsu.github.io/nobootloader-root-toolkit/finder.html"

# Boot-related partitions we recognize by name. Presence/size only — contents
# are never read or written at this stage.
BOOT_RELATED_PARTITIONS = (
    "boot", "init_boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system",
    "vbmeta_vendor", "recovery", "super", "metadata", "misc", "persist",
    "odm", "vendor", "system", "product",
)

# KMI labels documented in docs/finder-data.js. Used for display only.
KMI_HINT = {
    "5.10": "android12-5.10 / android13-5.10",
    "5.15": "android13-5.15 / android14-5.15",
    "6.1": "android14-6.1",
    "6.6": "android15-6.6",
    "6.12": "android16-6.12",
    "6.18": "android17-6.18",
}

MANUFACTURERS = {
    "samsung": "samsung",
    "google": "google",
    "xiaomi": "xiaomi",
    "redmi": "xiaomi",
    "poco": "xiaomi",
    "oneplus": "oneplus",
    "oppo": "oppo",
    "realme": "realme",
    "vivo": "vivo",
    "iqoo": "vivo",
    "honor": "honor",
    "nothing": "nothing",
    "lenovo": "lenovo",
    "motorola": "motorola",
    "sony": "sony",
    "amazon": "amazon",
    "tcl": "tcl",
    "meta": "meta",
}

CHIPSET_BY_SOC = {
    "qualcomm": "snapdragon",
    "mediatek": "mediatek",
    "samsung": "exynos",
    "google": "tensor",
    "unisoc": "unisoc",
    "spreadtrum": "unisoc",
    "amlogic": "amlogic",
    "hisilicon": "kirin",
}

CHIPSET_BY_PLATFORM = (
    ("tensor", "tensor"),
    ("exynos", "exynos"),
    ("s905", "amlogic"),
    ("ums", "unisoc"),
    ("sc98", "unisoc"),
    ("mt", "mediatek"),
    ("sm", "snapdragon"),
    ("msm", "snapdragon"),
    ("sdm", "snapdragon"),
    ("kirin", "kirin"),
)


# --------------------------------------------------------------------------
# ADB helpers (read-only)
# --------------------------------------------------------------------------
def adb_path() -> str | None:
    return shutil.which("adb")


def run_adb(*args: str, timeout: int = 15) -> str:
    binary = adb_path()
    if not binary:
        raise RuntimeError(
            "ADB לא נמצא. התקינו Android Platform Tools והוסיפו את adb ל-PATH."
        )
    result = subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        detail = (
            result.stderr.strip()
            or result.stdout.strip()
            or f"adb הסתיים עם קוד {result.returncode}"
        )
        raise RuntimeError(detail)
    return result.stdout


def list_devices() -> list[dict[str, str]]:
    """Return authorized devices from `adb devices -l`.

    Each item has serial, state, model, product and device (when advertised).
    """
    output = run_adb("devices", "-l")
    devices: list[dict[str, str]] = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2 or parts[1] != "device":
            continue
        entry = {"serial": parts[0], "state": "device", "model": "", "product": "", "device": ""}
        for token in parts[2:]:
            key, _, value = token.partition(":")
            if key in ("model", "product", "device") and value:
                entry[key] = value.replace("_", " ")
        devices.append(entry)
    return devices


def adb_version() -> str:
    try:
        output = run_adb("version")
    except RuntimeError:
        return ""
    for line in output.splitlines():
        if line.startswith("Android Debug Bridge"):
            return line.replace("Android Debug Bridge", "adb").strip()
    return output.strip().splitlines()[0] if output.strip() else ""


def get_properties(serial: str) -> dict[str, str]:
    """Read all system properties in one shell round-trip."""
    output = run_adb("-s", serial, "shell", "getprop")
    return parse_getprop(output)


def list_block_devices_by_name(serial: str) -> dict[str, str]:
    """Return {partition_name: symlink_target} from /dev/block/by-name.

    Read-only directory listing; nothing is opened or copied. Missing
    directory (some vendors hide it, or the shell lacks permission) yields an
    empty dict instead of raising, so the rest of the report still works.
    """
    try:
        output = run_adb("-s", serial, "shell", "ls", "-l", "/dev/block/by-name/")
    except RuntimeError:
        return {}
    return parse_by_name_listing(output)


def get_proc_partitions(serial: str) -> dict[str, dict[str, int]]:
    """Read `/proc/partitions` (read-only) and parse partition sizes."""
    try:
        output = run_adb("-s", serial, "shell", "cat", "/proc/partitions")
    except RuntimeError:
        return {}
    return parse_proc_partitions(output)


def get_selinux_state(serial: str) -> str:
    """Read the current SELinux enforcement mode (`getenforce`), read-only."""
    try:
        return run_adb("-s", serial, "shell", "getenforce").strip()
    except RuntimeError:
        return ""


# --------------------------------------------------------------------------
# Pure parsing / formatting helpers (unit-tested, no ADB required)
# --------------------------------------------------------------------------
_PROP_RE = re.compile(r"^\[(?P<key>[^\]]+)\]:\s*\[(?P<value>.*)\]\s*$")
_KERNEL_RE = re.compile(r"^(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)(?:-rc(?P<rc>\d+))?")
# Matches a line from `ls -l /dev/block/by-name/`, e.g.:
#   lrwxrwxrwx 1 root root 21 2026-01-01 00:00 boot_a -> /dev/block/sda12
_LS_LINK_RE = re.compile(
    r"(?P<name>[\w.-]+)\s*->\s*(?P<target>/dev/block/\S+)\s*$"
)


def parse_getprop(output: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in output.splitlines():
        match = _PROP_RE.match(line.strip())
        if match:
            props[match.group("key")] = match.group("value")
    return props


def parse_kernel(raw: str) -> dict[str, object]:
    """Parse `uname -r` into a stable structure without guessing."""
    text = (raw or "").strip()
    match = _KERNEL_RE.match(text)
    if not match:
        return {"raw": text, "version": "", "branch": "", "rc": None, "kmi": ""}
    branch = f"{match.group('major')}.{match.group('minor')}"
    version = f"{branch}.{match.group('patch')}"
    rc = int(match.group("rc")) if match.group("rc") else None
    return {
        "raw": text,
        "version": version,
        "branch": branch,
        "rc": rc,
        "kmi": KMI_HINT.get(branch, ""),
    }


def normalize_manufacturer(value: str) -> str:
    return MANUFACTURERS.get((value or "").strip().lower(), "")


def infer_chipset(soc_manufacturer: str, platform: str) -> str:
    """Best-effort mapping to the Finder's chipset values.

    Returns an empty string when the evidence is ambiguous; the Finder will
    then simply omit the chipset instead of receiving a guess.
    """
    soc = (soc_manufacturer or "").strip().lower()
    if soc in CHIPSET_BY_SOC:
        return CHIPSET_BY_SOC[soc]
    board = (platform or "").strip().lower()
    if board:
        for prefix, chipset in CHIPSET_BY_PLATFORM:
            if board.startswith(prefix):
                return chipset
    return ""


def _first(props: dict[str, str], *keys: str) -> str:
    for key in keys:
        value = props.get(key, "").strip()
        if value:
            return value
    return ""


def parse_by_name_listing(output: str) -> dict[str, str]:
    """Parse `ls -l /dev/block/by-name/` output into {name: target}.

    Only symlink lines are kept; anything else is ignored rather than guessed.
    """
    links: dict[str, str] = {}
    for line in output.splitlines():
        match = _LS_LINK_RE.search(line.strip())
        if match:
            links[match.group("name")] = match.group("target")
    return links


def parse_proc_partitions(text: str) -> dict[str, dict[str, int]]:
    """Parse `/proc/partitions` into {name: {major, minor, blocks, bytes}}.

    Sizes are reported by the kernel in 1024-byte blocks; `bytes` is derived
    (blocks * 1024). Entries are read-only metadata, no partition is opened.
    """
    result: dict[str, dict[str, int]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        major, minor, blocks, name = parts
        if not (major.isdigit() and minor.isdigit() and blocks.isdigit()):
            continue
        result[name] = {
            "major": int(major),
            "minor": int(minor),
            "blocks": int(blocks),
            "bytes": int(blocks) * 1024,
        }
    return result


def classify_partitions(
    links: dict[str, str], sizes: dict[str, dict[str, int]] | None = None
) -> dict[str, object]:
    """Classify a /dev/block/by-name listing without reading any content.

    Recognizes the A/B slot suffix (`_a`/`_b`) and flags names that match
    documented boot-related partitions (see BOOT_RELATED_PARTITIONS). Unknown
    names are kept as-is and never dropped. When `sizes` (from
    `/proc/partitions`) is given, per-partition byte sizes are attached.
    """
    slots: set[str] = set()
    base_names: dict[str, list[str]] = {}
    for name in links:
        match = re.match(r"^(?P<base>.+)_(?P<slot>[ab])$", name)
        if match:
            slots.add(match.group("slot"))
            base_names.setdefault(match.group("base"), []).append(name)
        else:
            base_names.setdefault(name, []).append(name)

    ab_slots = sorted(slots) if len(slots) >= 2 else []
    boot_related = sorted(
        base for base in base_names if base in BOOT_RELATED_PARTITIONS
    )
    other = sorted(base for base in base_names if base not in BOOT_RELATED_PARTITIONS)

    sizes = sizes or {}
    resolved: dict[str, int] = {}
    for name, target in links.items():
        info = sizes.get(target.rsplit("/", 1)[-1])
        if info:
            resolved[name] = info["bytes"]
    boot_bytes = sum(
        size for name, size in resolved.items() if _base_partition(name) in BOOT_RELATED_PARTITIONS
    )

    return {
        "ab_slots": ab_slots,
        "count": len(links),
        "boot_related": boot_related,
        "other": other,
        "entries": dict(sorted(links.items())),
        "sizes": dict(sorted(resolved.items())),
        "boot_related_bytes": boot_bytes,
    }


def _base_partition(name: str) -> str:
    match = re.match(r"^(?P<base>.+)_(?P<slot>[ab])$", name)
    return match.group("base") if match else name


def build_intelligence(props: dict[str, str]) -> dict[str, object]:
    """Derive read-only device characteristics that affect root/recovery paths.

    These are facts read from `getprop` — nothing here executes or recommends
    an exploit. Missing values stay empty so the UI can show "unknown".
    """
    characteristics = _first(props, "ro.build.characteristics")
    return {
        "device_class": characteristics,
        "treble": _first(props, "ro.treble.enabled"),
        "dynamic_partitions": _first(props, "ro.boot.dynamic_partitions"),
        "virtual_ab": _first(props, "ro.virtual_ab.enabled"),
        "current_slot": _first(props, "ro.boot.slot_suffix"),
        "vbmeta_device_state": _first(props, "ro.boot.vbmeta.device_state"),
        "boot_hardware": _first(props, "ro.boot.hardware"),
        "first_api_level": _first(props, "ro.product.first_api_level"),
        "build_type": _first(props, "ro.build.type"),
        "build_tags": _first(props, "ro.build.tags"),
    }


def build_security_posture(
    props: dict[str, str], selinux_state: str
) -> dict[str, object]:
    """Summarize documented, read-only security signals.

    This never decides whether a device is "rootable"; it only reports values
    that are already public (getprop / getenforce) so the Finder/user can make
    that judgment with full context.
    """
    verified_boot_state = _first(props, "ro.boot.verifiedbootstate")
    flash_locked = _first(props, "ro.boot.flash.locked")
    vbmeta_digest = _first(props, "ro.boot.vbmeta.digest")
    avb_version = _first(props, "ro.boot.avb_version")
    debuggable = _first(props, "ro.debuggable")
    secure = _first(props, "ro.secure")
    return {
        "selinux": selinux_state or "unknown",
        "verified_boot_state": verified_boot_state,
        "bootloader_locked": flash_locked,
        "vbmeta_digest": vbmeta_digest,
        "avb_version": avb_version,
        "debuggable": debuggable,
        "secure": secure,
    }


def build_report(
    serial: str,
    props: dict[str, str],
    kernel_raw: str,
    adb: str = "",
    partitions: dict[str, object] | None = None,
    security: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build the diagnostic report from already-collected inputs.

    `partitions` and `security` are optional: when omitted, the report stays
    at the v0.2 shape plus empty placeholders, so older callers keep working.
    `intelligence` is always derived from properties (schema 2).
    """
    manufacturer_raw = _first(props, "ro.product.manufacturer", "ro.product.vendor.manufacturer")
    model = _first(props, "ro.product.model", "ro.product.vendor.model")
    codename = _first(props, "ro.product.device", "ro.product.vendor.device")
    release = _first(props, "ro.build.version.release")
    android_major = release.split(".")[0] if release[:1].isdigit() else ""
    kernel = parse_kernel(kernel_raw)
    security_patch = _first(
        props, "ro.build.version.security_patch", "ro.vendor.build.security_patch"
    )
    platform = _first(props, "ro.board.platform", "ro.hardware", "ro.boot.hardware")
    chipset = infer_chipset(_first(props, "ro.soc.manufacturer"), platform)

    return {
        "schema": SCHEMA,
        "tool": {"name": APP_NAME, "version": VERSION},
        "read_only": True,
        "serial": serial,
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "adb": adb,
        "device": {
            "manufacturer_raw": manufacturer_raw,
            "manufacturer": normalize_manufacturer(manufacturer_raw),
            "brand": _first(props, "ro.product.brand"),
            "model": model,
            "device": codename,
            "product": _first(props, "ro.product.name"),
            "board": _first(props, "ro.product.board"),
            "soc_manufacturer": _first(props, "ro.soc.manufacturer"),
            "soc_model": _first(props, "ro.soc.model"),
            "platform": platform,
            "chipset": chipset,
            "abi": _first(props, "ro.product.cpu.abi"),
            "abis": _first(props, "ro.product.cpu.abilist"),
        },
        "android": {
            "release": release,
            "major": android_major,
            "sdk": _first(props, "ro.build.version.sdk"),
            "security_patch": security_patch,
            "build_id": _first(props, "ro.build.id"),
            "incremental": _first(props, "ro.build.version.incremental"),
            "fingerprint": _first(props, "ro.build.fingerprint"),
        },
        "kernel": kernel,
        "intelligence": build_intelligence(props),
        "partitions": partitions or {},
        "security": security or {},
    }


def _finder_model(report: dict[str, object]) -> str:
    device = report.get("device", {})
    if not isinstance(device, dict):
        return ""
    model = str(device.get("model") or "").strip()
    codename = str(device.get("device") or "").strip()
    if codename and codename.lower() not in model.lower():
        return f"{model} {codename}".strip()
    return model


def build_finder_url(report: dict[str, object], base: str = FINDER_BASE) -> str:
    """Build a Finder deep link from a report.

    Only documented, non-empty fields are sent; unknown values stay empty so
    the Finder can report "unknown" instead of receiving a guess.
    """
    device = report.get("device", {})
    android = report.get("android", {})
    kernel = report.get("kernel", {})
    if not isinstance(device, dict):
        device = {}
    if not isinstance(android, dict):
        android = {}
    if not isinstance(kernel, dict):
        kernel = {}

    params: dict[str, str] = {}
    manufacturer = str(device.get("manufacturer") or "")
    model = _finder_model(report)
    major = str(android.get("major") or "")
    kernel_raw = str(kernel.get("raw") or "")
    chipset = str(device.get("chipset") or "")
    spl = str(android.get("security_patch") or "")

    if manufacturer:
        params["mfr"] = manufacturer
    if model:
        params["model"] = model
    if major:
        params["android"] = major
    if kernel_raw:
        params["kernel"] = kernel_raw
    if chipset:
        params["chipset"] = chipset
    if spl:
        params["spl"] = spl

    query = urlencode(params)
    return f"{base}?{query}" if query else base


UNKNOWN_HE = "לא ידוע"


def display_value(value: object, fallback: str = UNKNOWN_HE) -> str:
    """Render a report value for the Hebrew UI; raw unknown stays in JSON."""
    text = "" if value is None else str(value).strip()
    return fallback if text.lower() in ("", "unknown") else text


def human_kernel(report: dict[str, object]) -> str:
    kernel = report.get("kernel", {})
    if not isinstance(kernel, dict) or not kernel.get("version"):
        return display_value(kernel.get("raw")) if isinstance(kernel, dict) else UNKNOWN_HE
    parts = [f"{kernel['version']} ({kernel['branch']})"]
    if kernel.get("rc"):
        parts.append(f"rc{kernel['rc']}")
    if kernel.get("kmi"):
        parts.append(str(kernel["kmi"]))
    return " — ".join(parts)


def human_bytes(value: int) -> str:
    """Format a byte count for humans (binary units, one decimal)."""
    size = float(max(value, 0))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def human_summary(report: dict[str, object]) -> str:
    """Plain-text summary for the CLI and support reports."""
    device = report.get("device", {})
    android = report.get("android", {})
    partitions = report.get("partitions", {})
    security = report.get("security", {})
    intelligence = report.get("intelligence", {})
    if not isinstance(device, dict):
        device = {}
    if not isinstance(android, dict):
        android = {}
    if not isinstance(partitions, dict):
        partitions = {}
    if not isinstance(security, dict):
        security = {}
    if not isinstance(intelligence, dict):
        intelligence = {}

    def show(value: object) -> str:
        return display_value(value)

    lines = [
        f"מספר סידורי: {show(report.get('serial'))}",
        f"מכשיר: {show(device.get('manufacturer_raw'))} "
        f"{show(device.get('model'))} ({show(device.get('device'))})",
        f"צ'יפסט: {show(device.get('chipset'))}",
        f"אנדרואיד: {show(android.get('release'))} (SDK {show(android.get('sdk'))})",
        f"טלאי אבטחה: {show(android.get('security_patch'))}",
        f"קרנל: {human_kernel(report)}",
    ]
    if intelligence:
        class_label = show(intelligence.get("device_class"))
        dyn = show(intelligence.get("dynamic_partitions"))
        vab = show(intelligence.get("virtual_ab"))
        slot = show(intelligence.get("current_slot"))
        lines.append(f"סוג מכשיר: {class_label}")
        lines.append(f"דינמיות/VAB: {dyn} / {vab}   סלוט: {slot}")
    if partitions:
        slots = partitions.get("ab_slots") or []
        scheme = "/".join(map(str, slots)) if slots else "A בלבד או לא ידוע"
        lines.append(f"מחיצות: {show(partitions.get('count'))} רשומות, סלוטים {scheme}")
        boot = partitions.get("boot_related") or []
        lines.append(
            f"מחיצות boot: {', '.join(map(str, boot)) if boot else 'לא זוהתה אף מחיצה מוכרת'}"
        )
        boot_bytes = partitions.get("boot_related_bytes") or 0
        if boot_bytes:
            lines.append(f"גודל boot: {human_bytes(int(boot_bytes))} (מחיצות boot קשורות)")
    if security:
        lines.extend(
            [
                f"SELinux: {show(security.get('selinux'))}",
                f"אתחול מאומת: {show(security.get('verified_boot_state'))}",
                f"Bootloader נעול: {show(security.get('bootloader_locked'))}",
            ]
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Report collection (uses ADB)
# --------------------------------------------------------------------------
def collect_report(serial: str, deep: bool = False) -> dict[str, object]:
    """Collect a report. `deep` adds partition discovery + security posture.

    Deep collection runs only read-only commands: `ls -l /dev/block/by-name/`,
    `cat /proc/partitions` and `getenforce`. It never opens a partition, runs
    `dd`, or writes.
    """
    props = get_properties(serial)
    kernel_raw = run_adb("-s", serial, "shell", "uname", "-r").strip()
    partitions: dict[str, object] | None = None
    security: dict[str, object] | None = None
    if deep:
        links = list_block_devices_by_name(serial)
        partitions = classify_partitions(links, get_proc_partitions(serial))
        security = build_security_posture(props, get_selinux_state(serial))
    report = build_report(
        serial,
        props,
        kernel_raw,
        adb=adb_version(),
        partitions=partitions,
        security=security,
    )
    return report


def write_report(report: dict[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _pick_device(serial: str | None) -> str:
    devices = list_devices()
    if not devices:
        raise RuntimeError(
            "לא נמצא מכשיר מאושר. הפעילו ניפוי שגיאות USB ואשרו את בקשת ה-ADB."
        )
    if serial:
        known = {item["serial"] for item in devices}
        if serial not in known:
            raise RuntimeError(f"המכשיר {serial} אינו מחובר או אינו מאושר.")
        return serial
    return devices[0]["serial"]


def _print_cli_output(args: argparse.Namespace, report: dict[str, object]) -> None:
    if args.summary:
        print(human_summary(report))
    if args.match:
        result = local_matcher.match_report(
            report, channel=args.channel or "", shizuku=bool(args.shizuku)
        )
        print(local_matcher.format_match_summary(result))
    if args.finder or args.open_finder:
        url = build_finder_url(report)
        print(url)
        if args.open_finder:
            webbrowser.open(url)
    explicit = (
        args.export,
        args.summary,
        args.finder,
        args.open_finder,
        args.match,
        args.export_partition,
    )
    if not any(explicit):
        print(json.dumps(report, indent=2, ensure_ascii=False))


def _handle_cli_partition_export(
    args: argparse.Namespace,
    serial: str,
    report: dict[str, object],
    audit: AuditLogger,
) -> int:
    partitions = report.get("partitions")
    if not isinstance(partitions, dict) or not partitions.get("entries"):
        print(
            json.dumps({"error": "לא זוהו מחיצות לייצוא. הפעילו בדיקה עמוקה."}, ensure_ascii=False),
            file=sys.stderr,
        )
        audit.record("export_partition", serial, "adb exec-out dd", False, "no_partitions")
        return 2

    destination = args.output or Path(f"{args.export_partition}.img")
    try:
        preview = partition_export.build_export_preview(
            args.export_partition, partitions, destination
        )
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        audit.record("export_partition", serial, "adb exec-out dd", False, "invalid_partition")
        return 2

    if not args.confirm_export:
        print(partition_export.format_export_preview(preview))
        print("\nלא בוצעה קריאה. לאישור וייצוא הוסיפו --confirm-export.")
        audit.record("export_partition_preview", serial, "preview_only", True)
        return 0

    binary = adb_path()
    if not binary:
        message = "ADB לא נמצא. התקינו Android Platform Tools והוסיפו את adb ל-PATH."
        print(json.dumps({"error": message}, ensure_ascii=False), file=sys.stderr)
        audit.record("export_partition", serial, "adb exec-out dd", False, "adb_missing")
        return 2

    try:
        metadata = partition_export.export_partition_image(
            serial, args.export_partition, partitions, destination, binary
        )
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        audit.record("export_partition", serial, "adb exec-out dd", False, "export_failed")
        return 3

    audit.record("export_partition", serial, "adb exec-out dd", True)
    print(json.dumps(metadata, indent=2, ensure_ascii=False))
    return 0


def run_cli(args: argparse.Namespace) -> int:
    """שומר את הדוח לפני הצגת פלט שהתבקש במפורש."""
    audit = AuditLogger(args.audit_log)
    need_deep = bool(args.deep or args.export_partition)
    try:
        serial = _pick_device(args.serial)
        report = collect_report(serial, deep=need_deep)
    except (RuntimeError, subprocess.SubprocessError) as exc:
        audit.record("collect_report", args.serial or "", "adb getprop/uname", False, "collect_failed")
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2

    audit.record(
        "collect_report",
        serial,
        "adb getprop/uname/partitions/getenforce" if need_deep else "adb getprop/uname",
        True,
    )

    if args.export:
        try:
            write_report(report, args.export)
        except OSError:
            audit.record("export_report", serial, "write_report", False, "write_failed")
            message = "שמירת הדוח נכשלה. בדקו את נתיב היעד, הרשאות הכתיבה והמקום הפנוי."
            print(json.dumps({"error": message}, ensure_ascii=False), file=sys.stderr)
            return 3
        audit.record("export_report", serial, "write_report", True)

    if args.export_partition:
        export_code = _handle_cli_partition_export(args, serial, report, audit)
        if export_code != 0:
            return export_code

    _print_cli_output(args, report)
    return 0


# --------------------------------------------------------------------------
# GUI (PySide6, imported lazily so CLI/tests work without it)
# --------------------------------------------------------------------------
def run_gui(initial_deep: bool = False, audit_log: Path | None = None) -> int:
    try:
        from PySide6.QtCore import QThread, Qt, Signal
        from PySide6.QtWidgets import (
            QApplication,
            QCheckBox,
            QComboBox,
            QDialog,
            QFileDialog,
            QHBoxLayout,
            QInputDialog,
            QLabel,
            QMainWindow,
            QMessageBox,
            QPlainTextEdit,
            QPushButton,
            QTableWidget,
            QTableWidgetItem,
            QVBoxLayout,
            QWidget,
        )
    except ImportError:
        print(
            "PySide6 אינו מותקן. הריצו `pip install -r requirements.txt`, "
            "או השתמשו ב-`python main.py --cli`.",
            file=sys.stderr,
        )
        return 3

    class TaskWorker(QThread):
        finished_ok = Signal(object)
        failed = Signal(str)

        def __init__(self, fn) -> None:
            super().__init__()
            self._fn = fn

        def run(self) -> None:
            try:
                self.finished_ok.emit(self._fn())
            except Exception as exc:  # noqa: BLE001
                self.failed.emit(str(exc))

    class MainWindow(QMainWindow):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle(f"ערכת כלי Root — בודק מכשירים {VERSION}")
            self.resize(900, 600)
            self.report: dict[str, object] | None = None
            self.devices: list[dict[str, str]] = []
            self.audit = AuditLogger(audit_log)
            self._worker: TaskWorker | None = None

            self.status = QLabel(
                "בדיקה בקריאה בלבד. חברו מכשיר שבבעלותכם והפעילו ניפוי שגיאות USB."
            )
            self.status.setWordWrap(True)

            self.device_box = QComboBox()
            self.device_box.setMinimumWidth(260)
            self.refresh_button = QPushButton("זיהוי מכשירים")
            self.inspect_button = QPushButton("בדיקת המכשיר הנבחר")
            self.export_button = QPushButton("ייצוא דוח JSON")
            self.match_button = QPushButton("התאמה מקומית (אופליין)")
            self.partition_export_button = QPushButton("ייצוא מחיצה (קריאה בלבד)")
            self.finder_button = QPushButton("פתיחה ב-Finder")
            self.copy_button = QPushButton("העתקת קישור ל-Finder")
            self.deep_box = QCheckBox("סריקה עמוקה (מחיצות + אבטחה, בקריאה בלבד)")
            self.deep_box.setChecked(initial_deep)
            self.deep_box.setToolTip(
                "מריץ רק `ls -l /dev/block/by-name/`, `cat /proc/partitions` ו-`getenforce`; "
                "אף מחיצה אינה נפתחת או מועתקת."
            )
            self._set_actions(False)

            self.table = QTableWidget(0, 2)
            self.table.setHorizontalHeaderLabels(["מאפיין", "ערך"])
            self.table.horizontalHeader().setStretchLastSection(True)
            self.table.setEditTriggers(QTableWidget.NoEditTriggers)

            device_row = QHBoxLayout()
            device_row.addWidget(QLabel("מכשיר:"))
            device_row.addWidget(self.device_box, 1)
            device_row.addWidget(self.refresh_button)

            action_row = QHBoxLayout()
            action_row.addWidget(self.inspect_button)
            action_row.addWidget(self.export_button)
            action_row.addWidget(self.match_button)
            action_row.addWidget(self.partition_export_button)

            finder_row = QHBoxLayout()
            finder_row.addWidget(self.finder_button)
            finder_row.addWidget(self.copy_button)

            layout = QVBoxLayout()
            layout.addWidget(self.status)
            layout.addLayout(device_row)
            layout.addWidget(self.deep_box)
            layout.addWidget(self.table, 1)
            layout.addLayout(action_row)
            layout.addLayout(finder_row)

            root = QWidget()
            root.setLayout(layout)
            self.setCentralWidget(root)

            self.refresh_button.clicked.connect(self.refresh_devices)
            self.inspect_button.clicked.connect(self.inspect_selected)
            self.export_button.clicked.connect(self.export_report)
            self.match_button.clicked.connect(self.show_local_matches)
            self.partition_export_button.clicked.connect(self.export_selected_partition)
            self.finder_button.clicked.connect(self.open_finder)
            self.copy_button.clicked.connect(self.copy_finder_link)
            self.refresh_devices()

        def _set_busy(self, busy: bool) -> None:
            self.refresh_button.setEnabled(not busy)
            self.inspect_button.setEnabled(not busy and bool(self.devices))
            self.deep_box.setEnabled(not busy)
            self._set_actions((not busy) and (self.report is not None))

        def refresh_devices(self) -> None:
            self.device_box.clear()
            self.report = None
            self._set_actions(False)
            try:
                self.devices = list_devices()
            except (RuntimeError, subprocess.SubprocessError) as exc:
                self.devices = []
                self.status.setText(str(exc))
                return
            for item in self.devices:
                label = item["serial"]
                if item.get("model"):
                    label += f" — {item['model']}"
                self.device_box.addItem(label, item["serial"])
            if self.devices:
                self.status.setText(f"נמצאו {len(self.devices)} מכשירים מאושרים.")
                self.inspect_button.setEnabled(True)
            else:
                self.status.setText(
                    "לא נמצאו מכשירים מאושרים. בדקו ניפוי שגיאות USB ואשרו את בקשת ה-ADB."
                )
                self.inspect_button.setEnabled(False)

        def _set_actions(self, enabled: bool) -> None:
            self.export_button.setEnabled(enabled)
            self.match_button.setEnabled(enabled)
            self.finder_button.setEnabled(enabled)
            self.copy_button.setEnabled(enabled)
            has_partitions = (
                enabled
                and isinstance(self.report, dict)
                and isinstance(self.report.get("partitions"), dict)
                and bool(self.report["partitions"].get("entries"))
            )
            self.partition_export_button.setEnabled(has_partitions)

        def inspect_selected(self) -> None:
            serial = self.device_box.currentData()
            if not serial or self._worker is not None:
                return
            deep = self.deep_box.isChecked()
            self._set_busy(True)
            self.status.setText(f"בודק את המכשיר {serial}...")

            def _job() -> dict[str, object]:
                return collect_report(serial, deep=deep)

            worker = TaskWorker(_job)
            worker.finished_ok.connect(lambda data: self._on_inspect_ok(serial, deep, data))
            worker.failed.connect(lambda err: self._on_inspect_fail(serial, err))
            self._worker = worker
            worker.start()

        def _on_inspect_ok(self, serial: str, deep: bool, report: dict[str, object]) -> None:
            self._worker = None
            self.report = report
            self.audit.record(
                "collect_report",
                serial,
                "adb getprop/uname/partitions/getenforce" if deep else "adb getprop/uname",
                True,
            )
            rows = _report_rows(self.report)
            self.table.setRowCount(0)
            for key, value in rows:
                row = self.table.rowCount()
                self.table.insertRow(row)
                self.table.setItem(row, 0, QTableWidgetItem(key))
                self.table.setItem(row, 1, QTableWidgetItem(value or "(ריק)"))
            mode = "סריקה עמוקה בקריאה בלבד" if deep else "קריאה בלבד"
            self.status.setText(f"הבדיקה הושלמה ({mode}): {serial}")
            self._set_busy(False)

        def _on_inspect_fail(self, serial: str, error: str) -> None:
            self._worker = None
            self.audit.record("collect_report", serial, "adb getprop/uname", False, "collect_failed")
            self._set_busy(False)
            QMessageBox.critical(self, "הבדיקה נכשלה", error)

        def export_report(self) -> None:
            if not self.report:
                return
            path, _ = QFileDialog.getSaveFileName(
                self,
                "שמירת דוח אבחון",
                "device-report.json",
                "קובצי JSON (*.json)",
            )
            if not path:
                return
            serial = str(self.report.get("serial") or "")
            try:
                write_report(self.report, Path(path))
                self.audit.record("export_report", serial, "write_report", True)
                self.status.setText(f"הדוח נשמר: {path}")
            except OSError:
                self.audit.record("export_report", serial, "write_report", False, "write_failed")
                QMessageBox.critical(
                    self,
                    "הייצוא נכשל",
                    "שמירת הדוח נכשלה. בדקו את נתיב היעד והרשאות הכתיבה.",
                )

        def show_local_matches(self) -> None:
            if not self.report:
                return
            result = local_matcher.match_report(self.report)
            summary_text = local_matcher.format_match_summary(result)
            dialog = QDialog(self)
            dialog.setWindowTitle("התאמה מקומית (אופליין)")
            dialog.resize(760, 520)
            dialog_layout = QVBoxLayout(dialog)
            viewer = QPlainTextEdit()
            viewer.setReadOnly(True)
            viewer.setPlainText(summary_text)
            dialog_layout.addWidget(viewer, 1)
            buttons = QHBoxLayout()
            copy_btn = QPushButton("העתקת תוצאות")
            close_btn = QPushButton("סגירה")
            copy_btn.clicked.connect(
                lambda: QApplication.clipboard().setText(summary_text)
            )
            close_btn.clicked.connect(dialog.accept)
            buttons.addWidget(copy_btn)
            buttons.addWidget(close_btn)
            dialog_layout.addLayout(buttons)
            dialog.exec()

        def export_selected_partition(self) -> None:
            if not self.report or self._worker is not None:
                return
            partitions = self.report.get("partitions")
            if not isinstance(partitions, dict) or not isinstance(partitions.get("entries"), dict):
                return
            names = sorted(partitions["entries"].keys())
            partition_name, ok = QInputDialog.getItem(
                self,
                "בחירת מחיצה לייצוא (קריאה בלבד)",
                "בחרו מחיצה מתוך /dev/block/by-name:",
                names,
                0,
                False,
            )
            if not ok or not partition_name:
                return
            path, _ = QFileDialog.getSaveFileName(
                self,
                "שמירת תמונת מחיצה",
                f"{partition_name}.img",
                "קובצי תמונה (*.img);;כל הקבצים (*)",
            )
            if not path:
                return
            destination = Path(path)
            try:
                preview = partition_export.build_export_preview(
                    partition_name, partitions, destination
                )
            except ValueError as exc:
                QMessageBox.critical(self, "בחירה לא תקינה", str(exc))
                return

            reply = QMessageBox.question(
                self,
                "אישור ייצוא מחיצה (קריאה בלבד)",
                partition_export.format_export_preview(preview) + "\n\nלהמשיך בייצוא?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return

            binary = adb_path()
            if not binary:
                QMessageBox.critical(self, "ADB לא נמצא", "לא ניתן לאתר את adb ב-PATH.")
                return
            serial = str(self.report.get("serial") or "")
            self._set_busy(True)
            self.status.setText(f"מייצא את המחיצה {partition_name} בקריאה בלבד...")

            def _job() -> dict[str, object]:
                return partition_export.export_partition_image(
                    serial, partition_name, partitions, destination, binary
                )

            worker = TaskWorker(_job)
            worker.finished_ok.connect(
                lambda meta: self._on_partition_export_ok(serial, meta)
            )
            worker.failed.connect(
                lambda err: self._on_partition_export_fail(serial, err)
            )
            self._worker = worker
            worker.start()

        def _on_partition_export_ok(self, serial: str, meta: dict[str, object]) -> None:
            self._worker = None
            self.audit.record("export_partition", serial, "adb exec-out dd", True)
            self._set_busy(False)
            summary = (
                f"המחיצה {meta['partition']} יוצאה בהצלחה.\n"
                f"גודל: {human_bytes(int(meta['bytes']))}\n"
                f"SHA-256: {meta['sha256']}"
            )
            self.status.setText(f"הייצוא הושלם: {meta['partition']} ({meta['sha256'][:12]}...)")
            QMessageBox.information(self, "ייצוא מחיצה הושלם", summary)

        def _on_partition_export_fail(self, serial: str, error: str) -> None:
            self._worker = None
            self.audit.record("export_partition", serial, "adb exec-out dd", False, "export_failed")
            self._set_busy(False)
            QMessageBox.critical(self, "ייצוא המחיצה נכשל", error)

        def open_finder(self) -> None:
            if not self.report:
                return
            webbrowser.open(build_finder_url(self.report))

        def copy_finder_link(self) -> None:
            if not self.report:
                return
            QApplication.clipboard().setText(build_finder_url(self.report))
            self.status.setText("קישור ה-Finder הועתק ללוח.")

    def _report_rows(report: dict[str, object]) -> list[tuple[str, str]]:
        device = report.get("device", {})
        android = report.get("android", {})
        if not isinstance(device, dict):
            device = {}
        if not isinstance(android, dict):
            android = {}
        rows = [
            ("מספר סידורי", str(report.get("serial") or "")),
            ("יצרן", str(device.get("manufacturer_raw") or "")),
            ("דגם", str(device.get("model") or "")),
            ("שם קוד", str(device.get("device") or "")),
            ("SoC", " ".join(
                part for part in (device.get("soc_manufacturer"), device.get("soc_model")) if part
            )),
            ("צ'יפסט (Finder)", display_value(device.get("chipset"))),
            ("אנדרואיד", str(android.get("release") or "")),
            ("SDK", str(android.get("sdk") or "")),
            ("טלאי אבטחה", str(android.get("security_patch") or "")),
            ("מזהה build", str(android.get("build_id") or "")),
            ("טביעת אצבע (fingerprint)", str(android.get("fingerprint") or "")),
            ("ABI", str(device.get("abi") or "")),
            ("קרנל", human_kernel(report)),
            ("נאסף", str(report.get("collected_at") or "")),
        ]
        intelligence = report.get("intelligence", {})
        if isinstance(intelligence, dict) and intelligence:
            rows.extend(
                [
                    ("סוג מכשיר", display_value(intelligence.get("device_class"))),
                    ("מחיצות דינמיות", display_value(intelligence.get("dynamic_partitions"))),
                    ("Virtual A/B", display_value(intelligence.get("virtual_ab"))),
                    ("סלוט נוכחי", display_value(intelligence.get("current_slot"))),
                ]
            )
        partitions = report.get("partitions", {})
        if isinstance(partitions, dict) and partitions:
            slots = partitions.get("ab_slots") or []
            boot = partitions.get("boot_related") or []
            rows.extend(
                [
                    ("מחיצות", f"{partitions.get('count', 0)} רשומות"),
                    ("סלוטי A/B", "/".join(map(str, slots)) if slots else "A בלבד או לא ידוע"),
                    ("מחיצות boot", ", ".join(map(str, boot)) if boot else "לא זוהתה אף מחיצה מוכרת"),
                ]
            )
            boot_bytes = partitions.get("boot_related_bytes") or 0
            if boot_bytes:
                rows.append(("גודל boot", human_bytes(int(boot_bytes))))
        security = report.get("security", {})
        if isinstance(security, dict) and security:
            rows.extend(
                [
                    ("SELinux", display_value(security.get("selinux"))),
                    ("אתחול מאומת", display_value(security.get("verified_boot_state"))),
                    ("Bootloader נעול", display_value(security.get("bootloader_locked"))),
                    ("גרסת AVB", display_value(security.get("avb_version"))),
                ]
            )
        return rows

    app = QApplication(sys.argv)
    app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    window = MainWindow()
    window.show()
    return app.exec()


class HebrewArgumentParser(argparse.ArgumentParser):
    def format_usage(self) -> str:
        return super().format_usage().replace("usage: ", "שימוש: ", 1)

    def format_help(self) -> str:
        return super().format_help().replace("usage: ", "שימוש: ", 1)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = HebrewArgumentParser(
        description="בודק מכשירי Android בקריאה בלבד", add_help=False
    )
    parser._optionals.title = "אפשרויות"
    parser.add_argument("-h", "--help", action="help", help="הצגת עזרה זו ויציאה")
    parser.add_argument("--cli", action="store_true", help="הדפסת JSON במקום פתיחת ממשק גרפי")
    parser.add_argument("--serial", help="בחירת מספר סידורי ספציפי של מכשיר ADB")
    parser.add_argument("--export", type=Path, help="שמירת הדוח לקובץ בלי להדפיס את ה-JSON למסוף")
    parser.add_argument("--finder", action="store_true", help="הדפסת קישור Finder")
    parser.add_argument(
        "--deep",
        action="store_true",
        help="מניית מחיצות boot קשורות ומצב אבטחה (בקריאה בלבד)",
    )
    parser.add_argument(
        "--summary", action="store_true", help="הדפסת תקציר קצר וקריא"
    )
    parser.add_argument(
        "--open-finder", action="store_true", help="פתיחת קישור Finder בדפדפן"
    )
    parser.add_argument(
        "--match",
        action="store_true",
        help="התאמה מקומית אופליין מול מאגר הכלים (ללא דפדפן)",
    )
    parser.add_argument(
        "--channel",
        choices=("app", "adb", "bootloader", "none"),
        help="סינון התאמה מקומית לפי ערוץ הרצה",
    )
    parser.add_argument(
        "--shizuku",
        action="store_true",
        help="סימון ש-Shizuku פעיל עבור ההתאמה המקומית",
    )
    parser.add_argument(
        "--export-partition",
        help="תצוגה מקדימה או ייצוא בקריאה בלבד של מחיצה מ-/dev/block/by-name",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="נתיב קובץ היעד עבור --export-partition",
    )
    parser.add_argument(
        "--confirm-export",
        action="store_true",
        help="אישור מפורש לביצוע קריאת המחיצה (בלעדיו מוצגת תצוגה מקדימה בלבד)",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        help="שמירת יומן ביקורת מקומי (JSONL) ללא סודות או מספר סידורי גולמי",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ערכת כלי Root {VERSION}",
        help="הצגת הגרסה ויציאה",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if any(
        (
            args.cli,
            args.export,
            args.finder,
            args.open_finder,
            args.summary,
            args.match,
            args.export_partition,
        )
    ):
        return run_cli(args)
    return run_gui(initial_deep=args.deep, audit_log=args.audit_log)


if __name__ == "__main__":
    raise SystemExit(main())
