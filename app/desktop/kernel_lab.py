"""מעבדת ניתוח אופליין לקבצי boot.img, vendor_boot.img, קרנל ו-config.gz.

מנתח כותרות Android Boot Image (v0–v4) ו-VNDRBOOT, מזהה דחיסת קרנל, מחלץ
מחרוזת Linux version / KMI, וקורא דגלי CONFIG_* מתוך IKCONFIG מוטמע או config.gz.
קריאה בלבד — ללא root וללא ADB.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

BOOT_MAGIC = b"ANDROID!"
VENDOR_BOOT_MAGIC = b"VNDRBOOT"
ARM64_IMAGE_MAGIC = b"ARMd"
ARM64_MAGIC_OFFSET = 56
IKCFG_START = b"IKCFG_ST"
IKCFG_END = b"IKCFG_ED"
DEFAULT_V3_PAGE_SIZE = 4096
MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_CONFIG_BYTES = 8 * 1024 * 1024

SECURITY_CONFIG_KEYS: tuple[str, ...] = (
    "CONFIG_FUTEX_PI",
    "CONFIG_MODULES",
    "CONFIG_MODVERSIONS",
    "CONFIG_MODULE_SIG",
    "CONFIG_CFI_CLANG",
    "CONFIG_ARM64_PTR_AUTH",
    "CONFIG_RANDOMIZE_BASE",
    "CONFIG_SECURITY_SELINUX",
    "CONFIG_KALLSYMS",
    "CONFIG_KPROBES",
    "CONFIG_IKCONFIG_PROC",
)

_LINUX_BANNER_RE = re.compile(rb"Linux version (\d+\.\d+(?:\.\d+)?[^\x00\r\n]{0,220})")
_KMI_EXPLICIT_RE = re.compile(r"(android\d+-\d+\.\d+)")
_ANDROID_GEN_RE = re.compile(r"-android(\d+)-")
_VER_BRANCH_RE = re.compile(r"^(\d+\.\d+)")
_VERMAGIC_RE = re.compile(rb"vermagic=([0-9]+\.[0-9]+[^\x00\r\n]{0,160})")
_CONFIG_LINE_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
_CONFIG_UNSET_RE = re.compile(r"^#\s*(CONFIG_[A-Z0-9_]+)\s+is not set$")


def _align_up(value: int, page_size: int) -> int:
    if page_size <= 0:
        return value
    return ((value + page_size - 1) // page_size) * page_size


def _decode_os_version(os_version: int) -> dict[str, str]:
    if not os_version:
        return {"android_version": "", "os_patch_level": ""}
    version_bits = os_version >> 11
    patch_bits = os_version & 0x7FF
    major = (version_bits >> 14) & 0x7F
    minor = (version_bits >> 7) & 0x7F
    patch = version_bits & 0x7F
    year = 2000 + ((patch_bits >> 4) & 0x7F)
    month = patch_bits & 0xF
    android_ver = f"{major}.{minor}.{patch}" if patch else f"{major}.{minor}"
    spl = f"{year:04d}-{month:02d}" if 1 <= month <= 12 else ""
    return {
        "android_version": android_ver if major > 0 else "",
        "os_patch_level": spl,
    }


def _decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _parse_android_boot_v0_to_v2(blob: bytes, header_version: int) -> dict[str, Any]:
    if len(blob) < 576:
        raise ValueError("כותרת Android boot image קצרה מדי.")
    kernel_size, _, ramdisk_size, _, second_size, _, _, page_size, _, os_version = (
        struct.unpack_from("<10I", blob, 8)
    )
    name = _decode_cstr(blob[48:64])
    cmdline = _decode_cstr(blob[64:576])
    page_size = page_size or DEFAULT_V3_PAGE_SIZE
    os_info = _decode_os_version(os_version)
    return {
        "format": "android_boot",
        "header_version": header_version,
        "page_size": page_size,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "second_size": second_size,
        "kernel_offset": page_size,
        "name": name,
        "cmdline": cmdline,
        **os_info,
    }


def _parse_android_boot_v3_to_v4(blob: bytes, header_version: int) -> dict[str, Any]:
    if len(blob) < 1580:
        raise ValueError("כותרת Android boot image v3/v4 קצרה מדי.")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<4I", blob, 8)
    cmdline = _decode_cstr(blob[44:1580])
    os_info = _decode_os_version(os_version)
    return {
        "format": "android_boot",
        "header_version": header_version,
        "page_size": DEFAULT_V3_PAGE_SIZE,
        "header_size": header_size,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "kernel_offset": DEFAULT_V3_PAGE_SIZE,
        "cmdline": cmdline,
        **os_info,
    }


def _parse_vendor_boot(blob: bytes) -> dict[str, Any]:
    if len(blob) < 2112:
        raise ValueError("כותרת vendor_boot קצרה מדי.")
    header_version, page_size, _, _, ramdisk_size = struct.unpack_from("<5I", blob, 8)
    cmdline = _decode_cstr(blob[28:2076])
    name = _decode_cstr(blob[2096:2112])
    return {
        "format": "vendor_boot",
        "header_version": header_version,
        "page_size": page_size or DEFAULT_V3_PAGE_SIZE,
        "ramdisk_size": ramdisk_size,
        "kernel_size": 0,
        "kernel_offset": 0,
        "name": name,
        "cmdline": cmdline,
    }


def parse_boot_header(blob: bytes) -> dict[str, Any]:
    """מפענח כותרת ANDROID! (v0-v4) או VNDRBOOT; מחזיר מילון ריק לקובץ שאינו תמונת boot."""
    if blob.startswith(BOOT_MAGIC) and len(blob) >= 44:
        header_version = struct.unpack_from("<I", blob, 40)[0]
        if header_version in (0, 1, 2):
            return _parse_android_boot_v0_to_v2(blob, header_version)
        if header_version in (3, 4):
            return _parse_android_boot_v3_to_v4(blob, header_version)
        return {"format": "android_boot", "header_version": header_version}
    if blob.startswith(VENDOR_BOOT_MAGIC):
        return _parse_vendor_boot(blob)
    return {}


def detect_compression(data: bytes) -> str:
    """מזהה פורמט דחיסה של payload קרנל לפי magic bytes."""
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"\x04\x22\x4d\x18"):
        return "lz4_frame"
    if data.startswith(b"\x02\x21\x4c\x18"):
        return "lz4_legacy"
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if data.startswith(b"BZh"):
        return "bzip2"
    if len(data) >= ARM64_MAGIC_OFFSET + 4 and data[ARM64_MAGIC_OFFSET:ARM64_MAGIC_OFFSET + 4] == ARM64_IMAGE_MAGIC:
        return "raw_arm64"
    return "raw"


def safe_gunzip(data: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """פורס gzip עם תקרת גודל קשיחה להגנה מפני zip bombs."""
    chunks: list[bytes] = []
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("הקובץ הדחוס חורג ממגבלת הזיכרון הבטוחה.")
            chunks.append(chunk)
    return b"".join(chunks)


def parse_kernel_config(config_text: str) -> dict[str, str]:
    """מחלץ ערכי CONFIG_* מרכזיים מתוך טקסט של .config / /proc/config.gz."""
    all_values: dict[str, str] = {}
    for raw_line in config_text.splitlines():
        line = raw_line.strip()
        match = _CONFIG_LINE_RE.match(line)
        if match:
            all_values[match.group(1)] = match.group(2).strip()
            continue
        unset = _CONFIG_UNSET_RE.match(line)
        if unset:
            all_values[unset.group(1)] = "n"
    return {key: all_values[key] for key in SECURITY_CONFIG_KEYS if key in all_values}


def extract_embedded_ikconfig(kernel_bytes: bytes) -> dict[str, str]:
    """מחפש ומחלץ IKCONFIG (IKCFG_ST..IKCFG_ED) המוטמע בתוך תמונת הקרנל."""
    start = kernel_bytes.find(IKCFG_START)
    if start < 0:
        return {}
    payload_start = start + len(IKCFG_START)
    end = kernel_bytes.find(IKCFG_END, payload_start)
    if end < 0 or end <= payload_start:
        return {}
    compressed = kernel_bytes[payload_start:end]
    try:
        text = safe_gunzip(compressed, max_bytes=MAX_CONFIG_BYTES).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return {}
    return parse_kernel_config(text)


def _derive_kmi(banner: str, version_token: str) -> str:
    explicit = _KMI_EXPLICIT_RE.search(banner)
    if explicit:
        return explicit.group(1)
    gen = _ANDROID_GEN_RE.search(version_token)
    branch = _VER_BRANCH_RE.match(version_token)
    if gen and branch:
        return f"android{gen.group(1)}-{branch.group(1)}"
    return ""


def extract_kernel_metadata(kernel_bytes: bytes) -> dict[str, Any]:
    """מחלץ גרסת קרנל, KMI, vermagic וארכיטקטורה מתוך בייטי קרנל לא דחוסים."""
    banner_match = _LINUX_BANNER_RE.search(kernel_bytes)
    banner = banner_match.group(1).decode("utf-8", errors="replace").strip() if banner_match else ""
    version_token = banner.split(" ", 1)[0] if banner else ""
    vermagic_match = _VERMAGIC_RE.search(kernel_bytes)
    arch = "arm64" if (
        len(kernel_bytes) >= ARM64_MAGIC_OFFSET + 4
        and kernel_bytes[ARM64_MAGIC_OFFSET:ARM64_MAGIC_OFFSET + 4] == ARM64_IMAGE_MAGIC
    ) else ("arm64" if b"aarch64" in kernel_bytes[:4096] else "")
    return {
        "banner": banner,
        "version": version_token,
        "kmi": _derive_kmi(banner, version_token),
        "vermagic": vermagic_match.group(1).decode("utf-8", errors="replace").strip() if vermagic_match else "",
        "arch": arch,
    }


def _extract_kernel_slice(blob: bytes, header: dict[str, Any]) -> bytes:
    if not header:
        return blob
    offset = int(header.get("kernel_offset", 0))
    size = int(header.get("kernel_size", 0))
    if offset <= 0 or size <= 0 or offset >= len(blob):
        return b""
    return blob[offset:min(len(blob), offset + size)]


def _build_readiness_notes(configs: dict[str, str], kernel_meta: dict[str, Any]) -> list[str]:
    notes: list[str] = []
    futex = configs.get("CONFIG_FUTEX_PI")
    if futex == "y":
        notes.append("CONFIG_FUTEX_PI=y — תנאי הסף של GhostLock מתקיים (עדיין דרוש אימות ענף קרנל ו-offsets).")
    elif futex == "n":
        notes.append("CONFIG_FUTEX_PI כבוי — הקרנל אינו פגיע ל-GhostLock (CVE-2026-43499).")
    if configs.get("CONFIG_MODULES") == "y":
        modv = configs.get("CONFIG_MODVERSIONS", "unknown")
        notes.append(f"CONFIG_MODULES=y — טעינת מודול LKM (.ko) נתמכת (MODVERSIONS={modv}).")
    elif configs.get("CONFIG_MODULES") == "n":
        notes.append("CONFIG_MODULES כבוי — לא ניתן לטעון מודול kernelsu.ko חיצוני דרך insmod.")
    if configs.get("CONFIG_CFI_CLANG") == "y":
        notes.append("CONFIG_CFI_CLANG=y — הגנת CFI פעילה (מקשיחה ניצולי קרנל).")
    if kernel_meta.get("kmi"):
        notes.append(f"זוהה KMI: {kernel_meta['kmi']} — שימושי לבחירת LKM/פרופיל GKI תואם.")
    return notes


def inspect_image(path: Path) -> dict[str, Any]:
    """מבצע ניתוח מלא בקריאה בלבד על קובץ boot.img, vendor_boot.img, קרנל או config.gz."""
    if not path.is_file():
        raise FileNotFoundError(f"הקובץ לא נמצא: {path}")
    file_size = path.stat().st_size
    if file_size > MAX_IMAGE_BYTES:
        raise ValueError(f"הקובץ גדול מהמגבלה המותרת ({MAX_IMAGE_BYTES // (1024 * 1024)} MiB).")

    blob = path.read_bytes()
    sha256 = hashlib.sha256(blob).hexdigest()
    header = parse_boot_header(blob)

    if not header and (path.name.endswith("config.gz") or (blob.startswith(b"\x1f\x8b") and b"CONFIG_" in safe_gunzip(blob, MAX_CONFIG_BYTES)[:4096])):
        config_text = safe_gunzip(blob, MAX_CONFIG_BYTES).decode("utf-8", errors="replace")
        configs = parse_kernel_config(config_text)
        return {
            "schema": 1,
            "file": path.name,
            "bytes": file_size,
            "sha256": sha256,
            "kind": "kernel_config_gz",
            "header": {},
            "compression": "gzip",
            "kernel": {"banner": "", "version": "", "kmi": "", "vermagic": "", "arch": ""},
            "configs": configs,
            "notes": _build_readiness_notes(configs, {}),
        }

    kernel_raw = _extract_kernel_slice(blob, header)
    compression = detect_compression(kernel_raw) if kernel_raw else "none"
    unpacked = kernel_raw
    if compression == "gzip":
        try:
            unpacked = safe_gunzip(kernel_raw)
        except (OSError, ValueError):
            unpacked = kernel_raw

    kernel_meta = extract_kernel_metadata(unpacked) if unpacked else {
        "banner": "", "version": "", "kmi": "", "vermagic": "", "arch": "",
    }
    configs = extract_embedded_ikconfig(unpacked) if unpacked else {}
    kind = header.get("format", "raw_kernel")
    return {
        "schema": 1,
        "file": path.name,
        "bytes": file_size,
        "sha256": sha256,
        "kind": kind,
        "header": header,
        "compression": compression,
        "kernel": kernel_meta,
        "configs": configs,
        "notes": _build_readiness_notes(configs, kernel_meta),
    }


def format_inspection_summary(result: dict[str, Any]) -> str:
    """מעצב סיכום אנושי קריא בעברית של ניתוח תמונת boot/קרנל."""
    header = result.get("header") or {}
    kernel = result.get("kernel") or {}
    configs = result.get("configs") or {}
    lines = [
        f"=== מעבדת קרנל: {result.get('file', '')} ===",
        f"סוג קובץ: {result.get('kind', 'לא ידוע')} ({result.get('bytes', 0):,} בייט)",
        f"SHA-256: {result.get('sha256', '')}",
        f"דחיסת קרנל: {result.get('compression', 'לא ידוע')}",
    ]
    if header:
        lines.append(
            f"כותרת Boot v{header.get('header_version', '?')} · "
            f"עמוד {header.get('page_size', '?')} · "
            f"קרנל {header.get('kernel_size', 0):,}B · ramdisk {header.get('ramdisk_size', 0):,}B"
        )
        if header.get("android_version") or header.get("os_patch_level"):
            lines.append(
                f"Android (מכותרת): {header.get('android_version') or 'לא ידוע'} · "
                f"SPL: {header.get('os_patch_level') or 'לא ידוע'}"
            )
    if kernel.get("version"):
        lines.append(f"גרסת קרנל: {kernel['version']}")
    if kernel.get("kmi"):
        lines.append(f"KMI: {kernel['kmi']}")
    if kernel.get("vermagic"):
        lines.append(f"vermagic: {kernel['vermagic']}")
    if kernel.get("arch"):
        lines.append(f"ארכיטקטורה: {kernel['arch']}")
    if configs:
        lines.append("דגלי קרנל (IKCONFIG / config.gz):")
        for key, value in configs.items():
            lines.append(f"  - {key}={value}")
    if result.get("notes"):
        lines.append("מסקנות אבחון:")
        for note in result["notes"]:
            lines.append(f"  * {note}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kernel_lab.py",
        description="מעבדת ניתוח אופליין ל-boot.img, vendor_boot.img, קרנל ו-config.gz",
    )
    parser.add_argument("image", type=Path, help="נתיב לקובץ boot.img / vendor_boot.img / config.gz")
    parser.add_argument("--json", action="store_true", help="הדפסת פלט JSON מלא")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = inspect_image(args.image)
    except (OSError, ValueError) as exc:
        print(f"שגיאה: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(format_inspection_summary(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
