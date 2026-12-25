"""בדיקות יחידה למעבדת ניתוח boot.img, vendor_boot.img, קרנל ו-config.gz."""
from __future__ import annotations

import gzip
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import kernel_lab  # noqa: E402


def _encode_os_version(major: int, minor: int, patch: int, year: int, month: int) -> int:
    ver = ((major & 0x7F) << 14) | ((minor & 0x7F) << 7) | (patch & 0x7F)
    spl = (((year - 2000) & 0x7F) << 4) | (month & 0xF)
    return (ver << 11) | spl


def _build_fake_kernel(banner: bytes, config_text: str = "") -> bytes:
    header = bytearray(64)
    header[56:60] = b"ARMd"
    payload = bytes(header) + b"\x00" + banner + b"\x00vermagic=6.1.99-android14-11 SMP preempt mod_unload aarch64\x00"
    if config_text:
        payload += b"IKCFG_ST" + gzip.compress(config_text.encode("utf-8")) + b"IKCFG_ED"
    return payload


def _build_boot_v3(kernel_payload: bytes, cmdline: str = "console=tty0", os_ver: int = 0) -> bytes:
    header = bytearray(4096)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<4I", header, 8, len(kernel_payload), 0, os_ver, 1580)
    struct.pack_into("<I", header, 40, 3)
    cmd_bytes = cmdline.encode("utf-8")
    header[44:44 + len(cmd_bytes)] = cmd_bytes
    return bytes(header) + kernel_payload


def _build_boot_v0(kernel_payload: bytes, page_size: int = 2048, name: str = "TEST", os_ver: int = 0) -> bytes:
    header = bytearray(page_size)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<10I", header, 8, len(kernel_payload), 0, 0, 0, 0, 0, 0, page_size, 0, os_ver)
    header[48:48 + len(name)] = name.encode("utf-8")
    return bytes(header) + kernel_payload


def _build_vendor_boot(name: str = "VENDOR", cmdline: str = "androidboot.hardware=qcom") -> bytes:
    header = bytearray(4096)
    header[0:8] = b"VNDRBOOT"
    struct.pack_into("<5I", header, 8, 4, 4096, 0, 0, 1024)
    cmd = cmdline.encode("utf-8")
    header[28:28 + len(cmd)] = cmd
    header[2096:2096 + len(name)] = name.encode("utf-8")
    return bytes(header)


class KernelLabTests(unittest.TestCase):
    def test_inspects_boot_v3_with_gzipped_kernel_and_ikconfig(self) -> None:
        config = (
            "CONFIG_FUTEX_PI=y\n"
            "CONFIG_MODULES=y\n"
            "# CONFIG_MODVERSIONS is not set\n"
            "CONFIG_CFI_CLANG=y\n"
        )
        raw_kernel = _build_fake_kernel(
            b"Linux version 6.1.99-android14-11-gabc123 (clang version 17.0.2)",
            config_text=config,
        )
        compressed_kernel = gzip.compress(raw_kernel)
        os_ver = _encode_os_version(14, 0, 0, 2026, 7)
        boot_img = _build_boot_v3(compressed_kernel, cmdline="buildvariant=user", os_ver=os_ver)

        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "boot_a.img"
            img_path.write_bytes(boot_img)
            result = kernel_lab.inspect_image(img_path)

        self.assertEqual(result["kind"], "android_boot")
        self.assertEqual(result["header"]["header_version"], 3)
        self.assertEqual(result["header"]["android_version"], "14.0")
        self.assertEqual(result["header"]["os_patch_level"], "2026-07")
        self.assertEqual(result["compression"], "gzip")
        self.assertEqual(result["kernel"]["version"], "6.1.99-android14-11-gabc123")
        self.assertEqual(result["kernel"]["kmi"], "android14-6.1")
        self.assertEqual(result["kernel"]["arch"], "arm64")
        self.assertEqual(result["configs"]["CONFIG_FUTEX_PI"], "y")
        self.assertEqual(result["configs"]["CONFIG_MODVERSIONS"], "n")
        self.assertEqual(result["configs"]["CONFIG_CFI_CLANG"], "y")

        summary = kernel_lab.format_inspection_summary(result)
        self.assertIn("android14-6.1", summary)
        self.assertIn("CONFIG_FUTEX_PI=y", summary)

    def test_inspects_boot_v0_and_vendor_boot(self) -> None:
        raw_kernel = _build_fake_kernel(b"Linux version 4.14.113-g12345 (gcc 4.9)")
        boot_v0 = _build_boot_v0(raw_kernel, page_size=2048, name="EXYNOS")
        vendor = _build_vendor_boot()

        with tempfile.TemporaryDirectory() as tmp:
            p0 = Path(tmp) / "boot.img"
            pv = Path(tmp) / "vendor_boot.img"
            p0.write_bytes(boot_v0)
            pv.write_bytes(vendor)
            r0 = kernel_lab.inspect_image(p0)
            rv = kernel_lab.inspect_image(pv)

        self.assertEqual(r0["header"]["header_version"], 0)
        self.assertEqual(r0["header"]["page_size"], 2048)
        self.assertEqual(r0["compression"], "raw_arm64")
        self.assertEqual(r0["kernel"]["version"], "4.14.113-g12345")
        self.assertEqual(rv["kind"], "vendor_boot")
        self.assertEqual(rv["header"]["name"], "VENDOR")

    def test_inspects_standalone_config_gz(self) -> None:
        cfg = "# CONFIG_FUTEX_PI is not set\nCONFIG_MODULES=y\nCONFIG_SECURITY_SELINUX=y\n"
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.gz"
            cfg_path.write_bytes(gzip.compress(cfg.encode("utf-8")))
            result = kernel_lab.inspect_image(cfg_path)

        self.assertEqual(result["kind"], "kernel_config_gz")
        self.assertEqual(result["configs"]["CONFIG_FUTEX_PI"], "n")
        self.assertEqual(result["configs"]["CONFIG_MODULES"], "y")

    def test_safe_gunzip_rejects_oversized_payload(self) -> None:
        compressed = gzip.compress(b"A" * 2048)
        with self.assertRaises(ValueError):
            kernel_lab.safe_gunzip(compressed, max_bytes=512)

    def test_cli_json_output(self) -> None:
        cfg = "CONFIG_FUTEX_PI=y\n"
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.gz"
            cfg_path.write_bytes(gzip.compress(cfg.encode("utf-8")))
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = kernel_lab.main([str(cfg_path), "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["configs"]["CONFIG_FUTEX_PI"], "y")


if __name__ == "__main__":
    unittest.main()
