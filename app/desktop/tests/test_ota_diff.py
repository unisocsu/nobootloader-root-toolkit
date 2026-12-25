"""בדיקות יחידה להשוואת דוחות OTA (ota_diff.py)."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ota_diff  # noqa: E402


BEFORE_REPORT = {
    "schema": 2,
    "device": {"manufacturer_raw": "Google", "manufacturer": "google", "model": "Pixel 9"},
    "android": {"release": "15", "sdk": 35, "security_patch": "2026-07-05", "build_id": "AP4A.1"},
    "kernel": {"raw": "6.1.99-android14-11", "version": "6.1.99", "kmi": "android14-6.1"},
    "security": {"selinux": "Enforcing", "verified_boot_state": "green", "bootloader_locked": True},
    "intelligence": {"current_slot": "a"},
    "partitions": {
        "entries": {"boot_a": "/dev/block/sda1", "init_boot_a": "/dev/block/sda2"},
        "sizes": {"boot_a": 67108864, "init_boot_a": 8388608},
    },
}

AFTER_REPORT = {
    "schema": 2,
    "device": {"manufacturer_raw": "Google", "manufacturer": "google", "model": "Pixel 9"},
    "android": {"release": "16", "sdk": 36, "security_patch": "2026-09-05", "build_id": "BP1A.2"},
    "kernel": {"raw": "6.1.175-android14-11", "version": "6.1.175", "kmi": "android14-6.1"},
    "security": {"selinux": "Enforcing", "verified_boot_state": "green", "bootloader_locked": True},
    "intelligence": {"current_slot": "b"},
    "partitions": {
        "entries": {
            "boot_a": "/dev/block/sda1",
            "init_boot_a": "/dev/block/sda2",
            "vendor_boot_b": "/dev/block/sda3",
        },
        "sizes": {"boot_a": 67108864, "init_boot_a": 16777216, "vendor_boot_b": 33554432},
    },
}


class OtaDiffTests(unittest.TestCase):
    def test_detects_android_kernel_slot_and_partition_changes(self) -> None:
        diff = ota_diff.compare_reports(BEFORE_REPORT, AFTER_REPORT)
        self.assertTrue(diff["same_model"])
        changed_fields = {item["field"] for item in diff["field_changes"]}
        self.assertIn("android.release", changed_fields)
        self.assertIn("android.security_patch", changed_fields)
        self.assertIn("kernel.version", changed_fields)
        self.assertIn("intelligence.current_slot", changed_fields)

        parts = diff["partition_changes"]
        self.assertEqual(parts["added"], ["vendor_boot_b"])
        self.assertEqual(parts["removed"], [])
        self.assertEqual(len(parts["resized"]), 1)
        self.assertEqual(parts["resized"][0]["name"], "init_boot_a")

        summary = ota_diff.format_diff_summary(diff)
        self.assertIn("השוואת דוחות (OTA Diff)", summary)
        self.assertIn("6.1.99 -> 6.1.175", summary)
        self.assertIn("vendor_boot_b", summary)

    def test_warns_when_comparing_different_models(self) -> None:
        other = json.loads(json.dumps(AFTER_REPORT))
        other["device"]["model"] = "Galaxy S25"
        diff = ota_diff.compare_reports(BEFORE_REPORT, other)
        self.assertFalse(diff["same_model"])
        self.assertIn("אזהרה", ota_diff.format_diff_summary(diff))

    def test_cli_outputs_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "before.json"
            p2 = Path(tmp) / "after.json"
            p1.write_text(json.dumps(BEFORE_REPORT), encoding="utf-8")
            p2.write_text(json.dumps(AFTER_REPORT), encoding="utf-8")
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = ota_diff.main([str(p1), str(p2), "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertTrue(parsed["same_model"])
        self.assertTrue(parsed["field_changes"])


if __name__ == "__main__":
    unittest.main()
