"""בדיקות יחידה לייצוא מחיצה מבוקר ובקריאה בלבד (ללא ADB וללא מכשיר)."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import main  # noqa: E402
import partition_export  # noqa: E402


SAMPLE_PARTITIONS = {
    "entries": {
        "boot_a": "/dev/block/sda12",
        "vendor-boot_a": "/dev/block/sda14",
        "bad_target": "/etc/passwd",
        "traversal_target": "/dev/block/../sda1",
    },
    "sizes": {
        "boot_a": 16,
    },
}


class _FakeProcess:
    def __init__(self, payload: bytes, return_code: int = 0, stderr: bytes = b"") -> None:
        self.stdout = io.BytesIO(payload)
        self.stderr = io.BytesIO(stderr)
        self._rc = return_code
        self.killed = False

    def wait(self, timeout: float | None = None) -> int:
        return self._rc

    def kill(self) -> None:
        self.killed = True


class PartitionValidationTests(unittest.TestCase):
    def test_accepts_known_safe_partition(self) -> None:
        target = partition_export.validate_partition_target("boot_a", SAMPLE_PARTITIONS["entries"])
        self.assertEqual(target, "/dev/block/sda12")

    def test_accepts_hyphenated_partition_name(self) -> None:
        target = partition_export.validate_partition_target("vendor-boot_a", SAMPLE_PARTITIONS["entries"])
        self.assertEqual(target, "/dev/block/sda14")

    def test_rejects_unknown_or_malicious_partition_names(self) -> None:
        for bad in ("", "../boot_a", "boot_a; rm -rf /", "missing"):
            with self.subTest(name=bad):
                with self.assertRaises(ValueError):
                    partition_export.validate_partition_target(bad, SAMPLE_PARTITIONS["entries"])

    def test_rejects_unsafe_block_targets(self) -> None:
        for bad in ("bad_target", "traversal_target"):
            with self.subTest(name=bad):
                with self.assertRaises(ValueError):
                    partition_export.validate_partition_target(bad, SAMPLE_PARTITIONS["entries"])


class PartitionExportFlowTests(unittest.TestCase):
    def test_preview_contains_expected_metadata_and_read_only_flag(self) -> None:
        preview = partition_export.build_export_preview(
            "boot_a", SAMPLE_PARTITIONS, Path("boot_a.img")
        )
        self.assertTrue(preview["read_only"])
        self.assertEqual(preview["target"], "/dev/block/sda12")
        self.assertEqual(preview["expected_bytes"], 16)
        rendered = partition_export.format_export_preview(preview)
        self.assertIn("boot_a", rendered)
        self.assertIn("/dev/block/sda12", rendered)
        self.assertIn("קריאה בלבד", rendered)

    def test_export_streams_verifies_hash_and_writes_sidecar_metadata(self) -> None:
        payload = b"ANDROID!BOOTIMG!"
        expected_hash = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "boot_a.img"
            with mock.patch("subprocess.Popen", return_value=_FakeProcess(payload)) as popen:
                meta = partition_export.export_partition_image(
                    "SER123", "boot_a", SAMPLE_PARTITIONS, dest, "/usr/bin/adb"
                )
            popen.assert_called_once()
            cmd = popen.call_args[0][0]
            self.assertEqual(
                cmd,
                ["/usr/bin/adb", "-s", "SER123", "exec-out", "dd", "if=/dev/block/sda12", "bs=65536"],
            )
            self.assertEqual(dest.read_bytes(), payload)
            self.assertEqual(meta["sha256"], expected_hash)
            self.assertEqual(meta["bytes"], len(payload))
            self.assertTrue(meta["size_match"])
            self.assertNotIn("serial", meta)
            meta_file = partition_export.metadata_path_for(dest)
            self.assertTrue(meta_file.is_file())
            self.assertEqual(json.loads(meta_file.read_text(encoding="utf-8"))["sha256"], expected_hash)

    def test_failed_export_cleans_up_partial_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "boot_a.img"
            with mock.patch(
                "subprocess.Popen",
                return_value=_FakeProcess(b"", return_code=1, stderr=b"Permission denied"),
            ):
                with self.assertRaises(RuntimeError):
                    partition_export.export_partition_image(
                        "SER123", "boot_a", SAMPLE_PARTITIONS, dest, "/usr/bin/adb"
                    )
            self.assertFalse(dest.exists())
            self.assertFalse(dest.with_name(dest.name + ".part").exists())

    def test_cli_without_confirm_export_only_shows_preview(self) -> None:
        report = main.build_report("SER1", {}, "6.1.99", partitions=SAMPLE_PARTITIONS)
        stdout = io.StringIO()
        with (
            mock.patch.object(main, "_pick_device", return_value="SER1"),
            mock.patch.object(main, "collect_report", return_value=report),
            mock.patch.object(partition_export, "export_partition_image") as exporter,
            mock.patch("sys.stdout", stdout),
        ):
            code = main.main(["--export-partition", "boot_a"])
        self.assertEqual(code, 0)
        exporter.assert_not_called()
        self.assertIn("תצוגה מקדימה", stdout.getvalue())
        self.assertIn("--confirm-export", stdout.getvalue())

    def test_hyphenated_partition_parsed_from_by_name_listing(self) -> None:
        listing = "lrwxrwxrwx 1 root root 16 2026-01-01 00:00 vendor-boot_a -> /dev/block/sda14\n"
        self.assertEqual(main.parse_by_name_listing(listing), {"vendor-boot_a": "/dev/block/sda14"})


if __name__ == "__main__":
    unittest.main()
