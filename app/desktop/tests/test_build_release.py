"""בדיקות יחידה לאריזת Release של אפליקציית הדסקטופ (build_release.py)."""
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

import build_release  # noqa: E402


class BuildReleaseTests(unittest.TestCase):
    def test_reads_version_from_main_py(self) -> None:
        version = build_release.read_app_version()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")

    def test_platform_tag_normalizes_os_and_arch(self) -> None:
        self.assertEqual(build_release.platform_tag("Windows", "AMD64"), "windows-x86_64")
        self.assertEqual(build_release.platform_tag("Linux", "x86_64"), "linux-x86_64")
        self.assertEqual(build_release.platform_tag("Darwin", "arm64"), "macos-arm64")

    def test_pyinstaller_command_uses_correct_add_data_separator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            desk = Path(tmp)
            (desk / "main.py").write_text('VERSION = "0.4.0"\n', encoding="utf-8")
            (desk / "finder_dataset.json").write_text("{}", encoding="utf-8")

            win_cmd = build_release.build_pyinstaller_command(
                desk, desk / "dist", desk / "build", "app-win", is_windows=True
            )
            posix_cmd = build_release.build_pyinstaller_command(
                desk, desk / "dist", desk / "build", "app-lin", is_windows=False
            )
            self.assertIn("--add-data", win_cmd)
            self.assertTrue(any(arg.endswith(";.") for arg in win_cmd))
            self.assertTrue(any(arg.endswith(":.") for arg in posix_cmd))

    def test_write_checksums_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "root-toolkit-desktop-0.4.0-windows-x86_64.exe"
            payload = b"MZ-FAKE-BINARY"
            artifact.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()

            manifest = build_release.write_checksums_and_manifest(artifact, "0.4.0", "windows-x86_64")
            self.assertEqual(manifest["sha256"], expected)
            self.assertEqual(manifest["bytes"], len(payload))
            sums = (Path(tmp) / "SHA256SUMS.txt").read_text(encoding="utf-8")
            self.assertIn(f"{expected}  {artifact.name}", sums)
            self.assertTrue((Path(tmp) / f"{artifact.stem}.manifest.json").is_file())

    def test_cli_dry_run_outputs_json_plan(self) -> None:
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout):
            rc = build_release.main(["--dry-run"])
        self.assertEqual(rc, 0)
        plan = json.loads(stdout.getvalue())
        self.assertTrue(plan["dry_run"])
        self.assertIn("PyInstaller", plan["command"])


if __name__ == "__main__":
    unittest.main()
