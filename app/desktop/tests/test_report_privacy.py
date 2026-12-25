"""בדיקות פרטיות לייצוא דוחות מקומיים ללא חיבור למכשיר."""

import json
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import main  # noqa: E402


class ReportPrivacyTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.destination = Path(directory) / "report.json"
        self.report = main.build_report("PRIVATE_SERIAL", {}, "", adb="adb")
        self.stdout = self.enterContext(mock.patch("sys.stdout", new_callable=StringIO))
        self.stderr = self.enterContext(mock.patch("sys.stderr", new_callable=StringIO))
        self.enterContext(mock.patch.object(main, "_pick_device", return_value="PRIVATE_SERIAL"))
        self.enterContext(mock.patch.object(main, "collect_report", return_value=self.report))

    def test_export_does_not_duplicate_report_in_console_logs(self) -> None:
        self.assertEqual(main.main(["--cli", "--export", str(self.destination)]), 0)
        self.assertEqual(json.loads(self.destination.read_text(encoding="utf-8")), self.report)
        self.assertEqual(self.stdout.getvalue(), "")
        self.assertEqual(self.stderr.getvalue(), "")

    def test_cli_without_export_still_prints_json(self) -> None:
        self.assertEqual(main.main(["--cli"]), 0)
        self.assertEqual(json.loads(self.stdout.getvalue()), self.report)

    def test_export_preserves_explicit_summary(self) -> None:
        self.assertEqual(main.main(["--export", str(self.destination), "--summary"]), 0)
        self.assertEqual(self.stdout.getvalue().strip(), main.human_summary(self.report).strip())
        self.assertTrue(self.destination.is_file())

    def test_failed_export_does_not_expose_path_or_report(self) -> None:
        with mock.patch.object(main, "write_report", side_effect=PermissionError("PRIVATE_PATH")):
            result = main.main(["--export", str(self.destination), "--summary"])
        self.assertNotEqual(result, 0)
        self.assertEqual(self.stdout.getvalue(), "")
        self.assertTrue(json.loads(self.stderr.getvalue())["error"])
        self.assertNotIn("PRIVATE", self.stderr.getvalue())
