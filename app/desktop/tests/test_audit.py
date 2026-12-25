"""בדיקות יחידה ליומן הביקורת המקומי ושמירת הפרטיות."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import audit  # noqa: E402
import main  # noqa: E402


class AuditLogTests(unittest.TestCase):
    def test_hash_serial_is_deterministic_and_non_reversible(self) -> None:
        hashed = audit.hash_serial("SECRET_SERIAL_999")
        self.assertTrue(hashed.startswith("sha256:"))
        self.assertEqual(hashed, audit.hash_serial("SECRET_SERIAL_999"))
        self.assertNotIn("SECRET", hashed)
        self.assertEqual(audit.hash_serial(""), "")

    def test_audit_logger_writes_jsonl_without_raw_serial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "logs" / "audit.jsonl"
            logger = audit.AuditLogger(log_file)
            self.assertTrue(logger.record("collect_report", "PRIVATE_999", "adb getprop/uname", True))
            content = log_file.read_text(encoding="utf-8")
            self.assertNotIn("PRIVATE_999", content)
            entry = json.loads(content.strip())
            self.assertEqual(entry["action"], "collect_report")
            self.assertEqual(entry["serial_hash"], audit.hash_serial("PRIVATE_999"))
            self.assertTrue(entry["ok"])

    def test_cli_audit_log_records_report_collection_and_export(self) -> None:
        report = main.build_report("PRIVATE_SERIAL_42", {}, "6.1.99")
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit.jsonl"
            report_file = Path(tmp) / "report.json"
            with (
                mock.patch.object(main, "_pick_device", return_value="PRIVATE_SERIAL_42"),
                mock.patch.object(main, "collect_report", return_value=report),
                mock.patch("sys.stdout", new_callable=StringIO),
            ):
                code = main.main([
                    "--export", str(report_file),
                    "--audit-log", str(log_file),
                ])
            self.assertEqual(code, 0)
            lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([item["action"] for item in lines], ["collect_report", "export_report"])
            self.assertNotIn("PRIVATE_SERIAL_42", log_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
