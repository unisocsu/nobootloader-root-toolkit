"""בדיקות יחידה לאשף ההכוונה (guided_wizard.py)."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import guided_wizard  # noqa: E402


LOCKED_REPORT = {
    "device": {"manufacturer_raw": "Google", "model": "Pixel 9"},
    "android": {"release": "16", "sdk": 36, "security_patch": "2026-07-05"},
    "kernel": {"raw": "6.1.99-android14-11", "version": "6.1.99", "kmi": "android14-6.1"},
    "security": {"selinux": "Enforcing", "bootloader_locked": True},
    "partitions": {"entries": {"boot_a": "/dev/block/sda1"}, "boot_related": ["boot_a"]},
}


class GuidedWizardTests(unittest.TestCase):
    def test_locked_device_with_likely_match_builds_four_steps(self) -> None:
        fake_match = {
            "exploits": [
                {"meta": {"id": "ghostlock", "name": "GhostLock"}, "status": "likely"},
                {"meta": {"id": "deeppipe", "name": "DeepPipe"}, "status": "na"},
            ],
            "ports": [{"meta": {"name": "Pixel 9 Port"}}],
        }
        plan = guided_wizard.build_guided_plan(LOCKED_REPORT, match_result=fake_match)
        self.assertEqual(len(plan["steps"]), 4)
        by_id = {step["id"]: step for step in plan["steps"]}
        self.assertEqual(by_id["diagnostics"]["status"], "complete")
        self.assertEqual(by_id["matching"]["status"], "recommended")
        self.assertIn("GhostLock", by_id["matching"]["summary"])
        self.assertTrue(any("boot_a" in cmd for cmd in by_id["backup_and_audit"]["commands"]))

        formatted = guided_wizard.format_guided_plan(plan)
        self.assertIn("Pixel 9", formatted)
        self.assertIn("אזהרה:", formatted)

    def test_unlocked_bootloader_recommends_standard_path(self) -> None:
        unlocked = json.loads(json.dumps(LOCKED_REPORT))
        unlocked["security"]["bootloader_locked"] = False
        plan = guided_wizard.build_guided_plan(unlocked, match_result={"exploits": [], "ports": []})
        by_id = {step["id"]: step for step in plan["steps"]}
        self.assertEqual(by_id["bootloader"]["status"], "recommended")
        self.assertIn("פתוח", by_id["bootloader"]["title"])
        self.assertEqual(by_id["matching"]["status"], "blocked")

    def test_cli_json_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "report.json"
            rep.write_text(json.dumps(LOCKED_REPORT), encoding="utf-8")
            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = guided_wizard.main([str(rep), "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(len(parsed["steps"]), 4)


if __name__ == "__main__":
    unittest.main()
