"""בדיקות יחידה למנוע ההתאמה המקומי (אופליין) ואימות התאמה מול docs/finder-engine.js."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

DESKTOP_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = DESKTOP_DIR.parents[1]
sys.path.insert(0, str(DESKTOP_DIR))

import local_matcher  # noqa: E402
import main  # noqa: E402


class LocalMatcherDatasetTests(unittest.TestCase):
    def test_bundled_dataset_matches_counts(self) -> None:
        dataset = local_matcher.load_dataset()
        self.assertEqual(len(dataset["EXPLOITS"]), 15)
        self.assertEqual(len(dataset["PORTS"]), 72)
        self.assertEqual(len(dataset["RESEARCH"]), 10)

    def test_every_exploit_has_python_matcher(self) -> None:
        dataset = local_matcher.load_dataset()
        for exploit in dataset["EXPLOITS"]:
            self.assertIn(exploit["id"], local_matcher.EXPLOIT_MATCHERS)


class LocalMatcherBehaviorTests(unittest.TestCase):
    def test_matches_desktop_report_for_pixel_9(self) -> None:
        report = main.build_report(
            "SERIAL",
            main.parse_getprop(
                "[ro.product.manufacturer]: [Google]\n"
                "[ro.product.model]: [Pixel 9]\n"
                "[ro.product.device]: [tokay]\n"
                "[ro.soc.manufacturer]: [Google]\n"
                "[ro.build.version.release]: [16]\n"
                "[ro.build.version.security_patch]: [2026-07-05]\n"
            ),
            "6.1.99-android14-11-gabc123",
        )
        result = local_matcher.match_report(report)
        by_id = {item["meta"]["id"]: item["status"] for item in result["exploits"]}
        self.assertEqual(by_id["cve-2026-43499-ghostlock"], "likely")
        self.assertEqual(by_id["cve-2026-64560"], "likely")
        self.assertEqual(by_id["deeppipe"], "na")
        self.assertTrue(any("Pixel" in p["meta"]["name"] for p in result["ports"]))

    def test_channel_filter_limits_results(self) -> None:
        result = local_matcher.evaluate({"kernelRaw": "6.12.69", "channel": "app"})
        self.assertTrue(result["exploits"])
        self.assertTrue(all(item["meta"]["channel"] == "app" for item in result["exploits"]))
        self.assertTrue(all(item["meta"]["channel"] == "app" for item in result["ports"]))

    def test_format_match_summary_is_hebrew(self) -> None:
        result = local_matcher.evaluate({"kernelRaw": "5.10.43", "manufacturer": "xiaomi", "model": "Xiaomi 17"})
        text = local_matcher.format_match_summary(result)
        self.assertIn("התאמה מקומית (אופליין", text)
        self.assertIn("DeepPipe (selfbuilt)", text)

    def test_cli_match_flag_prints_offline_summary(self) -> None:
        report = main.build_report("SER1", {"ro.product.model": "Pixel 9"}, "6.1.99")
        stdout = StringIO()
        with (
            mock.patch.object(main, "_pick_device", return_value="SER1"),
            mock.patch.object(main, "collect_report", return_value=report),
            mock.patch("sys.stdout", stdout),
        ):
            code = main.main(["--match"])
        self.assertEqual(code, 0)
        self.assertIn("התאמה מקומית (אופליין", stdout.getvalue())
        self.assertIn("GhostLock", stdout.getvalue())


class ParityWithBrowserFinderTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js not installed")
    def test_python_matcher_matches_browser_engine_statuses(self) -> None:
        cases = [
            {"kernelRaw": "5.10.43-0-virt"},
            {"kernelRaw": "5.10.102"},
            {"kernelRaw": "6.12.69-android16-6", "manufacturer": "xiaomi", "model": "Xiaomi 17", "android": "16"},
            {"kernelRaw": "6.18.21", "manufacturer": "oneplus", "model": "PYB110", "android": "17"},
            {"kernelRaw": "4.14.113", "manufacturer": "samsung", "model": "Galaxy Tab", "android": "11", "chipset": "exynos"},
            {"kernelRaw": "3.14.29", "manufacturer": "xiaomi", "model": "MiTV4", "android": "6", "chipset": "amlogic"},
            {"manufacturer": "unisoc", "android": "13", "chipset": "unisoc"},
            {"manufacturer": "unisoc", "android": "14", "chipset": "unisoc"},
            {"kernelRaw": "7.2-rc3"},
            {"kernelRaw": "7.3.0"},
        ]
        script = (
            "const eng = require(process.argv[1]);"
            "const cases = JSON.parse(process.argv[2]);"
            "const out = cases.map((c) => {"
            "  const ev = eng.evaluate(c);"
            "  return {"
            "    exploits: Object.fromEntries(ev.exploits.map(x => [x.meta.id, x.status])),"
            "    ports: ev.ports.map(p => p.meta.name),"
            "    research: ev.research.map(r => r.meta.id),"
            "  };"
            "});"
            "process.stdout.write(JSON.stringify(out));"
        )
        proc = subprocess.run(
            ["node", "-e", script, str(REPO_DIR / "docs" / "finder-engine.js"), json.dumps(cases)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            timeout=30,
        )
        js_results = json.loads(proc.stdout)
        for case, js_res in zip(cases, js_results):
            with self.subTest(case=case):
                py_res = local_matcher.evaluate(case)
                py_exploits = {x["meta"]["id"]: x["status"] for x in py_res["exploits"]}
                py_ports = [p["meta"]["name"] for p in py_res["ports"]]
                py_research = [r["meta"]["id"] for r in py_res["research"]]
                self.assertEqual(py_exploits, js_res["exploits"])
                self.assertEqual(py_ports, js_res["ports"])
                self.assertEqual(py_research, js_res["research"])


if __name__ == "__main__":
    unittest.main()
