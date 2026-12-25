"""בדיקות יחידה לניהול ADB אלחוטי (wireless_adb.py) ללא חיבור רשת או ADB אמיתי."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wireless_adb  # noqa: E402


class EndpointValidationTests(unittest.TestCase):
    def test_accepts_ipv4_ipv6_and_hostname(self) -> None:
        self.assertEqual(wireless_adb.validate_endpoint("192.168.1.25:5555"), "192.168.1.25:5555")
        self.assertEqual(wireless_adb.validate_endpoint("[::1]:37123"), "[::1]:37123")
        self.assertEqual(wireless_adb.validate_endpoint("pixel.local:41234"), "pixel.local:41234")

    def test_rejects_malformed_or_flag_injection_endpoints(self) -> None:
        for bad in ("", "-H 1.2.3.4:5555", "192.168.1.1", "192.168.1.1:0", "192.168.1.1:70000", "bad host:5555"):
            with self.subTest(endpoint=bad):
                with self.assertRaises(ValueError):
                    wireless_adb.validate_endpoint(bad)

    def test_pairing_code_requires_exactly_six_digits(self) -> None:
        self.assertEqual(wireless_adb.validate_pairing_code("123456"), "123456")
        for bad in ("", "12345", "1234567", "abcdef", "123 456"):
            with self.subTest(code=bad):
                with self.assertRaises(ValueError):
                    wireless_adb.validate_pairing_code(bad)


class WirelessAdbOperationsTests(unittest.TestCase):
    def test_pair_passes_code_via_stdin_and_scrubs_it_from_output(self) -> None:
        fake = subprocess.CompletedProcess(
            args=["adb", "pair", "192.168.1.10:37000"],
            returncode=0,
            stdout="Enter pairing code: 654321\nSuccessfully paired to 192.168.1.10:37000",
            stderr="",
        )
        with mock.patch("subprocess.run", return_value=fake) as run_mock:
            res = wireless_adb.pair_device("192.168.1.10:37000", "654321", adb_path="/usr/bin/adb")
        self.assertTrue(res["ok"])
        self.assertNotIn("654321", res["message"])
        self.assertEqual(run_mock.call_args[0][0], ["/usr/bin/adb", "pair", "192.168.1.10:37000"])
        self.assertEqual(run_mock.call_args[1]["input"], "654321\n")

    def test_connect_and_disconnect_handle_responses(self) -> None:
        ok_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="connected to 192.168.1.10:41234", stderr="")
        with mock.patch("subprocess.run", return_value=ok_proc):
            res = wireless_adb.connect_device("192.168.1.10:41234", adb_path="/usr/bin/adb")
        self.assertTrue(res["ok"])

        disc_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="disconnected everything", stderr="")
        with mock.patch("subprocess.run", return_value=disc_proc):
            res2 = wireless_adb.disconnect_device(adb_path="/usr/bin/adb")
        self.assertTrue(res2["ok"])

    def test_parse_wireless_devices_filters_out_usb_serials(self) -> None:
        sample = (
            "List of devices attached\n"
            "R5CT123456A            device usb:1-1 model:SM_S918B\n"
            "192.168.1.10:41234     device product:tokay model:Pixel_9\n"
            "[::1]:5555             offline\n"
        )
        parsed = wireless_adb.parse_wireless_devices(sample)
        self.assertEqual(
            parsed,
            [
                {"endpoint": "192.168.1.10:41234", "state": "device"},
                {"endpoint": "[::1]:5555", "state": "offline"},
            ],
        )


if __name__ == "__main__":
    unittest.main()
