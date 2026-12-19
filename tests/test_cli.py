import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fuxwifi import cli


class CliTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name) / "home"
        self.env = patch.dict(os.environ, {"FUXWIFI_HOME": str(self.home)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_version_and_help(self):
        code, out, _err = self.run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("fuxwifi 2.0.0", out)
        code, out, _err = self.run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("FuxWiFi 2", out)
        code, out, _err = self.run_cli(["help"])
        self.assertEqual(code, 0)
        self.assertIn("COMMAND", out)
        code, out, _err = self.run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("usage: fuxwifi", out)

    def test_doctor_json_reports_checks(self):
        code, out, _err = self.run_cli(["doctor", "--json"])
        self.assertIn(code, (0, 1))
        data = json.loads(out)
        self.assertEqual(data["version"], "2.0.0")
        self.assertIn("checks", data)
        self.assertIn("tools", data)
        self.assertIn("root", data["checks"])
        self.assertIsInstance(data["recommendations"], list)

    def test_sessions_results_and_report_roundtrip(self):
        code, out, _err = self.run_cli(["sessions", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [])
        code, out, _err = self.run_cli(["results", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [])

        report = self.home / "report.html"
        code, out, _err = self.run_cli(
            ["report", "--format", "html", "--no-colors", "--output", str(report)]
        )
        self.assertEqual(code, 0)
        self.assertTrue(report.is_file())
        self.assertIn("FuxWiFi", report.read_text())

    def test_sessions_show_requires_valid_bssid(self):
        code, _out, err = self.run_cli(["sessions", "show", "not-a-bssid"])
        self.assertEqual(code, 1)
        self.assertIn("Invalid BSSID", err)

    def test_legacy_algorithm_listing(self):
        code, out, _err = self.run_cli(["--pixie-list", "--no-colors"])
        self.assertEqual(code, 0)
        self.assertIn("pin24", out)
        code, out, _err = self.run_cli(["--list-all-models", "--no-colors"])
        self.assertEqual(code, 0)
        self.assertIn("Supported chipsets", out)

    def test_legacy_flags_map_to_subcommands(self):
        real_main = cli.main
        with patch("fuxwifi.cli.main", return_value=0) as nested:
            code = real_main(["-b", "AA:BB:CC:DD:EE:FF", "-K", "--no-colors"])
        self.assertEqual(code, 0)
        called = nested.call_args.args[0]
        self.assertEqual(called[:3], ["pixie", "--bssid", "AA:BB:CC:DD:EE:FF"])
        self.assertIn("--no-colors", called)

        with patch("fuxwifi.cli.main", return_value=0) as nested:
            code = real_main(["-b", "AA:BB:CC:DD:EE:FF", "-B", "-p", "1234"])
        self.assertEqual(code, 0)
        called = nested.call_args.args[0]
        self.assertEqual(
            called[:5], ["bruteforce", "--bssid", "AA:BB:CC:DD:EE:FF", "--first-half", "1234"]
        )

        with patch("fuxwifi.cli.main", return_value=0) as nested:
            code = real_main(["--list-sessions"])
        self.assertEqual(code, 0)
        self.assertEqual(nested.call_args.args[0][:2], ["sessions", "list"])

    def test_invalid_pin_returns_error(self):
        code, _out, err = self.run_cli(["pixie", "--bssid", "AA:BB:CC:DD:EE:FF", "--pin", "12"])
        self.assertEqual(code, 1)
        self.assertIn("WPS PIN", err)


if __name__ == "__main__":
    unittest.main()
