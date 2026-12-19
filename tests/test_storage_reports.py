import json
import os
import tempfile
import unittest
from pathlib import Path

from fuxwifi.models import CrackResult, Network, SessionState
from fuxwifi.reports import FORMATS, render_report, write_report
from fuxwifi.storage import Database

BSSID = "AA:BB:CC:DD:EE:FF"


class StorageReportsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "fuxwifi.db")

    def tearDown(self):
        self.temp.cleanup()

    def test_save_and_get_targets_and_results(self):
        net = Network(
            bssid=BSSID,
            ssid="Lab <Net>",
            signal_dbm=-50,
            frequency_mhz=2437,
            channel=6,
            band="2.4GHz",
            wps=True,
            wps_locked=False,
            auth="PSK",
            vendor="Acme",
        )
        saved = self.db.save_scan([net])
        self.assertEqual(saved, 1)
        targets = self.db.get_targets()
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["ssid"], "Lab <Net>")
        self.assertEqual(self.db.get_target_network(BSSID).bssid, BSSID)

        result = CrackResult(
            bssid=BSSID,
            ssid="Lab <Net>",
            pin="12345670",
            psk="secret123",
            method="pixie",
            created_at="2026-01-01T00:00:00Z",
            verified=True,
        )
        self.db.save_result(result)
        stored = self.db.get_results(BSSID)
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0].psk, "secret123")
        self.assertTrue(stored[0].verified)

    def test_sessions_roundtrip_and_delete(self):
        session = SessionState(
            kind="bruteforce",
            bssid=BSSID,
            interface="wlan0",
            status="active",
            attempts=42,
            state={"phase": "second", "first_half": "1234", "next_second": 7},
        )
        saved = self.db.save_session(session)
        self.assertIsNotNone(saved.id)
        loaded = self.db.get_session("bruteforce", BSSID)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.attempts, 42)
        self.assertEqual(loaded.state["first_half"], "1234")
        self.assertEqual(len(self.db.list_sessions()), 1)

        saved.attempts = 43
        saved.state["next_second"] = 8
        self.db.save_session(saved)
        self.assertEqual(self.db.get_session("bruteforce", BSSID).attempts, 43)
        self.assertEqual(len(self.db.list_sessions()), 1)

        self.db.set_session_status("bruteforce", BSSID, "done")
        self.assertEqual(self.db.get_session("bruteforce", BSSID).status, "done")
        self.assertTrue(self.db.delete_session("bruteforce", BSSID))
        self.assertIsNone(self.db.get_session("bruteforce", BSSID))

    def test_events_and_snapshot(self):
        self.db.record_event("info", "scan started", BSSID)
        events = self.db.list_events(bssid=BSSID)
        self.assertEqual(events[0]["message"], "scan started")
        snapshot = self.db.snapshot()
        self.assertIn("targets", snapshot)
        self.assertIn("results", snapshot)
        self.assertIn("sessions", snapshot)

    def test_reports_all_formats_escape_html(self):
        self.db.save_scan(
            [Network(bssid=BSSID, ssid="<script>alert(1)</script>", signal_dbm=-55, wps=True)]
        )
        self.db.save_result(
            CrackResult(
                bssid=BSSID,
                ssid="<script>alert(1)</script>",
                pin="12345670",
                psk="p&ss",
                method="pixie",
                created_at="2026-01-01T00:00:00Z",
                verified=True,
            )
        )
        snapshot = self.db.snapshot()
        for fmt in FORMATS:
            text = render_report(snapshot, fmt)
            self.assertTrue(text, fmt)
            if fmt == "json":
                parsed = json.loads(text)
                self.assertEqual(parsed["results"][0]["bssid"], BSSID)
        html = render_report(snapshot, "html")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        with self.assertRaises(ValueError):
            render_report(snapshot, "nope")

    def test_write_report_creates_private_file(self):
        out = self.root / "reports" / "report.html"
        path = write_report(self.db, fmt="html", output=out)
        self.assertEqual(path, out)
        self.assertTrue(out.is_file())
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        path2 = write_report(self.db, fmt="json", reports_dir=self.root / "reports")
        self.assertTrue(path2.is_file())
        self.assertEqual(json.loads(path2.read_text())["schema_version"], 2)


if __name__ == "__main__":
    unittest.main()
