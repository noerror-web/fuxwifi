import io
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fuxwifi.config import Paths, RuntimeConfig
from fuxwifi.console import Console
from fuxwifi.environment import AndroidInfo, InterfaceInfo
from fuxwifi.models import Network
from fuxwifi.storage import Database
from fuxwifi.wps import pins
from fuxwifi.wps.engine import FuxEngine
from fuxwifi.wps.pixie import PixieData, PixieResult
from fuxwifi.wps.supplicant import WpsState

BSSID = "AA:BB:CC:DD:EE:FF"


class FakeRunner:
    def __init__(self):
        self.commands = []

    def which(self, name):
        return f"/usr/bin/{name}"

    def run(self, argv, timeout=None, **kwargs):
        self.commands.append(list(argv))
        return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="", text="", timed_out=False)

    def run_root(self, argv, timeout=None, **kwargs):
        return self.run(argv, timeout=timeout)


class FakeSupplicant:
    def __init__(self, states):
        self.states = list(states)
        self.pins = []
        self.timeouts = []

    def exchange_pin(self, bssid, pin, timeout=None, on_event=None):
        self.pins.append(pin)
        self.timeouts.append(timeout)
        if self.states:
            state = self.states.pop(0)
        else:
            state = WpsState(status="WSC_NACK", last_message=5)
        if on_event:
            on_event(f"try {pin}")
        return state


def complete_pixie() -> PixieData:
    return PixieData(
        pke="11" * 192,
        pkr="22" * 192,
        e_hash1="33" * 32,
        e_hash2="44" * 32,
        authkey="55" * 32,
        e_nonce="66" * 16,
    )


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        home = root / "home"
        paths = Paths(
            home=home,
            db=home / "fuxwifi.db",
            sessions=home / "sessions",
            reports=home / "reports",
            logs=home / "logs",
            cache=home / "cache",
        ).ensure()
        self.db = Database(paths.db)
        self.console = Console(color=False, stream=io.StringIO(), error_stream=io.StringIO())
        self.config = RuntimeConfig(
            paths=paths,
            timeout=0.05,
            m57_timeout=0.02,
            lock_delay=0.0,
            fail_wait=0.0,
            delay=0.0,
            auto_timeout=0.05,
            auto_pin_timeout=0.05,
            wifi_toggle=False,
            handle_rfkill=False,
        )
        self.runner = FakeRunner()
        self.engine = FuxEngine(
            self.runner,
            self.db,
            self.config,
            self.console,
            android=AndroidInfo(is_android=False),
        )

    def tearDown(self):
        self.temp.cleanup()

    @contextmanager
    def fake_device(self, supplicant):
        iface = InterfaceInfo(name="wlan0", mac="02:00:00:00:00:01")
        prepared = SimpleNamespace(interface=iface, root=SimpleNamespace(available=True))
        with patch.object(self.engine, "resolve_interface", return_value=iface), patch.object(
            self.engine, "prepared_device", return_value=self._cm(prepared)
        ), patch.object(self.engine, "open_supplicant", return_value=self._cm(supplicant)):
            yield

    @contextmanager
    def _cm(self, value):
        yield value

    def test_bruteforce_first_half_then_second_half_success(self):
        first = "0001"
        expected_pin = pins.second_half_pin(first, 0)
        supplicant = FakeSupplicant(
            [
                WpsState(status="WSC_NACK", last_message=5),
                WpsState(status="WSC_NACK", last_message=6),
                WpsState(status="GOT_PSK", psk="labpass", essid="Lab", last_message=8),
            ]
        )
        with self.fake_device(supplicant):
            outcome = self.engine.bruteforce(
                BSSID,
                start_first=0,
                start_second=0,
                timeout=0.05,
                probe_timeout=0.02,
            )
        self.assertTrue(outcome.success)
        self.assertEqual(outcome.pin, expected_pin)
        self.assertEqual(outcome.psk, "labpass")
        self.assertEqual(supplicant.pins[0], "00000000")
        self.assertEqual(supplicant.pins[1], "00010000")
        self.assertEqual(supplicant.pins[2], expected_pin)
        results = self.db.get_results(BSSID)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].psk, "labpass")
        self.assertEqual(results[0].method, "bruteforce")
        session = self.db.get_session("bruteforce", BSSID)
        self.assertEqual(session.status, "done")

    def test_bruteforce_stops_and_resumes_from_checkpoint(self):
        supplicant = FakeSupplicant([])
        with self.fake_device(supplicant):
            outcome = self.engine.bruteforce(
                BSSID,
                start_first=0,
                max_attempts=2,
                timeout=0.05,
                probe_timeout=0.02,
            )
        self.assertEqual(outcome.status, "STOPPED")
        self.assertEqual(supplicant.pins, ["00000000", "00010000"])
        session = self.db.get_session("bruteforce", BSSID)
        self.assertIsNotNone(session)
        self.assertEqual(session.state["phase"], "first")
        self.assertEqual(session.state["next_first"], 2)

        resumed = FakeSupplicant([])
        with self.fake_device(resumed):
            outcome2 = self.engine.bruteforce(
                BSSID,
                max_attempts=1,
                timeout=0.05,
                probe_timeout=0.02,
            )
        self.assertEqual(outcome2.status, "STOPPED")
        self.assertEqual(resumed.pins, ["00020000"])
        session2 = self.db.get_session("bruteforce", BSSID)
        self.assertEqual(session2.state["next_first"], 3)

    def test_bruteforce_fresh_discards_saved_session(self):
        supplicant = FakeSupplicant([])
        with self.fake_device(supplicant):
            self.engine.bruteforce(BSSID, max_attempts=1, timeout=0.05, probe_timeout=0.02)
        fresh = FakeSupplicant([])
        with self.fake_device(fresh):
            self.engine.bruteforce(
                BSSID, max_attempts=1, fresh=True, timeout=0.05, probe_timeout=0.02
            )
        self.assertEqual(fresh.pins, ["00000000"])

    def test_bruteforce_single_full_pin(self):
        full = pins.complete_pin("1234567")
        supplicant = FakeSupplicant(
            [WpsState(status="GOT_PSK", psk="singlepass", essid="One", last_message=8)]
        )
        with self.fake_device(supplicant):
            outcome = self.engine.bruteforce(
                BSSID, full_pin=full, timeout=0.05, probe_timeout=0.02
            )
        self.assertTrue(outcome.success)
        self.assertEqual(supplicant.pins, [full])
        self.assertEqual(outcome.psk, "singlepass")

    def test_pixie_solver_recovery_and_verification(self):
        recovered = pins.complete_pin("7654321")
        supplicant = FakeSupplicant(
            [
                WpsState(status="WSC_NACK", last_message=5, pixie=complete_pixie()),
                WpsState(status="GOT_PSK", psk="pixiepass", essid="PixieLab", last_message=8),
            ]
        )
        with self.fake_device(supplicant), patch.object(
            self.engine,
            "_run_pixie_solver",
            return_value=PixieResult(pin=recovered, psk="", returncode=0),
        ) as solver:
            outcome = self.engine.pixie(BSSID, initial_pin="12345670", timeout=0.05)
        self.assertTrue(solver.called)
        self.assertTrue(outcome.success)
        self.assertEqual(outcome.pin, recovered)
        self.assertEqual(outcome.psk, "pixiepass")
        self.assertEqual(supplicant.pins[-1], recovered)
        results = self.db.get_results(BSSID)
        self.assertEqual(results[0].method, "pixiewps")
        self.assertEqual(results[0].pin, recovered)

    def test_pixie_failed_verification_saves_pending_session(self):
        recovered = pins.complete_pin("1111111")
        supplicant = FakeSupplicant(
            [
                WpsState(status="WSC_NACK", last_message=5, pixie=complete_pixie()),
                WpsState(status="WSC_NACK", last_message=5),
            ]
        )
        with self.fake_device(supplicant), patch.object(
            self.engine,
            "_run_pixie_solver",
            return_value=PixieResult(pin=recovered, psk="", returncode=0),
        ):
            outcome = self.engine.pixie(BSSID, initial_pin="12345670", timeout=0.05)
        self.assertFalse(outcome.success)
        self.assertIn("verification failed", outcome.message)
        session = self.db.get_session("pixie", BSSID)
        self.assertIsNotNone(session)
        self.assertEqual(session.state["pin"], recovered)

    def test_auto_dry_run_lists_eligible_targets_without_radio(self):
        net = Network(
            bssid=BSSID,
            ssid="AutoLab",
            signal_dbm=-45,
            frequency_mhz=2437,
            channel=6,
            band="2.4GHz",
            wps=True,
            wps_locked=False,
        )
        with patch.object(
            self.engine, "resolve_interface", return_value=InterfaceInfo(name="wlan0")
        ), patch.object(self.engine, "scan", return_value=[net]):
            outcomes = self.engine.auto(dry_run=True)
        self.assertEqual(outcomes, [])
        output = self.console.stream.getvalue()
        self.assertIn("Auto audit plan", output)
        self.assertIn(BSSID, output)


if __name__ == "__main__":
    unittest.main()
