import unittest

from fuxwifi.wps import pins
from fuxwifi.wps.routes import PIN_OUI_HINTS

BSSID = "00:1A:2B:3C:4D:5E"


class PinsTest(unittest.TestCase):
    def test_checksum_and_complete_pin(self):
        self.assertEqual(pins.checksum("1234567"), 0)
        self.assertEqual(pins.checksum(1234567), 0)
        self.assertEqual(pins.complete_pin(1234567), "12345670")
        for body in ("0000000", "1234567", "9999999", "0123456", "7654321"):
            full = pins.complete_pin(body)
            self.assertEqual(len(full), 8)
            self.assertEqual(str(pins.checksum(full[:7])), full[7])
            self.assertTrue(pins.validate_full_pin(full))

    def test_parse_pin_variants(self):
        self.assertEqual(pins.parse_pin(""), "")
        self.assertEqual(pins.parse_pin("1234"), "1234")
        self.assertEqual(pins.parse_pin("1234567"), pins.complete_pin("1234567"))
        full = pins.complete_pin("7654321")
        self.assertEqual(pins.parse_pin(full), full)
        with self.assertRaises(ValueError):
            pins.parse_pin("1234567x")
        with self.assertRaises(ValueError):
            pins.parse_pin("123")
        bad = full[:7] + str((int(full[7]) + 1) % 10)
        with self.assertRaises(ValueError):
            pins.parse_pin(bad)

    def test_parse_first_half(self):
        self.assertEqual(pins.parse_first_half("0123"), "0123")
        with self.assertRaises(ValueError):
            pins.parse_first_half("12345")
        with self.assertRaises(ValueError):
            pins.parse_first_half("abcd")

    def test_generate_all_algorithms(self):
        for algorithm in pins.ALGORITHM_IDS:
            pin = pins.generate_pin(algorithm, BSSID)
            if algorithm == "pinEmpty":
                self.assertEqual(pin, "")
                continue
            self.assertEqual(len(pin), 8, algorithm)
            self.assertTrue(pins.validate_full_pin(pin), (algorithm, pin))
            self.assertEqual(pins.generate_pin(algorithm, BSSID), pin)
        with self.assertRaises(ValueError):
            pins.generate_pin("does-not-exist", BSSID)

    def test_all_candidates_unique_and_valid(self):
        candidates = pins.all_candidates(BSSID)
        self.assertTrue(candidates)
        seen = set()
        for candidate in candidates:
            self.assertNotIn(candidate.pin, seen)
            seen.add(candidate.pin)
            if candidate.pin:
                self.assertTrue(pins.validate_full_pin(candidate.pin), (candidate.name, candidate.pin))

    def test_bruteforce_helpers(self):
        self.assertEqual(pins.first_half_probe("1234"), "12340000")
        for first in ("0000", "1234", "9999"):
            for number in (0, 1, 42, 999):
                pin = pins.second_half_pin(first, number)
                self.assertEqual(len(pin), 8)
                self.assertTrue(pin.startswith(first + f"{number:03d}"))
                self.assertTrue(pins.validate_full_pin(pin))
        with self.assertRaises(ValueError):
            pins.second_half_pin("1234", 1000)

    def test_oui_hints_are_known_algorithms(self):
        for algorithm in PIN_OUI_HINTS:
            self.assertIn(algorithm, pins.ALGORITHM_IDS)
        hint_bssid = "04:BF:6D:12:34:56"
        suggested = pins.suggested_candidates(hint_bssid)
        self.assertTrue(suggested)
        self.assertTrue(any(c.pin for c in suggested))


if __name__ == "__main__":
    unittest.main()
