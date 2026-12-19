import unittest

from fuxwifi.wps.pixie import PixieData, parse_pixiewps_output
from fuxwifi.wps.supplicant import SupplicantDebugParser


def hexline(value: str) -> str:
    return " ".join(value[i : i + 2] for i in range(0, len(value), 2))


class SupplicantParserTest(unittest.TestCase):
    def test_message_progression_and_nack(self):
        parser = SupplicantDebugParser()
        self.assertEqual(parser.feed("WPS: Building Message M1"), "Sending WPS M1")
        self.assertEqual(parser.feed("WPS: Received WPS Message M2"), "Received WPS M2")
        self.assertEqual(parser.state.last_message, 2)
        self.assertEqual(parser.state.received_messages, [2])
        self.assertFalse(parser.state.first_half_valid)
        parser.feed("WPS: Received M6")
        self.assertTrue(parser.state.first_half_valid)
        self.assertEqual(parser.feed("WPS: Received WSC_NACK"), "WSC_NACK")
        self.assertEqual(parser.state.status, "WSC_NACK")
        self.assertTrue(parser.state.terminal)
        self.assertFalse(parser.state.success)

    def test_lock_and_fail_detection(self):
        parser = SupplicantDebugParser()
        parser.feed("WPS: WPS-FAIL msg=4 config_error=15 reason=2")
        self.assertEqual(parser.state.status, "WPS_FAIL")
        self.assertIn("WPS failed", parser.state.detail)
        self.assertFalse(parser.state.lock_detected)

        locked = SupplicantDebugParser()
        locked.feed("WPS: AP setup locked")
        self.assertTrue(locked.state.lock_detected)
        self.assertEqual(locked.state.status, "WPS_FAIL")

    def test_bssid_and_essid(self):
        parser = SupplicantDebugParser()
        parser.feed("Trying to associate with aa:bb:cc:dd:ee:ff (SSID='Lab Net' freq=2437 MHz)")
        self.assertEqual(parser.state.bssid, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(parser.state.essid, "Lab Net")

    def test_pixie_hexdump_fields(self):
        parser = SupplicantDebugParser()
        values = {
            "Enrollee Nonce": "11" * 16,
            "DH own Public Key": "22" * 192,
            "DH peer Public Key": "33" * 192,
            "AuthKey": "44" * 32,
            "E-Hash1": "55" * 32,
            "E-Hash2": "66" * 32,
        }
        for label, value in values.items():
            parser.feed(f"WPS: {label} - hexdump(len={len(value) // 2}): {hexline(value)}")
        data = parser.state.pixie
        self.assertTrue(data.complete())
        self.assertEqual(data.pke, "33" * 192)
        self.assertEqual(data.pkr, "22" * 192)
        self.assertEqual(data.e_hash1, "55" * 32)
        self.assertEqual(data.e_hash2, "66" * 32)
        self.assertEqual(data.authkey, "44" * 32)
        self.assertEqual(data.e_nonce, "11" * 16)
        self.assertEqual(data.missing(), [])

    def test_multiline_hexdump_continuation(self):
        parser = SupplicantDebugParser()
        pke = "AB" * 192
        parser.feed(f"WPS: DH peer Public Key - hexdump(len=192): {hexline(pke[:200])}")
        self.assertEqual(parser.state.pixie.pke, "")
        parser.feed(hexline(pke[200:]))
        self.assertEqual(parser.state.pixie.pke, pke)

    def test_network_key_decoded_to_passphrase(self):
        parser = SupplicantDebugParser()
        phrase = "correct horse battery staple"
        encoded = phrase.encode("utf-8").hex()
        parser.feed(f"WPS: Network Key - hexdump(len={len(phrase)}): {hexline(encoded)}")
        self.assertEqual(parser.state.status, "GOT_PSK")
        self.assertEqual(parser.state.psk, phrase)
        self.assertTrue(parser.state.success)

    def test_ssid_hexdump(self):
        parser = SupplicantDebugParser()
        parser.feed("WPS: SSID - hexdump(len=7): 4c 61 62 20 4e 65 74")
        self.assertEqual(parser.state.essid, "Lab Net")


class PixieTest(unittest.TestCase):
    def sample_data(self) -> PixieData:
        return PixieData(
            pke="11" * 192,
            pkr="22" * 192,
            e_hash1="33" * 32,
            e_hash2="44" * 32,
            authkey="55" * 32,
            e_nonce="66" * 16,
        )

    def test_command_contains_all_fields(self):
        data = self.sample_data()
        command = data.command("pixiewps", force=True)
        self.assertEqual(command[0], "pixiewps")
        joined = " ".join(command)
        for flag in ("--pke", "--pkr", "--e-hash1", "--e-hash2", "--authkey", "--e-nonce", "--force"):
            self.assertIn(flag, joined)

    def test_command_rejects_missing_data(self):
        with self.assertRaises(ValueError):
            PixieData().command("pixiewps")

    def test_parse_pixiewps_output(self):
        output = "\x1b[32m[+] WPS pin: '12345670'\x1b[0m\n[+] WPS PSK: 'secretpass'\n"
        result = parse_pixiewps_output(output)
        self.assertEqual(result.pin, "12345670")
        self.assertEqual(result.psk, "secretpass")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.error, "")

    def test_parse_pixiewps_empty_pin_and_failure(self):
        empty = parse_pixiewps_output("[+] WPS pin: ''\n")
        self.assertEqual(empty.pin, "")
        failed = parse_pixiewps_output("[-] WPS pin not found\n")
        failed.returncode = 1
        self.assertIsNone(failed.pin)
        self.assertFalse(failed.ok)
        self.assertTrue(failed.error)


if __name__ == "__main__":
    unittest.main()
