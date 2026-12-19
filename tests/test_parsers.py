import unittest

from fuxwifi.environment import (
    AndroidInfo,
    detect_chipset,
    frequency_to_channel,
    parse_getprop,
    parse_iw_dev,
    parse_iw_scan,
    parse_lock_value,
    parse_rfkill,
    select_interface,
)

IW_DEV = """phy#0
\tInterface wlan0
\t\tifindex 12
\t\twdev 0x1
\t\taddr 02:11:22:33:44:55
\t\ttype managed
\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz
phy#1
\tInterface p2p-dev-wlan0
\t\taddr 02:11:22:33:44:66
\t\ttype P2P-device
"""

IW_SCAN = r"""BSS 00:1a:2b:3c:4d:5e(on wlan0) -- associated
        last seen: 1234.567s [boottime]
        TSF: 1234 usec
        freq: 2437
        signal: -52.00 dBm
        capability: ESS Privacy ShortPreamble ShortSlotTime (0x0431)
        SSID: Test\x20Network
        RSN: * Version: 1
               Group cipher: CCMP
               Pairwise ciphers: CCMP
               Authentication suites: PSK
        WPS: * Version: 1.0
              Wi-Fi Protected Setup State: 2 (Configured)
              Manufacturer: Acme
              Model: Router 100
              Config methods: Label, Physical Push Button
              AP setup locked: 0x01
BSS 66:77:88:99:aa:bb(on wlan0)
        freq: 5180
        signal: -71.00 dBm
        capability: ESS Privacy (0x0411)
        SSID:
        RSN: * Version: 1
               Authentication suites: SAE
        WPS: * Version: 1.0
              Config methods: 0x0080
              AP setup locked: 0
"""


class EnvironmentParsersTest(unittest.TestCase):
    def test_parse_iw_dev(self):
        interfaces = parse_iw_dev(IW_DEV)
        self.assertEqual([i.name for i in interfaces], ["wlan0", "p2p-dev-wlan0"])
        self.assertEqual(interfaces[0].mac, "02:11:22:33:44:55")
        self.assertEqual(interfaces[0].type, "managed")
        self.assertTrue(interfaces[0].is_wireless)
        self.assertFalse(interfaces[1].is_wireless)

    def test_select_interface(self):
        interfaces = parse_iw_dev(IW_DEV)
        self.assertEqual(select_interface(interfaces).name, "wlan0")
        self.assertEqual(select_interface(interfaces, "wlan0").name, "wlan0")
        with self.assertRaises(ValueError):
            select_interface(interfaces, "wlan9")
        self.assertIsNone(select_interface([]))

    def test_parse_iw_scan(self):
        networks = parse_iw_scan(IW_SCAN)
        self.assertEqual(len(networks), 2)
        first = networks[0]
        self.assertEqual(first.bssid, "00:1A:2B:3C:4D:5E")
        self.assertEqual(first.ssid, "Test Network")
        self.assertEqual(first.signal_dbm, -52)
        self.assertEqual(first.channel, 6)
        self.assertEqual(first.band, "2.4GHz")
        self.assertEqual(first.auth, "PSK")
        self.assertEqual(first.cipher, "CCMP")
        self.assertTrue(first.wps)
        self.assertTrue(first.pbc)
        self.assertTrue(first.wps_locked)
        self.assertEqual(first.manufacturer, "Acme")
        self.assertEqual(first.model_name, "Router 100")
        second = networks[1]
        self.assertEqual(second.bssid, "66:77:88:99:AA:BB")
        self.assertEqual(second.ssid, "")
        self.assertEqual(second.channel, 36)
        self.assertEqual(second.band, "5GHz")
        self.assertTrue(second.wps)
        self.assertTrue(second.pbc)
        self.assertFalse(second.wps_locked)
        self.assertEqual(second.auth, "SAE")

    def test_frequency_and_helpers(self):
        self.assertEqual(frequency_to_channel(2437), (6, "2.4GHz"))
        self.assertEqual(frequency_to_channel(5180), (36, "5GHz"))
        self.assertEqual(frequency_to_channel(5745), (149, "5GHz"))
        self.assertTrue(parse_lock_value("0x01"))
        self.assertFalse(parse_lock_value("0"))
        self.assertTrue(parse_lock_value("1"))

    def test_parse_rfkill(self):
        self.assertEqual(parse_rfkill("Soft blocked: yes\nHard blocked: no\n"), {"soft": 1, "hard": 0})
        self.assertEqual(parse_rfkill("Soft blocked: no\nHard blocked: yes\n"), {"soft": 0, "hard": 1})
        self.assertEqual(parse_rfkill(""), {"soft": 0, "hard": 0})

    def test_parse_getprop(self):
        props = parse_getprop("[ro.build.version.sdk]: [34]\n[ro.product.model]: [Pixel 8]\n")
        self.assertEqual(props["ro.build.version.sdk"], "34")
        self.assertEqual(props["ro.product.model"], "Pixel 8")

    def test_detect_chipset(self):
        cases = [
            ({"soc_manufacturer": "Qualcomm", "board_platform": "kalama"}, "qualcomm"),
            ({"soc_model": "Google Tensor G3"}, "google"),
            ({"board_platform": "exynos2100"}, "samsung"),
            ({"soc_manufacturer": "MediaTek", "soc_model": "MT6989"}, "mediatek"),
            ({"hardware": "ums512"}, "unisoc"),
            ({"board_platform": "kirin9000"}, "hisilicon"),
        ]
        for kwargs, vendor in cases:
            info = AndroidInfo(is_android=True, sdk=34, release="14", **kwargs)
            self.assertEqual(detect_chipset(info).vendor, vendor, kwargs)
        unknown = detect_chipset(AndroidInfo(is_android=True, sdk=34))
        self.assertEqual(unknown.vendor, "unknown")

    def test_android_info_labels(self):
        info = AndroidInfo(
            is_android=True, manufacturer="Google", model="Pixel 8", sdk=34, release="14"
        )
        self.assertEqual(info.api_label, "Android 14 (API 34)")
        self.assertEqual(info.device_label, "Google Pixel 8")


if __name__ == "__main__":
    unittest.main()
