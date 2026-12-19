from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import Network

# Vendor prefixes are used only as heuristics. The WPS Information Element
# (manufacturer/model) always takes priority when it is available in a scan.
OUI_VENDORS: dict[str, str] = {
    "50C7BF": "TP-Link",
    "54A703": "TP-Link",
    "74DA88": "TP-Link",
    "98DAC4": "TP-Link",
    "A42BB0": "TP-Link",
    "C46E1F": "TP-Link",
    "EC086B": "TP-Link",
    "F4F26D": "TP-Link",
    "14CC20": "TP-Link",
    "3C46D8": "TP-Link",
    "6466B3": "TP-Link",
    "14D64D": "D-Link",
    "1C7EE5": "D-Link",
    "28107B": "D-Link",
    "84C9B2": "D-Link",
    "A0AB1B": "D-Link",
    "B8A386": "D-Link",
    "C0A0BB": "D-Link",
    "CCB255": "D-Link",
    "FC7516": "D-Link",
    "00265A": "D-Link",
    "340804": "D-Link",
    "1CBDB9": "D-Link",
    "5CD998": "D-Link",
    "9094E4": "D-Link",
    "D8EB97": "D-Link",
    "204E7F": "Netgear",
    "4C60DE": "Netgear",
    "A00460": "Netgear",
    "C40415": "Netgear",
    "E046EE": "Netgear",
    "9CD36D": "Netgear",
    "B0B98A": "Netgear",
    "28C68E": "Netgear",
    "2C3033": "Netgear",
    "9C3DCF": "Netgear",
    "F87394": "Netgear",
    "E091F5": "Netgear",
    "2C56DC": "ASUS",
    "30A2C2": "ASUS",
    "50D4F7": "ASUS",
    "74D02B": "ASUS",
    "AC220B": "ASUS",
    "D850E6": "ASUS",
    "F832E4": "ASUS",
    "1C872C": "ASUS",
    "04D4C4": "ASUS",
    "38D547": "ASUS",
    "708BCD": "ASUS",
    "B06EBF": "ASUS",
    "E03F49": "ASUS",
    "00664B": "Huawei",
    "087A4C": "Huawei",
    "14B968": "Huawei",
    "2008ED": "Huawei",
    "2469A5": "Huawei",
    "346BD3": "Huawei",
    "786A89": "Huawei",
    "88E3AB": "Huawei",
    "9CC172": "Huawei",
    "ACE215": "Huawei",
    "D07AB5": "Huawei",
    "CCA223": "Huawei",
    "E8CD2D": "Huawei",
    "F80113": "Huawei",
    "F83DFF": "Huawei",
    "4C09B4": "ZTE",
    "4CAC0A": "ZTE",
    "84742A": "ZTE",
    "9CD24B": "ZTE",
    "B075D5": "ZTE",
    "C864C7": "ZTE",
    "DC028E": "ZTE",
    "FCC897": "ZTE",
    "7826A6": "ZTE",
    "AC6462": "ZTE",
    "C87B5B": "ZTE",
    "E0C3F3": "ZTE",
    "001349": "Zyxel",
    "5CF4AB": "Zyxel",
    "B0B2DC": "Zyxel",
    "404A03": "Zyxel",
    "C86C87": "Zyxel",
    "CC5D4E": "Zyxel",
    "4CEDDE": "Zyxel",
    "801F02": "Edimax",
    "00E04C": "Realtek",
    "74DA38": "Edimax",
    "80D21D": "Edimax",
    "748F3C": "Edimax",
    "286C07": "Xiaomi",
    "34CE00": "Xiaomi",
    "4C49E3": "Xiaomi",
    "64B473": "Xiaomi",
    "743AF4": "Xiaomi",
    "8CBEBE": "Xiaomi",
    "9C99A0": "Xiaomi",
    "A4DA22": "Xiaomi",
    "F0B429": "Xiaomi",
    "F8A45F": "Xiaomi",
    "50EC50": "Xiaomi",
    "78D9E9": "Xiaomi",
    "0014D1": "TRENDnet",
    "000C42": "Realtek",
    "000EE8": "Realtek",
    "007263": "Realtek",
    "E4BEED": "Realtek",
    "08C6B3": "Realtek",
    "001AA9": "Broadcom",
    "14144B": "Broadcom",
    "EC6264": "Broadcom",
    "BCF685": "Broadcom",
    "C8BE19": "Broadcom",
    "C8D3A3": "Broadcom",
    "988B5D": "Broadcom",
    "ACF1DF": "Broadcom",
    "7C034C": "Broadcom",
    "000726": "Ralink/MediaTek",
    "000B2B": "Ralink/MediaTek",
    "000EF4": "Ralink/MediaTek",
    "001333": "Ralink/MediaTek",
    "00177C": "Ralink/MediaTek",
    "001AEF": "Ralink/MediaTek",
    "00E04B": "Ralink/MediaTek",
    "081073": "Ralink/MediaTek",
    "081077": "Ralink/MediaTek",
    "2CAB25": "Ralink/MediaTek",
    "788C54": "Ralink/MediaTek",
    "803F5D": "Ralink/MediaTek",
    "94FBB2": "Ralink/MediaTek",
    "BC9680": "Ralink/MediaTek",
    "F43E61": "Ralink/MediaTek",
    "F46BEF": "Ralink/MediaTek",
    "FC8B97": "Ralink/MediaTek",
    "181E78": "Airocon",
    "40F201": "Airocon",
    "44E9DD": "Airocon",
    "D084B0": "Airocon",
    "84A423": "Airocon",
    "8C10D4": "Airocon",
    "88A6C6": "Airocon",
    "002624": "Thomson",
    "4432C8": "Thomson",
    "88F7C7": "Thomson",
    "CC03FA": "Thomson",
    "001A2B": "Cisco/Linksys",
    "00248C": "Cisco/Linksys",
    "002618": "Cisco/Linksys",
    "344DEB": "Cisco/Linksys",
    "7071BC": "Cisco/Linksys",
    "E06995": "Cisco/Linksys",
    "E0CB4E": "Cisco/Linksys",
    "7054F5": "Cisco/Linksys",
    "D4BF7F": "Upvel/Onlime",
    "F8C091": "Upvel/Onlime",
    "144D67": "Onlime",
    "784476": "Upvel",
    "5C353B": "CBN ONO",
    "DC537C": "CBN ONO",
}

# Prefix -> PIN algorithm hints. Longer prefixes are matched exactly at the
# start of the BSSID, so more specific entries can be placed before variants.
PIN_OUI_HINTS: dict[str, tuple[str, ...]] = {
    "pin24": (
        "04BF6D", "0E5D4E", "107BEF", "14A9E3", "28285D", "2A285D", "32B2DC",
        "381766", "404A03", "4E5D4E", "5067F0", "5CF4AB", "6A285D", "8E5D4E",
        "AA285D", "B0B2DC", "C86C87", "CC5D4E", "CE5D4E", "EA285D", "E243F6",
        "EC43F6", "EE43F6", "F2B2DC", "FCF528", "FEF528", "4C9EFF", "0014D1",
        "D8EB97", "1C7EE5", "84C9B2", "FC7516", "14D64D", "9094E4", "BCF685",
        "C4A81D", "00664B", "087A4C", "14B968", "2008ED", "346BD3", "4CEDDE",
        "786A89", "88E3AB", "D46E5C", "E8CD2D", "EC233D", "ECCB30", "F49FF3",
        "20CF30", "90E6BA", "E0CB4E", "F8C091", "001CDF", "002275", "08863B",
        "00B00C", "081075", "C83A35", "0022F7", "001F1F", "00265B", "68B6CF",
        "788DF7", "BC1401", "202BC1", "308730", "5C4CA9", "6416F0", "0026CE",
        "9897D1", "E04136", "00E020", "5CA39D", "D86CE9", "DC7144", "801F02",
        "E47CF9", "000CF6", "00A026", "A0F3C1", "647002", "B0487A", "F81A67",
        "F8D111", "34BA9A", "B4944E",
    ),
    "pin28": ("200BC7", "4846FB", "D46AA8", "F84ABF"),
    "pin32": (
        "000726", "D8FEE3", "FC8B97", "1062EB", "1C5F2B", "48EE0C", "802689",
        "908D78", "E8CC18", "2CAB25", "10BF48", "14DAE9", "3085A9", "50465D",
        "5404A6", "C86000", "F46D04", "801F02",
    ),
    "pinDLink": (
        "14D64D", "1C7EE5", "28107B", "84C9B2", "A0AB1B", "B8A386", "C0A0BB",
        "CCB255", "FC7516", "0014D1", "D8EB97",
    ),
    "pinDLink1": ("000B2B", "000EF4", "001333", "00177C", "00E04B", "081073", "081077", "F43E61", "F46BEF", "FC8B97"),
    "pinASUS": ("000C42", "000E8F", "0018F3", "001A92", "001BFC", "001D60", "001E8C", "001FC6", "002215", "002354", "00248C", "002618", "1C872C", "2C56DC", "30A2C2", "50D4F7", "74D02B", "AC220B", "D850E6", "F832E4"),
    "pinEmpty": ("E46F13", "EC2280", "58D56E", "1062EB", "1C5F2B", "802689", "A0AB1B", "74DADA", "9CD643", "68A0F6", "0C96BF", "20F3A3", "ACE215", "C8D15E", "000E8F", "D42122", "3C9872", "788102", "7894B4", "D460E3", "E06066", "004A77", "2C957F", "64136C", "74A78E", "88D274", "702E22", "74B57E", "789682", "7C3953", "8C68C8", "D476EA", "344DEA", "38D82F", "54BE53", "709F2D", "94A7B7", "981333", "CAA366", "D0608C"),
    "pinCisco": ("001A2B", "00248C", "002618", "344DEB", "7071BC", "E06995", "E0CB4E", "7054F5"),
    "pinBrcm1": ("ACF1DF", "BCF685", "C8D3A3", "988B5D", "001AA9", "14144B", "EC6264"),
    "pinBrcm2": ("14D64D", "1C7EE5", "28107B", "84C9B2", "B8A386", "BCF685", "C8BE19"),
    "pinBrcm3": ("14D64D", "1C7EE5", "28107B", "B8A386", "BCF685", "C8BE19", "7C034C"),
    "pinBrcm4": ("14D64D", "1C7EE5", "28107B", "84C9B2", "B8A386", "BCF685", "C8BE19", "C8D3A3", "CCB255", "FC7516", "204E7F", "4C17EB", "18622C", "7C03D8", "D86CE9"),
    "pinBrcm5": ("14D64D", "1C7EE5", "28107B", "84C9B2", "B8A386", "BCF685", "C8BE19", "C8D3A3", "CCB255", "FC7516", "204E7F", "4C17EB", "18622C", "7C03D8", "D86CE9"),
    "pinBrcm6": ("14D64D", "1C7EE5", "28107B", "84C9B2", "B8A386", "BCF685", "C8BE19", "C8D3A3", "CCB255", "FC7516", "204E7F", "4C17EB", "18622C", "7C03D8", "D86CE9"),
    "pinAirc1": ("181E78", "40F201", "44E9DD", "D084B0"),
    "pinAirc2": ("84A423", "8C10D4", "88A6C6"),
    "pinDSL2740R": ("00265A", "1CBDB9", "340804", "5CD998", "84C9B2", "FC7516"),
    "pinRealtek1": ("0014D1", "000C42", "000EE8"),
    "pinRealtek2": ("007263", "E4BEED"),
    "pinRealtek3": ("08C6B3",),
    "pinUpvel": ("784476", "D4BF7F0", "F8C091"),
    "pinUR814AC": ("D4BF7F60",),
    "pinUR825AC": ("D4BF7F5",),
    "pinOnlime": ("D4BF7F", "F8C091", "144D67", "784476", "0014D1"),
    "pinEdimax": ("801F02", "00E04C"),
    "pinThomson": ("002624", "4432C8", "88F7C7", "CC03FA"),
    "pinHG532x": ("00664B", "086361", "087A4C", "0C96BF", "14B968", "2008ED", "2469A5", "346BD3", "786A89", "88E3AB", "9CC172", "ACE215", "D07AB5", "CCA223", "E8CD2D", "F80113", "F83DFF"),
    "pinH108L": ("4C09B4", "4CAC0A", "84742A4", "9CD24B", "B075D5", "C864C7", "DC028E", "FCC897"),
    "pinONO": ("5C353B", "DC537C"),
}

PIXIE_FRIENDLY_VENDORS = {
    "ralink",
    "mediatek",
    "realtek",
    "broadcom",
    "zyxel",
    "d-link",
    "tenda",
    "edimax",
    "thomson",
    "upvel",
    "onlime",
    "tp-link",
    "asus",
    "netgear",
    "aircon",
    "airocon",
}

PIXIE_MODEL_HINTS = re.compile(
    r"(?i)\b(tl-wr|archer|dir-|dap-|wbr-|rt-n|rt-ac|hg532|dsl-|wavlink|"
    r"whr-|wzr-|wnr|ex2700|ex3700|ex3800|ex6110|ex6120|re200|re210|re300|"
    r"re305|wps[0-9]|wr[0-9]|tenda|totolink|wip|mwm|yl-|e5573|e5372)\b"
)


def _hex_bssid(bssid: str) -> str:
    return bssid.replace(":", "").replace("-", "").upper()


def vendor_for_bssid(bssid: str) -> str:
    raw = _hex_bssid(bssid)
    for length in (9, 7, 6):
        for prefix, vendor in OUI_VENDORS.items():
            if len(prefix) == length and raw.startswith(prefix):
                return vendor
    return ""


def detect_model(device_name: str, model: str, manufacturer: str, vendor: str = "") -> str:
    parts = [part.strip() for part in (model, device_name) if part and part.strip()]
    if parts:
        return " ".join(dict.fromkeys(parts))
    return manufacturer or vendor or "Unknown model"


def pixie_score(net: "Network") -> tuple[int, str]:
    """Heuristic 0-100 Pixie Dust likelihood, never a guarantee."""
    if not net.wps:
        return 0, "WPS not advertised"
    score = 30
    reasons = ["WPS advertised"]
    if net.wps_locked is True:
        score -= 60
        reasons.append("AP setup locked in WPS IE")
    vendor = (net.vendor or net.manufacturer or vendor_for_bssid(net.bssid)).lower()
    if any(name in vendor for name in PIXIE_FRIENDLY_VENDORS):
        score += 25
        reasons.append(f"common Pixie target vendor ({net.vendor or net.manufacturer})")
    if net.model_name and PIXIE_MODEL_HINTS.search(net.model_name):
        score += 20
        reasons.append("model family seen in Pixie reports")
    if net.device_name and PIXIE_MODEL_HINTS.search(net.device_name):
        score += 10
        reasons.append("device name matches known family")
    if net.extra.get("wps_not_configured"):
        score += 5
        reasons.append("WPS not configured")
    if net.wps_locked is False:
        score += 5
        reasons.append("not locked in IE")
    score = max(0, min(100, score))
    return score, "; ".join(reasons)


def attack_plan(net: "Network") -> list[dict[str, str]]:
    score, _reason = pixie_score(net)
    plan: list[dict[str, str]] = []
    if not net.wps:
        return plan
    if net.pbc:
        plan.append(
            {
                "name": "Push-button connect",
                "command": f"fuxwifi pbc --bssid {net.bssid}",
                "time": "< 2 min",
                "note": "Works only while the AP or a button is in pairing mode",
            }
        )
    if score >= 55 and net.wps_locked is not True:
        plan.insert(
            0,
            {
                "name": "Pixie Dust",
                "command": f"fuxwifi pixie --bssid {net.bssid}",
                "time": "< 1 min",
                "note": "Offline recovery from M1/M2; router must not lock or reject",
            },
        )
    plan.append(
        {
            "name": "Default and generated PINs",
            "command": f"fuxwifi pixie --bssid {net.bssid} --default-pins",
            "time": "1-2 min",
            "note": "Tries vendor default, OUI-hinted and checksum-valid PINs",
        }
    )
    plan.append(
        {
            "name": "Online PIN bruteforce",
            "command": f"fuxwifi bruteforce --bssid {net.bssid}",
            "time": "15-90 min",
            "note": "Up to 11,000 paired attempts; router rate limits dominate",
        }
    )
    return plan


def recommended_command(net: "Network") -> str:
    plan = attack_plan(net)
    return plan[0]["command"] if plan else ""


def rank_networks(networks: list["Network"]) -> list["Network"]:
    def key(net: "Network") -> tuple[int, int, int, str]:
        score, _reason = pixie_score(net)
        signal = net.signal_dbm if net.signal_dbm is not None else -120
        return (0 if net.wps else 1, -score, -signal, net.bssid)

    return sorted(networks, key=key)
