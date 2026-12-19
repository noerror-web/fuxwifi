from __future__ import annotations

import re
from typing import Callable

from ..models import PinCandidate
from ..utils import bssid_to_int, int_to_bssid, normalize_bssid


FULL_PIN_LENGTH = 8
BODY_PIN_LENGTH = FULL_PIN_LENGTH - 1
SHORT_PIN_LENGTH = 4


def checksum(pin7: int | str) -> int:
    """Standard WPS PIN checksum for seven digits."""
    value = int(pin7)
    accum = 0
    while value:
        accum += 3 * (value % 10)
        value //= 10
        accum += value % 10
        value //= 10
    return (10 - accum % 10) % 10


def complete_pin(value: int | str) -> str:
    seven = int(value) % 10_000_000
    text = str(seven)
    return (text + str(checksum(seven))).zfill(8)


def validate_full_pin(pin: str) -> bool:
    if len(pin) != FULL_PIN_LENGTH or not pin.isdigit():
        return False
    return str(checksum(pin[:BODY_PIN_LENGTH])) == pin[BODY_PIN_LENGTH]


def parse_pin(value: str) -> str:
    """Validate a user-supplied PIN.

    Accepts an empty string (empty-PIN case), a 4-digit short PIN, a
    full checksum-valid PIN, or a 7-digit body (checksum is appended).
    """
    text = value.strip()
    if text == "":
        return ""
    if not text.isdigit():
        raise ValueError("WPS PIN must be numeric")
    supported_lengths = (SHORT_PIN_LENGTH, BODY_PIN_LENGTH, FULL_PIN_LENGTH)
    if len(text) not in supported_lengths:
        raise ValueError(
            f"WPS PIN must have {SHORT_PIN_LENGTH}, {BODY_PIN_LENGTH} or {FULL_PIN_LENGTH} digits"
        )
    if len(text) == SHORT_PIN_LENGTH:
        return text
    if len(text) == BODY_PIN_LENGTH:
        return text + str(checksum(text))
    if not validate_full_pin(text):
        raise ValueError(f"{FULL_PIN_LENGTH}-digit WPS PIN has an invalid checksum")
    return text


def parse_first_half(value: str) -> str:
    text = value.strip()
    if re.fullmatch(r"\d{4}", text):
        return text
    raise ValueError("First half must be exactly 4 digits (0000-9999)")


def _int_to_mac_bytes(bssid: str) -> list[int]:
    raw = normalize_bssid(bssid).replace(":", "")
    return [int(raw[i : i + 2], 16) for i in range(0, 12, 2)]


def _pin24(bssid: str) -> int:
    return bssid_to_int(bssid) & 0xFFFFFF


def _pin28(bssid: str) -> int:
    return bssid_to_int(bssid) & 0xFFFFFFF


def _pin32(bssid: str) -> int:
    return bssid_to_int(bssid) % 0x100000000


def _pin_dlink_value(integer: int) -> int:
    nic = integer & 0xFFFFFF
    pin = nic ^ 0x55AA55
    pin ^= (pin & 0xF) << 4
    pin ^= (pin & 0xF) << 8
    pin ^= (pin & 0xF) << 12
    pin ^= (pin & 0xF) << 16
    pin ^= (pin & 0xF) << 20
    pin %= 10_000_000
    if pin < 1_000_000:
        pin += (pin % 9) * 1_000_000 + 1_000_000
    return pin


def _pin_dlink(bssid: str) -> int:
    return _pin_dlink_value(bssid_to_int(bssid))


def _pin_dlink1(bssid: str) -> int:
    return _pin_dlink_value((bssid_to_int(bssid) + 1) & 0xFFFFFFFFFFFF)


def _pin_asus(bssid: str) -> int:
    octets = _int_to_mac_bytes(bssid)
    digits = ""
    for index in range(7):
        denominator = 10 - (index + octets[1] + octets[2] + octets[3] + octets[4] + octets[5]) % 7
        digits += str((octets[index % 6] + octets[5]) % denominator)
    return int(digits)


def _pin_airocon(bssid: str) -> int:
    b = _int_to_mac_bytes(bssid)
    return (
        ((b[0] + b[1]) % 10)
        + (((b[5] + b[0]) % 10) * 10)
        + (((b[4] + b[5]) % 10) * 100)
        + (((b[3] + b[4]) % 10) * 1000)
        + (((b[2] + b[3]) % 10) * 10_000)
        + (((b[1] + b[2]) % 10) * 100_000)
        + (((b[0] + b[1]) % 10) * 1_000_000)
    )


STATIC_PIN_BODIES: dict[str, tuple[str, int]] = {
    "pinCisco": ("Cisco", 1_234_567),
    "pinBrcm1": ("Broadcom 1", 2_017_252),
    "pinBrcm2": ("Broadcom 2", 4_626_484),
    "pinBrcm3": ("Broadcom 3", 7_622_990),
    "pinBrcm4": ("Broadcom 4", 6_232_714),
    "pinBrcm5": ("Broadcom 5", 1_086_411),
    "pinBrcm6": ("Broadcom 6", 3_195_719),
    "pinAirc1": ("Airocon 1", 3_043_203),
    "pinAirc2": ("Airocon 2", 7_141_225),
    "pinDSL2740R": ("DSL-2740R", 6_817_554),
    "pinRealtek1": ("Realtek 1", 9_566_146),
    "pinRealtek2": ("Realtek 2", 9_571_911),
    "pinRealtek3": ("Realtek 3", 4_856_371),
    "pinUpvel": ("Upvel", 2_085_483),
    "pinUR814AC": ("UR-814AC", 4_397_768),
    "pinUR825AC": ("UR-825AC", 529_417),
    "pinOnlime": ("Onlime", 9_995_604),
    "pinEdimax": ("Edimax", 3_561_153),
    "pinThomson": ("Thomson", 6_795_814),
    "pinHG532x": ("HG532x", 3_425_928),
    "pinH108L": ("H108L", 9_422_988),
    "pinONO": ("CBN ONO", 9_575_521),
}

DYNAMIC_ALGOS: dict[str, tuple[str, Callable[[str], int]]] = {
    "pin24": ("24-bit PIN", _pin24),
    "pin28": ("28-bit PIN", _pin28),
    "pin32": ("32-bit PIN", _pin32),
    "pinDLink": ("D-Link PIN", _pin_dlink),
    "pinDLink1": ("D-Link PIN +1", _pin_dlink1),
    "pinASUS": ("ASUS PIN", _pin_asus),
    "pinAirocon": ("Airocon Realtek", _pin_airocon),
}

ALGORITHM_IDS: tuple[str, ...] = (
    "pinEmpty",
    *DYNAMIC_ALGOS.keys(),
    *STATIC_PIN_BODIES.keys(),
)


def generate_pin(algorithm: str, bssid: str) -> str:
    if algorithm == "pinEmpty":
        return ""
    if algorithm in DYNAMIC_ALGOS:
        return complete_pin(DYNAMIC_ALGOS[algorithm][1](normalize_bssid(bssid)))
    if algorithm in STATIC_PIN_BODIES:
        return complete_pin(STATIC_PIN_BODIES[algorithm][1])
    raise ValueError(f"Unknown WPS PIN algorithm: {algorithm}")


def algorithm_name(algorithm: str) -> str:
    if algorithm == "pinEmpty":
        return "Empty PIN"
    if algorithm in DYNAMIC_ALGOS:
        return DYNAMIC_ALGOS[algorithm][0]
    if algorithm in STATIC_PIN_BODIES:
        return "Static PIN - " + STATIC_PIN_BODIES[algorithm][0]
    return algorithm


def suggest_algos(bssid: str) -> list[str]:
    from .routes import PIN_OUI_HINTS

    hex_bssid = normalize_bssid(bssid).replace(":", "")
    found: list[str] = []
    for algorithm, masks in PIN_OUI_HINTS.items():
        if algorithm not in ALGORITHM_IDS:
            continue
        if any(hex_bssid.startswith(mask) for mask in masks):
            found.append(algorithm)
    return found


def candidate_for(algorithm: str, bssid: str, source: str = "algorithm") -> PinCandidate:
    return PinCandidate(
        pin=generate_pin(algorithm, bssid),
        name=algorithm_name(algorithm),
        algorithm=algorithm,
        source=source,
    )


def suggested_candidates(bssid: str) -> list[PinCandidate]:
    bssid = normalize_bssid(bssid)
    return [candidate_for(algo, bssid, "oui-hint") for algo in suggest_algos(bssid)]


def all_candidates(bssid: str, *, include_empty: bool = True, include_static: bool = True) -> list[PinCandidate]:
    bssid = normalize_bssid(bssid)
    ordered: list[PinCandidate] = []
    ordered.extend(suggested_candidates(bssid))
    for algo in DYNAMIC_ALGOS:
        ordered.append(candidate_for(algo, bssid, "dynamic"))
    ordered.append(candidate_for("pinCisco", bssid, "common"))
    if include_static:
        for algo in STATIC_PIN_BODIES:
            if algo != "pinCisco":
                ordered.append(candidate_for(algo, bssid, "static"))
    if include_empty:
        ordered.append(candidate_for("pinEmpty", bssid, "static"))
    return dedupe_candidates(ordered)


def dedupe_candidates(candidates: list[PinCandidate]) -> list[PinCandidate]:
    seen: set[str] = set()
    result: list[PinCandidate] = []
    for candidate in candidates:
        if candidate.pin in seen:
            continue
        seen.add(candidate.pin)
        result.append(candidate)
    return result


def pin_body(value: str) -> str:
    """Return the seven-digit body of a PIN, or the empty string."""
    text = value.strip()
    if text == "":
        return ""
    if len(text) in (BODY_PIN_LENGTH, FULL_PIN_LENGTH):
        return text[:BODY_PIN_LENGTH]
    raise ValueError(
        f"Expected a {BODY_PIN_LENGTH}- or {FULL_PIN_LENGTH}-digit PIN"
    )


def first_half_probe(first_half: str) -> str:
    first = parse_first_half(first_half)
    return first + "0000"


def second_half_pin(first_half: str, second_three: int) -> str:
    first = parse_first_half(first_half)
    if not 0 <= second_three <= 999:
        raise ValueError("Second half must be between 000 and 999")
    second = f"{second_three:03d}"
    body = first + second
    return body + str(checksum(body))


def convert_legacy_mac(mac: str) -> str:
    """Normalise legacy integer/colon MAC formats to AA:BB:CC:DD:EE:FF."""
    value = mac.strip()
    if re.fullmatch(r"[0-9A-Fa-f]{12}", value):
        return normalize_bssid(":".join(value[i : i + 2] for i in range(0, 12, 2)))
    return normalize_bssid(value)


__all__ = [
    "ALGORITHM_IDS",
    "DYNAMIC_ALGOS",
    "STATIC_PIN_BODIES",
    "all_candidates",
    "algorithm_name",
    "candidate_for",
    "checksum",
    "complete_pin",
    "convert_legacy_mac",
    "dedupe_candidates",
    "first_half_probe",
    "generate_pin",
    "int_to_bssid",
    "parse_first_half",
    "parse_pin",
    "pin_body",
    "second_half_pin",
    "suggest_algos",
    "suggested_candidates",
    "validate_full_pin",
]
