from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Network:
    bssid: str
    ssid: str = ""
    signal_dbm: int | None = None
    frequency_mhz: int | None = None
    channel: int | None = None
    band: str = ""
    wps: bool = False
    wps_locked: bool | None = None
    wps_state: str = ""
    wps_version: str = ""
    wps_config_methods: str = ""
    pbc: bool = False
    device_name: str = ""
    manufacturer: str = ""
    model_name: str = ""
    model_number: str = ""
    serial_number: str = ""
    device_type: str = ""
    vendor: str = ""
    privacy: bool = False
    auth: str = ""
    cipher: str = ""
    last_seen: str = ""
    source: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def frequency(self) -> int | None:
        return self.frequency_mhz

    @property
    def channel_label(self) -> str:
        if self.channel is None:
            return "-"
        return f"{self.channel}{self.band}" if self.band else str(self.channel)

    @property
    def signal_label(self) -> str:
        return "-" if self.signal_dbm is None else f"{self.signal_dbm} dBm"

    @property
    def vendor_label(self) -> str:
        return self.vendor or self.manufacturer or self.manufacturer_or_oui() or "-"

    def manufacturer_or_oui(self) -> str:
        from .wps.routes import vendor_for_bssid

        return vendor_for_bssid(self.bssid) or ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Network":
        known = {field_name for field_name in cls.__dataclass_fields__}
        clean = {k: v for k, v in data.items() if k in known}
        return cls(**clean)


@dataclass(frozen=True)
class PinCandidate:
    pin: str
    name: str
    algorithm: str
    source: str = "algorithm"

    @property
    def first_half(self) -> str:
        return self.pin[:4]

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class AttackOutcome:
    status: str
    bssid: str
    pin: str = ""
    psk: str = ""
    essid: str = ""
    last_message: int = 0
    first_half_valid: bool = False
    message: str = ""
    timed_out: bool = False
    locked: bool = False
    attempts: int = 1

    @property
    def success(self) -> bool:
        return self.status == "GOT_PSK" and bool(self.psk)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CrackResult:
    bssid: str
    ssid: str
    pin: str
    psk: str
    method: str
    created_at: str
    verified: bool = False
    notes: str = ""
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SessionState:
    kind: str
    bssid: str
    interface: str
    status: str = "active"
    attempts: int = 0
    created_at: str = ""
    updated_at: str = ""
    state: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
