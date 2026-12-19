from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ..environment import CommandResult, Runner
from ..utils import strip_ansi


@dataclass
class PixieData:
    pke: str = ""
    pkr: str = ""
    e_hash1: str = ""
    e_hash2: str = ""
    authkey: str = ""
    e_nonce: str = ""
    in_hex: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    FIELD_BYTES = {
        "pke": 192,
        "pkr": 192,
        "e_hash1": 32,
        "e_hash2": 32,
        "authkey": 32,
        "e_nonce": 16,
    }

    REQUIRED = ("pke", "pkr", "e_hash1", "e_hash2", "authkey", "e_nonce")

    def set_hex(self, name: str, value: str) -> bool:
        if name not in self.FIELD_BYTES:
            raise KeyError(name)
        cleaned = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
        expected = self.FIELD_BYTES[name] * 2
        if len(cleaned) > expected:
            cleaned = cleaned[:expected]
        if len(cleaned) != expected:
            return False
        setattr(self, name, cleaned)
        return True

    def missing(self) -> list[str]:
        return [name for name in self.REQUIRED if not getattr(self, name)]

    def complete(self) -> bool:
        return not self.missing()

    def command(self, binary: str = "pixiewps", *, force: bool = False) -> list[str]:
        missing = self.missing()
        if missing:
            raise ValueError("Missing Pixie data: " + ", ".join(missing))
        args = [
            binary,
            "--pke",
            self.pke.lower(),
            "--pkr",
            self.pkr.lower(),
            "--e-hash1",
            self.e_hash1.lower(),
            "--e-hash2",
            self.e_hash2.lower(),
            "--authkey",
            self.authkey.lower(),
            "--e-nonce",
            self.e_nonce.lower(),
        ]
        if force:
            args.append("--force")
        return args

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PixieResult:
    pin: str | None = None
    psk: str = ""
    returncode: int = 0
    raw: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.pin is not None and self.returncode == 0


def parse_pixiewps_output(text: str) -> PixieResult:
    clean = strip_ansi(text)
    pin: str | None = None
    psk = ""
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        pin_match = re.search(r"(?i)\[\+\]\s*WPS\s*PIN\s*:\s*(.+?)\s*$", line)
        if pin_match and pin is None:
            value = pin_match.group(1).strip().strip("'\"")
            if value.lower() in {"<empty>", "empty"}:
                value = ""
            pin = value
            continue
        psk_match = re.search(r"(?i)\[\+\]\s*(?:WPA|WPS)\s*PSK\s*:\s*(.+?)\s*$", line)
        if psk_match and not psk:
            psk = psk_match.group(1).strip().strip("'\"")
    return PixieResult(pin=pin, psk=psk, raw=clean, error="" if pin is not None else "Pixiewps did not return a PIN")


def run_pixiewps(
    runner: Runner,
    data: PixieData,
    *,
    binary: str | None = None,
    force: bool = False,
    timeout: float = 300.0,
) -> PixieResult:
    pixiewps = binary or runner.which("pixiewps")
    if not pixiewps:
        return PixieResult(returncode=127, error="pixiewps is not installed (pkg install root-repo pixiewps)")
    try:
        argv = data.command(pixiewps, force=force)
    except ValueError as exc:
        return PixieResult(returncode=2, error=str(exc))
    result: CommandResult = runner.run(argv, timeout=timeout)
    parsed = parse_pixiewps_output(result.text)
    parsed.returncode = result.returncode
    parsed.raw = result.text
    if result.timed_out:
        parsed.error = f"pixiewps timed out after {int(timeout)}s"
    elif result.returncode != 0 and parsed.pin is None:
        parsed.error = result.text or f"pixiewps exited with code {result.returncode}"
    elif parsed.pin is None:
        parsed.error = result.text or parsed.error
    return parsed
