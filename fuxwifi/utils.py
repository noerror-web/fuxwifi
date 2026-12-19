from __future__ import annotations

import os
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
BSSID_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_bssid(value: str) -> str:
    raw = value.strip().replace("-", ":").replace(".", ":").upper()
    if not BSSID_RE.match(raw):
        raise ValueError(f"Invalid BSSID: {value!r} (expected AA:BB:CC:DD:EE:FF)")
    return raw


def bssid_to_int(bssid: str) -> int:
    return int(normalize_bssid(bssid).replace(":", ""), 16)


def int_to_bssid(value: int) -> str:
    text = f"{value & 0xFFFFFFFFFFFF:012X}"
    return ":".join(text[i : i + 2] for i in range(0, 12, 2))


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def sh_quote(args: list[str]) -> str:
    return shlex.join(args)


def display_width(text: str) -> int:
    return len(strip_ansi(text))


def truncate(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return "…"
    return text[: width - 1] + "…"


def format_seconds(value: float | int | None) -> str:
    if value is None:
        return "-"
    total = max(0, int(value))
    hours, rem = divmod(total, 3600)
    minutes, seconds = divmod(rem, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{seconds:02d}"
    return f"{minutes:02d}:{seconds:02d}"


def parse_bool(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "y", "on", "enabled"}


def safe_slug(value: str, fallback: str = "target") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return cleaned[:64] or fallback


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path
