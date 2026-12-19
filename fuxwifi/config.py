from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .utils import ensure_private_dir


@dataclass(frozen=True)
class Paths:
    home: Path
    db: Path
    sessions: Path
    reports: Path
    logs: Path
    cache: Path

    @classmethod
    def default(cls) -> "Paths":
        override = os.environ.get("FUXWIFI_HOME", "").strip()
        home = Path(override).expanduser() if override else Path.home() / ".fuxwifi"
        return cls(
            home=home,
            db=home / "fuxwifi.db",
            sessions=home / "sessions",
            reports=home / "reports",
            logs=home / "logs",
            cache=home / "cache",
        )

    def ensure(self) -> "Paths":
        for path in (self.home, self.sessions, self.reports, self.logs, self.cache):
            ensure_private_dir(path)
        return self


@dataclass
class RuntimeConfig:
    paths: Paths = field(default_factory=Paths.default)
    interface: str | None = None
    wifi_toggle: bool = True
    handle_rfkill: bool = True
    mtk_wifi: bool = False
    iface_down: bool = False
    mac_changer: bool = False
    keep_vendor_mac: bool = False
    verbose: bool = False
    no_colors: bool = False
    json_output: bool = False
    assume_yes: bool = False
    timeout: float = 15.0
    m57_timeout: float = 5.0
    delay: float = 0.0
    lock_delay: float = 60.0
    fail_wait: float = 0.0
    max_attempts: int = 0
    ignore_locks: bool = False
    auto_timeout: float = 30.0
    auto_signal: int = -85
    auto_pin_timeout: float = 12.0
    auto_max_targets: int = 0
    workers: int = 8
    save_results: bool = True

    def __post_init__(self) -> None:
        if self.workers < 1:
            self.workers = 1
        if self.workers > 32:
            self.workers = 32
        if self.timeout <= 0:
            self.timeout = 30.0
        if self.m57_timeout <= 0:
            self.m57_timeout = 20.0
        if self.auto_timeout <= 0:
            self.auto_timeout = 30.0
        if self.auto_pin_timeout <= 0:
            self.auto_pin_timeout = 12.0
        if self.delay < 0:
            self.delay = 0.0
        if self.lock_delay < 0:
            self.lock_delay = 0.0
        if self.fail_wait < 0:
            self.fail_wait = 0.0
        if self.max_attempts < 0:
            self.max_attempts = 0
        if self.auto_max_targets < 0:
            self.auto_max_targets = 0
