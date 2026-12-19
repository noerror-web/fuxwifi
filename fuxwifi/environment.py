from __future__ import annotations

import os
import random
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Mapping, Sequence

from .utils import normalize_bssid, parse_bool


class RootUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    @property
    def text(self) -> str:
        out = self.stdout.strip()
        err = self.stderr.strip()
        if out and err:
            return f"{out}\n{err}"
        return out or err


@dataclass(frozen=True)
class RootAccess:
    available: bool
    method: str = ""
    binary: str = ""
    detail: str = ""

    def wrap(self, argv: Sequence[str]) -> list[str]:
        if not self.available:
            raise RootUnavailable(self.detail or "Root access is required for this operation")
        args = list(argv)
        if self.method in {"su", "tsu"}:
            return [self.binary, "-c", shlex.join(args)]
        if self.method == "sudo":
            return [self.binary, "-n", *args]
        raise RootUnavailable(f"Unsupported root method: {self.method}")


class Runner:
    """Runs host tools and hides the Termux/Android PATH differences."""

    EXTRA_DIRS = (
        "/data/adb/ksu/bin",
        "/data/adb/ap/bin",
        "/data/adb/magisk",
        "/system/bin",
        "/system/xbin",
        "/sbin",
        "/su/bin",
    )

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        search_paths: Iterable[str] | None = None,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.search_paths = list(search_paths) if search_paths is not None else self._default_paths()
        self._root: RootAccess | None = None

    def _default_paths(self) -> list[str]:
        dirs: list[str] = []
        path_value = self.env.get("PATH", "")
        dirs.extend(part for part in path_value.split(os.pathsep) if part)
        prefix = self.env.get("PREFIX", "")
        if prefix:
            dirs.append(str(Path(prefix) / "bin"))
        dirs.extend(self.EXTRA_DIRS)
        seen: set[str] = set()
        result = []
        for item in dirs:
            if item not in seen:
                seen.add(item)
                result.append(item)
        return result

    def which(self, name: str) -> str | None:
        if os.path.sep in name:
            path = Path(name)
            return str(path) if path.is_file() and os.access(path, os.X_OK) else None
        for directory in self.search_paths:
            candidate = Path(directory) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        return None

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 20.0,
        input_text: str | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        args = [str(item) for item in argv]
        merged_env = dict(self.env)
        if env:
            merged_env.update(env)
        merged_env["PATH"] = os.pathsep.join(self.search_paths)
        try:
            proc = subprocess.run(
                args,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                cwd=cwd,
                env=merged_env,
            )
            return CommandResult(tuple(args), proc.returncode, proc.stdout or "", proc.stderr or "")
        except FileNotFoundError as exc:
            return CommandResult(tuple(args), 127, "", str(exc))
        except subprocess.TimeoutExpired as exc:
            stdout = self._as_text(exc.stdout)
            stderr = self._as_text(exc.stderr)
            return CommandResult(tuple(args), 124, stdout, stderr, timed_out=True)
        except OSError as exc:
            return CommandResult(tuple(args), 126, "", str(exc))

    def popen(
        self,
        argv: Sequence[str],
        *,
        stdout: int | None = subprocess.PIPE,
        stderr: int | None = subprocess.STDOUT,
        env: Mapping[str, str] | None = None,
        text: bool = True,
    ) -> subprocess.Popen:
        args = [str(item) for item in argv]
        merged_env = dict(self.env)
        if env:
            merged_env.update(env)
        merged_env["PATH"] = os.pathsep.join(self.search_paths)
        return subprocess.Popen(
            args,
            stdout=stdout,
            stderr=stderr,
            text=text,
            encoding="utf-8" if text else None,
            errors="replace" if text else None,
            bufsize=1 if text else 0,
            env=merged_env,
        )

    @staticmethod
    def _as_text(value: object) -> str:
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    def detect_root(self, timeout: float = 5.0) -> RootAccess:
        if self._root is not None:
            return self._root
        candidates: list[tuple[str, list[str]]] = []
        su = self.which("su")
        if su:
            candidates.append(("su", [su, "-c", "id -u"]))
        tsu = self.which("tsu")
        if tsu:
            candidates.append(("tsu", [tsu, "-c", "id -u"]))
        sudo = self.which("sudo")
        if sudo:
            candidates.append(("sudo", [sudo, "-n", "id", "-u"]))
        for method, command in candidates:
            result = self.run(command, timeout=timeout)
            if result.ok and result.stdout.strip().splitlines()[-1:] == ["0"]:
                self._root = RootAccess(
                    True,
                    method=method,
                    binary=command[0],
                    detail=f"Root granted through {method}",
                )
                return self._root
        detail = (
            "No working root command found (tried su, tsu, sudo -n). "
            "Open your root manager (Magisk, KernelSU or APatch) and grant root to Termux."
        )
        self._root = RootAccess(False, detail=detail)
        return self._root

    def run_root(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 20.0,
        input_text: str | None = None,
    ) -> CommandResult:
        root = self.detect_root()
        if not root.available:
            return CommandResult(tuple(str(a) for a in argv), 1, "", root.detail)
        return self.run(root.wrap(argv), timeout=timeout, input_text=input_text)


def parse_getprop(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"^\[([^\]]+)\]:\s*\[(.*)\]\s*$", line.strip())
        if match:
            props[match.group(1)] = match.group(2)
    return props


@dataclass(frozen=True)
class AndroidInfo:
    is_android: bool = False
    manufacturer: str = ""
    model: str = ""
    device: str = ""
    product: str = ""
    sdk: int | None = None
    release: str = ""
    abi: str = ""
    soc_manufacturer: str = ""
    soc_model: str = ""
    board_platform: str = ""
    hardware: str = ""
    build_id: str = ""
    props: dict[str, str] = field(default_factory=dict, repr=False, compare=False)

    @property
    def api_label(self) -> str:
        if self.sdk is None:
            return "unknown API"
        return f"Android {self.release or '?'} (API {self.sdk})"

    @property
    def device_label(self) -> str:
        parts = [p for p in (self.manufacturer, self.model) if p]
        return " ".join(dict.fromkeys(parts)) or self.device or "unknown device"

    @classmethod
    def from_runner(cls, runner: Runner) -> "AndroidInfo":
        if not runner.which("getprop"):
            return cls()
        result = runner.run(["getprop"], timeout=8)
        if not result.ok:
            return cls()
        props = parse_getprop(result.stdout)
        if not props:
            return cls()
        sdk_value = props.get("ro.build.version.sdk", "")
        sdk = int(sdk_value) if sdk_value.isdigit() else None
        fingerprint = props.get("ro.build.fingerprint", "").lower()
        is_android = bool(
            sdk
            or props.get("ro.build.version.release")
            or "android" in fingerprint
            or "ro.product.model" in props
        )
        return cls(
            is_android=is_android,
            manufacturer=props.get("ro.product.manufacturer", ""),
            model=props.get("ro.product.model", ""),
            device=props.get("ro.product.device", ""),
            product=props.get("ro.product.name", ""),
            sdk=sdk,
            release=props.get("ro.build.version.release", ""),
            abi=props.get("ro.product.cpu.abi", ""),
            soc_manufacturer=props.get("ro.soc.manufacturer", ""),
            soc_model=props.get("ro.soc.model", ""),
            board_platform=props.get("ro.board.platform", ""),
            hardware=props.get("ro.hardware", ""),
            build_id=props.get("ro.build.id", ""),
            props=props,
        )


@dataclass(frozen=True)
class Chipset:
    vendor: str = "unknown"
    name: str = ""
    confidence: str = "low"
    source: str = ""

    @property
    def label(self) -> str:
        if self.vendor == "unknown":
            return "unknown chipset"
        name = f" ({self.name})" if self.name and self.name.lower() != self.vendor.lower() else ""
        return f"{self.vendor}{name}"


_CHIPSET_RULES: tuple[tuple[str, str], ...] = (
    (
        "qualcomm",
        r"(?i)(?:\bqcom\b|\bqti\b|\bmsm\d*|\bsdm\d+|\bsm\d{3,4}\b|\bapq\d+|\bkona\b|"
        r"\blahaina\b|\btaro\b|\bkalama\b|\bpineapple\b|\bsun\b|\bcrow\b|\bparrot\b|"
        r"\bholi\b|\bblair\b|\bdipper\b|\bbengal\b|\bkhaje\b|\bukee\b|\bravelin\b|"
        r"\bkailua\b|\bcliffs?\b|\bkamorta\b|\blanai\b|\bmiami\b|\bwaipio\b|\bcape\b|"
        r"\bpitti\b|\bvolcano\b|\bneo\d*\b)",
    ),
    ("google", r"(?i)(?:\btensor\b|\bgs\d{3}\b|\bzuma\b|\bripcurrent\b|\blga\d*\b)"),
    ("samsung", r"(?i)(?:\bexynos\d*\b|\bs5e\d+|\buniversal\d+|\berd\d+|\bsamsung\b)"),
    ("mediatek", r"(?i)(?:\bmediatek\b|\bmtk\b|\bmt\d{4}\b|\bdimensity\b|\bhelio\b)"),
    ("unisoc", r"(?i)(?:\bunisoc\b|\bspreadtrum\b|\bums\d+|\bsc\d{3,4}\b|\bt[679]\d{2}\b|\bud710\b)"),
    ("hisilicon", r"(?i)(?:\bkirin\d*\b|\bhisi\b|\bhi\d{3,4}\b)"),
)


def detect_chipset(android: AndroidInfo) -> Chipset:
    candidates = [
        android.soc_manufacturer,
        android.soc_model,
        android.board_platform,
        android.hardware,
        android.props.get("ro.product.board", ""),
        android.props.get("ro.chipname", ""),
        android.props.get("ro.hardware.chipname", ""),
    ]
    for source in candidates:
        if not source:
            continue
        for vendor, pattern in _CHIPSET_RULES:
            if re.search(pattern, source):
                return Chipset(vendor=vendor, name=source, confidence="high", source=source)
    return Chipset()


@dataclass(frozen=True)
class InterfaceInfo:
    name: str
    mac: str = ""
    phy: str = ""
    type: str = "managed"
    channel: str = ""
    is_wireless: bool = True


def parse_iw_dev(text: str) -> list[InterfaceInfo]:
    interfaces: list[InterfaceInfo] = []
    phy = ""
    current: dict[str, str] | None = None

    def flush() -> None:
        nonlocal current
        if current and current.get("name"):
            iface_type = current.get("type", "managed") or "managed"
            interfaces.append(
                InterfaceInfo(
                    name=current["name"],
                    mac=current.get("addr", "").upper(),
                    phy=phy,
                    type=iface_type,
                    channel=current.get("channel", ""),
                    is_wireless=iface_type.lower() != "p2p-device",
                )
            )
        current = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        phy_match = re.match(r"^phy#(\d+)$", line)
        if phy_match:
            flush()
            phy = f"phy{phy_match.group(1)}"
            continue
        iface_match = re.match(r"^Interface\s+(\S+)", line)
        if iface_match:
            flush()
            current = {"name": iface_match.group(1)}
            continue
        if current is None:
            continue
        addr_match = re.match(r"^addr\s+([0-9A-Fa-f:]{17})", line)
        if addr_match:
            current["addr"] = addr_match.group(1)
            continue
        type_match = re.match(r"^type\s+(\S+)", line)
        if type_match:
            current["type"] = type_match.group(1)
            continue
        chan_match = re.match(r"^channel\s+(.+)$", line)
        if chan_match:
            current["channel"] = chan_match.group(1)
    flush()
    return interfaces


def discover_interfaces(
    runner: Runner,
    sysfs: Path = Path("/sys/class/net"),
) -> list[InterfaceInfo]:
    iw = runner.which("iw")
    if iw:
        result = runner.run([iw, "dev"], timeout=6)
        if result.ok and result.stdout.strip():
            parsed = parse_iw_dev(result.stdout)
            if parsed:
                return parsed
    found: list[InterfaceInfo] = []
    try:
        entries = sorted(sysfs.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        name = entry.name
        if name == "lo":
            continue
        wireless_marker = (entry / "wireless").exists() or (entry / "phy80211").exists()
        if not wireless_marker:
            continue
        mac = ""
        try:
            mac = (entry / "address").read_text(encoding="utf-8", errors="replace").strip().upper()
        except OSError:
            pass
        found.append(InterfaceInfo(name=name, mac=mac, type="managed", is_wireless=True))
    return found


def select_interface(
    interfaces: Sequence[InterfaceInfo],
    preferred: str | None = None,
) -> InterfaceInfo | None:
    if not interfaces:
        return None
    if preferred:
        for iface in interfaces:
            if iface.name == preferred:
                return iface
        raise ValueError(
            f"Interface {preferred!r} not found. Available: "
            + ", ".join(i.name for i in interfaces)
        )
    for iface in interfaces:
        if iface.type == "managed":
            return iface
    return interfaces[0]


def parse_rfkill(text: str) -> dict[str, int]:
    soft = 0
    hard = 0
    for line in text.splitlines():
        lower = line.strip().lower()
        if lower.startswith("soft blocked:"):
            if parse_bool(lower.split(":", 1)[1]):
                soft += 1
        elif lower.startswith("hard blocked:"):
            if parse_bool(lower.split(":", 1)[1]):
                hard += 1
    return {"soft": soft, "hard": hard}


def rfkill_status(runner: Runner) -> dict[str, int]:
    rfkill = runner.which("rfkill")
    if not rfkill:
        return {"soft": 0, "hard": 0}
    result = runner.run([rfkill, "list", "wifi"], timeout=5)
    if not result.ok:
        return {"soft": 0, "hard": 0}
    return parse_rfkill(result.stdout)


def unblock_wifi(runner: Runner) -> CommandResult:
    rfkill = runner.which("rfkill")
    if not rfkill:
        return CommandResult(("rfkill",), 127, "", "rfkill is not installed")
    return runner.run_root([rfkill, "unblock", "wifi"], timeout=8)


def decode_ssid(value: str) -> str:
    def replace_hex(match: re.Match[str]) -> str:
        try:
            return bytes([int(match.group(1), 16)]).decode("latin-1")
        except ValueError:
            return match.group(0)

    decoded = re.sub(r"\\x([0-9A-Fa-f]{2})", replace_hex, value)
    decoded = decoded.replace("\\\\", "\\")
    try:
        return decoded.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return decoded


def frequency_to_channel(freq: int) -> tuple[int | None, str]:
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5, "2.4GHz"
    if freq == 2484:
        return 14, "2.4GHz"
    if 4910 <= freq <= 4980:
        return (freq - 4000) // 5, "5GHz"
    if 5000 < freq < 5925:
        return (freq - 5000) // 5, "5GHz"
    if 5925 <= freq <= 7125:
        return (freq - 5950) // 5, "6GHz"
    return None, ""


def parse_lock_value(value: str) -> bool:
    text = value.strip().lower()
    if text.startswith("0x"):
        try:
            return int(text, 16) != 0
        except ValueError:
            return False
    return text in {"1", "true", "yes", "locked"}


def parse_method_bitmask(value: str, bit: int) -> bool:
    match = re.search(r"0x([0-9a-fA-F]+)", value)
    if match:
        try:
            return bool(int(match.group(1), 16) & bit)
        except ValueError:
            return False
    return False


def parse_rsn_field(text: str, net: "Network", auths: list[str], ciphers: list[str]) -> None:
    field = text.strip().lstrip("*").strip()
    if not field:
        return
    lower = field.lower()
    if lower.startswith("version:"):
        net.extra["rsn_version"] = field.split(":", 1)[1].strip()
    elif lower.startswith("group cipher:"):
        net.extra["group_cipher"] = field.split(":", 1)[1].strip()
    elif lower.startswith("pairwise ciphers:"):
        value = field.split(":", 1)[1].strip()
        ciphers.extend(value.split())
    elif lower.startswith("authentication suites:"):
        value = field.split(":", 1)[1].strip()
        auths.extend(token for token in value.replace(",", " ").split() if token)
    elif lower.startswith("mfp:"):
        net.extra["mfp"] = field.split(":", 1)[1].strip()


def parse_wpa_field(text: str, net: "Network") -> None:
    field = text.strip().lstrip("*").strip()
    if field.lower().startswith("authentication suites:"):
        net.extra["wpa_auth"] = field.split(":", 1)[1].strip()


def parse_wps_field(text: str, net: "Network") -> None:
    field = text.strip().lstrip("*").strip()
    if not field:
        return
    lower = field.lower()
    if ":" in field:
        key, value = field.split(":", 1)
        key_l = key.strip().lower()
        value = value.strip()
        if key_l == "version":
            net.wps_version = value
        elif key_l == "version2":
            net.wps_version = value or net.wps_version
        elif key_l in {"wi-fi protected setup state", "wps state"}:
            net.wps_state = value
            if value.lower().startswith("1") or "not configured" in value.lower():
                net.extra["wps_not_configured"] = True
        elif key_l == "manufacturer":
            net.manufacturer = value
        elif key_l in {"model", "model name"}:
            net.model_name = value
        elif key_l == "model number":
            net.model_number = value
        elif key_l in {"serial number", "serial"}:
            net.serial_number = value
        elif key_l in {"device name", "device"}:
            net.device_name = value
        elif key_l in {"primary device type", "device type"}:
            net.device_type = value
        elif key_l == "config methods":
            net.wps_config_methods = value
            methods_lower = value.lower()
            has_pbc = bool(re.search(r"\b0x0*80\b|push\s*button|physical\s*push", methods_lower))
            if has_pbc or parse_method_bitmask(value, 0x0080):
                net.pbc = True
        elif key_l in {"ap setup locked", "ap setup lock", "setup locked"}:
            net.wps_locked = parse_lock_value(value)
        elif key_l == "selected registrar":
            if value.lower().startswith("true") or value.strip() == "1":
                net.extra["selected_registrar"] = True
        elif key_l == "device password id":
            net.extra["device_password_id"] = value
        elif key_l == "uuid":
            net.extra["uuid"] = value
        else:
            normalized_key = key_l.replace(" ", "_")
            net.extra["wps_" + normalized_key] = value
    elif "ap setup locked" in lower:
        net.wps_locked = True
    elif "push button" in lower:
        net.pbc = True


def parse_iw_scan(text: str) -> list["Network"]:
    """Parse `iw dev <iface> scan` output including WPS and RSN information."""
    from .models import Network
    from .wps.routes import vendor_for_bssid

    networks: list[Network] = []
    current: Network | None = None
    section = ""
    rsn_auth: list[str] = []
    rsn_pairwise: list[str] = []

    def flush() -> None:
        nonlocal current, rsn_auth, rsn_pairwise
        if current is None:
            return
        if rsn_auth:
            current.auth = "/".join(dict.fromkeys(rsn_auth))
        if rsn_pairwise:
            current.cipher = "/".join(dict.fromkeys(rsn_pairwise))
        current.vendor = current.manufacturer or vendor_for_bssid(current.bssid)
        networks.append(current)
        current = None
        rsn_auth = []
        rsn_pairwise = []

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        bss_match = re.match(r"^BSS\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", stripped)
        if bss_match:
            flush()
            section = ""
            current = Network(bssid=normalize_bssid(bss_match.group(1)), source="iw")
            continue
        if current is None:
            continue
        if stripped.startswith("freq:"):
            value = stripped.split(":", 1)[1].strip().split()[0] if stripped.split(":", 1)[1].strip() else ""
            try:
                freq = int(float(value))
            except ValueError:
                freq = 0
            if freq:
                current.frequency_mhz = freq
                current.channel, current.band = frequency_to_channel(freq)
            continue
        if stripped.startswith("signal:"):
            match = re.search(r"(-?\d+(?:\.\d+)?)", stripped)
            if match:
                current.signal_dbm = int(round(float(match.group(1))))
            continue
        if stripped.startswith("last seen:"):
            current.last_seen = stripped.split(":", 1)[1].strip()
            continue
        if stripped.startswith("capability:"):
            cap = stripped.split(":", 1)[1].strip()
            lower_cap = cap.lower()
            current.privacy = "privacy" in lower_cap
            current.extra["capability"] = cap
            if "wps" in lower_cap:
                current.wps = True
            continue
        if stripped.startswith("SSID:"):
            current.ssid = decode_ssid(stripped.split(":", 1)[1].lstrip())
            continue
        if stripped.startswith("RSN:"):
            section = "RSN"
            parse_rsn_field(stripped.split(":", 1)[1].strip(), current, rsn_auth, rsn_pairwise)
            continue
        if stripped.startswith("WPA:"):
            section = "WPA"
            parse_wpa_field(stripped.split(":", 1)[1].strip(), current)
            continue
        if stripped.startswith("WPS:"):
            section = "WPS"
            current.wps = True
            parse_wps_field(stripped.split(":", 1)[1].strip(), current)
            continue
        if not stripped:
            continue
        if section in {"RSN", "WPA"}:
            parse_rsn_field(stripped, current, rsn_auth, rsn_pairwise)
        elif section == "WPS":
            parse_wps_field(stripped, current)
    flush()
    return networks


class AndroidWifiControl:
    """Temporarily disables Android's Wi-Fi stack and restores the previous state."""

    def __init__(
        self,
        runner: Runner,
        *,
        log: Callable[[str], None] | None = None,
        poll_interval: float = 0.5,
        wait_timeout: float = 8.0,
    ) -> None:
        self.runner = runner
        self.log = log or (lambda _msg: None)
        self.poll_interval = poll_interval
        self.wait_timeout = wait_timeout
        self.was_on: str | None = None
        self.was_always_scan: str | None = None
        self.disabled_wifi = False
        self.disabled_always_scan = False

    def _setting(self, key: str) -> str | None:
        settings = self.runner.which("settings")
        if not settings:
            return None
        result = self.runner.run([settings, "get", "global", key], timeout=5)
        return result.stdout.strip() if result.ok else None

    def _cmd(self, argv: Sequence[str], timeout: float = 10.0) -> CommandResult:
        if self.runner.detect_root().available:
            return self.runner.run_root(argv, timeout=timeout)
        return self.runner.run(argv, timeout=timeout)

    def _set_wifi_enabled(self, enabled: bool) -> bool:
        action = "enabled" if enabled else "disabled"
        cmd = self.runner.which("cmd")
        if cmd:
            result = self._cmd([cmd, "wifi", "set-wifi-enabled", action])
            if result.ok:
                return True
        svc = self.runner.which("svc")
        if svc:
            result = self._cmd([svc, "wifi", "enable" if enabled else "disable"])
            if result.ok:
                return True
        return False

    def _wait_wifi_state(self, enabled: bool) -> bool:
        target = "1" if enabled else "0"
        deadline = time.monotonic() + self.wait_timeout
        while time.monotonic() < deadline:
            state = self._setting("wifi_on")
            if state == target:
                return True
            time.sleep(self.poll_interval)
        return self._setting("wifi_on") == target

    def disable(self) -> bool:
        """Returns True when Wi-Fi is off (or was already off)."""
        if self.was_on is None:
            self.was_on = self._setting("wifi_on")
            self.was_always_scan = self._setting("wifi_scan_always_enabled")
        if self.was_on not in {"1", "0"}:
            self.log("Android Wi-Fi state is unavailable; continuing without toggling it")
            return True
        if self.was_on == "1":
            if not self._set_wifi_enabled(False):
                self.log("Could not disable Android Wi-Fi automatically")
                return False
            self.disabled_wifi = True
            if not self._wait_wifi_state(False):
                self.log("Android Wi-Fi did not report off within the timeout")
        if self.was_always_scan == "1":
            cmd = self.runner.which("cmd")
            if cmd:
                result = self._cmd(["cmd", "-w", "wifi", "set-scan-always-available", "disabled"])
                if result.ok:
                    self.disabled_always_scan = True
        return True

    def restore(self) -> None:
        if self.disabled_always_scan:
            cmd = self.runner.which("cmd")
            if cmd:
                self._cmd(["cmd", "-w", "wifi", "set-scan-always-available", "enabled"])
            self.disabled_always_scan = False
        if self.disabled_wifi:
            if self._set_wifi_enabled(True):
                self._wait_wifi_state(True)
                self.log("Restored Android Wi-Fi")
            else:
                self.log("Could not restore Android Wi-Fi; enable it from Quick Settings")
            self.disabled_wifi = False
        self.was_on = None
        self.was_always_scan = None

    def __enter__(self) -> "AndroidWifiControl":
        self.disable()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.restore()


class MtkWifiControl:
    """Toggles the MediaTek internal Wi-Fi driver node used by some MTK ROMs."""

    DEVICE = Path("/dev/wmtWifi")

    def __init__(
        self,
        runner: Runner,
        device: Path | None = None,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.runner = runner
        self.device = device or self.DEVICE
        self.log = log or (lambda _msg: None)
        self.activated = False

    def _shell(self, command: str, timeout: float = 8.0) -> CommandResult:
        return self.runner.run_root(["sh", "-c", command], timeout=timeout)

    def activate(self) -> bool:
        path = str(self.device)
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path):
            self.log("Unsafe MediaTek device path")
            return False
        quoted = shlex.quote(path)
        check = self._shell(f"if [ -e {quoted} ]; then echo present; fi", timeout=5)
        if "present" not in check.stdout:
            self.log(f"{path} not present on this ROM; MediaTek toggle skipped")
            return False
        result = self._shell(f"chmod 0664 {quoted} && printf 1 > {quoted}", timeout=6)
        if result.ok:
            self.activated = True
            self.log("Activated MediaTek Wi-Fi interface")
            return True
        self.log(f"MediaTek activation failed: {result.text or 'unknown error'}")
        return False

    def deactivate(self) -> None:
        if not self.activated:
            return
        quoted = shlex.quote(str(self.device))
        result = self._shell(f"printf 0 > {quoted}", timeout=6)
        if result.ok:
            self.log("Deactivated MediaTek Wi-Fi interface")
        self.activated = False


def random_mac(
    rng: random.Random | None = None,
    *,
    keep_vendor: bool = False,
    current: str | None = None,
) -> str:
    generator = rng or random.SystemRandom()
    if keep_vendor and current:
        try:
            normalized = normalize_bssid(current)
            prefix = normalized.split(":")[:3]
            tail = [generator.randrange(256) for _ in range(3)]
            return ":".join(prefix + [f"{b:02X}" for b in tail])
        except ValueError:
            pass
    first = (generator.randrange(256) & 0xFE) | 0x02
    rest = [generator.randrange(256) for _ in range(5)]
    return ":".join(f"{b:02X}" for b in [first, *rest])


def change_mac(
    runner: Runner,
    interface: str,
    mac: str,
    *,
    root: RootAccess | None = None,
) -> tuple[bool, str]:
    root_access = root or runner.detect_root()
    if not root_access.available:
        return False, root_access.detail
    ip = runner.which("ip")
    if not ip:
        return False, "ip command not found"
    steps = [
        [ip, "link", "set", "dev", interface, "down"],
        [ip, "link", "set", "dev", interface, "address", mac],
        [ip, "link", "set", "dev", interface, "up"],
    ]
    for command in steps:
        result = runner.run_root(command, timeout=10)
        if not result.ok:
            return False, result.text or ("command failed: " + " ".join(command))
    return True, f"Interface MAC changed to {mac}"


from .models import Network  # noqa: E402  (type hints above use forward references)
