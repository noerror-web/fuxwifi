from __future__ import annotations

import os
import re
import select
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from ..environment import RootAccess, Runner
from ..utils import strip_ansi
from .pixie import PixieData


class SupplicantError(RuntimeError):
    pass


@dataclass
class WpsState:
    status: str = ""
    last_message: int = 0
    essid: str = ""
    psk: str = ""
    bssid: str = ""
    pixie: PixieData = field(default_factory=PixieData)
    lock_detected: bool = False
    timed_out: bool = False
    detail: str = ""
    debug_tail: list[str] = field(default_factory=list)
    received_messages: list[int] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return self.status == "GOT_PSK" and bool(self.psk)

    @property
    def first_half_valid(self) -> bool:
        return self.last_message >= 6

    @property
    def terminal(self) -> bool:
        return self.status in {"GOT_PSK", "WSC_NACK", "WPS_FAIL"}


class SupplicantDebugParser:
    """Turns wpa_supplicant -K -d output into WPS state and Pixie data."""

    FIELD_MAP = {
        "enrollee nonce": ("pixie", "e_nonce"),
        "dh own public key": ("pixie", "pkr"),
        "dh peer public key": ("pixie", "pke"),
        "authkey": ("pixie", "authkey"),
        "e-hash1": ("pixie", "e_hash1"),
        "e-hash2": ("pixie", "e_hash2"),
    }
    FIELD_RE = re.compile(
        r"(?i)(?:^|\bWPS:\s*\*?\s*)"
        r"(?P<label>Enrollee Nonce|DH own Public Key|DH peer Public Key|AuthKey|E-Hash1|E-Hash2|Network Key|SSID)"
        r"\b[^:]*?hexdump\(len=(?P<len>\d+)\):\s*(?P<hex>[0-9A-Fa-f ]*)\s*$"
    )
    MESSAGE_RE = re.compile(r"(?i)WPS:\s*(?:Building Message|Sending WPS Message|Received WPS Message|Received Message)\s*M(\d+)")
    RECEIVED_RE = re.compile(r"(?i)WPS:\s*Received\s+M(\d+)")
    NACK_RE = re.compile(r"(?i)(?:WPS:\s*Received\s+)?WSC_NACK")
    FAIL_RE = re.compile(r"(?i)WPS-FAIL")
    BSSID_RE = re.compile(r"(?i)(?:Trying to (?:associate|authenticate) with|Associated with|selected BSS)\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})")
    SSID_QUOTED_RE = re.compile(r"(?i)SSID\s*(?:=\s*)?'([^']*)'")
    SSID_TEXT_RE = re.compile(r"(?i)WPS:\s*SSID\s*:\s*(.+?)\s*$")
    HEX_LINE_RE = re.compile(r"^(?:WPS:\s*)?(?:0x)?([0-9A-Fa-f ]+)$")

    def __init__(self) -> None:
        self.state = WpsState()
        self._pending: tuple[str, int, str] | None = None
        self._tail: deque[str] = deque(maxlen=80)

    def reset(self) -> WpsState:
        self.state = WpsState()
        self._pending = None
        self._tail.clear()
        return self.state

    def feed(self, raw_line: str) -> str | None:
        line = strip_ansi(raw_line).rstrip("\r\n")
        if not line:
            return None
        self._tail.append(line)
        self.state.debug_tail = list(self._tail)

        if self._pending is not None:
            pending = self._pending
            candidate = self._extract_hex_continuation(line)
            if candidate is not None:
                kind, expected, collected = pending
                collected += candidate
                if len(collected) >= expected:
                    self._pending = None
                    return self._apply_hex(kind, collected[:expected])
                self._pending = (kind, expected, collected)
                return None
            self._pending = None

        field_match = self.FIELD_RE.search(line)
        if field_match:
            label = re.sub(r"\s+", " ", field_match.group("label").strip()).lower()
            hex_part = re.sub(r"[^0-9A-Fa-f]", "", field_match.group("hex") or "")
            declared_len = int(field_match.group("len"))
            return self._consume_field(label, declared_len, hex_part)

        if "wps:" in line.lower() and "hexdump(len=" in line.lower():
            simple = re.search(
                r"(?i)(Enrollee Nonce|DH own Public Key|DH peer Public Key|AuthKey|E-Hash1|E-Hash2|Network Key|SSID)"
                r"[^:]*?hexdump\(len=(\d+)\):\s*([0-9A-Fa-f ]*)\s*$",
                line,
            )
            if simple:
                label = simple.group(1).lower()
                hex_part = re.sub(r"[^0-9A-Fa-f]", "", simple.group(3) or "")
                return self._consume_field(label, int(simple.group(2)), hex_part)

        msg_match = self.MESSAGE_RE.search(line)
        if msg_match:
            num = int(msg_match.group(1))
            self.state.last_message = max(self.state.last_message, num)
            if "building" in line.lower() or "sending" in line.lower():
                return f"Sending WPS M{num}"
            self.state.received_messages.append(num)
            return f"Received WPS M{num}"

        recv_match = self.RECEIVED_RE.search(line)
        if recv_match:
            num = int(recv_match.group(1))
            self.state.last_message = max(self.state.last_message, num)
            self.state.received_messages.append(num)
            return f"Received WPS M{num}"

        bssid_match = self.BSSID_RE.search(line)
        if bssid_match:
            self.state.bssid = bssid_match.group(1).upper()

        ssid_quoted = self.SSID_QUOTED_RE.search(line)
        if ssid_quoted and not self.state.essid:
            self.state.essid = ssid_quoted.group(1)

        if self.NACK_RE.search(line):
            self.state.status = "WSC_NACK"
            self.state.detail = self.state.detail or "AP rejected the PIN (WSC_NACK)"
            return "WSC_NACK"

        if self.FAIL_RE.search(line):
            lower = line.lower()
            if "lock" in lower:
                self.state.lock_detected = True
            if self.state.status != "WSC_NACK" and self.state.status != "GOT_PSK":
                self.state.status = "WPS_FAIL"
            self.state.detail = self.state.detail or self._extract_fail_detail(line)
            return "WPS-FAIL"

        lower = line.lower()
        if "ap setup locked" in lower or "setup locked" in lower or "wps: ap is locked" in lower:
            self.state.lock_detected = True
            if self.state.status not in {"GOT_PSK", "WSC_NACK"}:
                self.state.status = "WPS_FAIL"
            self.state.detail = "AP reports WPS setup locked"
            return "AP setup locked"

        ssid_text = self.SSID_TEXT_RE.search(line)
        if ssid_text and not self.state.essid:
            self.state.essid = ssid_text.group(1).strip("'\"")
        return None

    def _consume_field(self, label: str, declared_len: int, hex_part: str) -> str | None:
        key = re.sub(r"\s+", " ", label).lower()
        if key == "ssid":
            expected = declared_len * 2
            if len(hex_part) < expected:
                self._pending = ("ssid", expected, hex_part)
                return None
            return self._apply_ssid(hex_part[:expected])
        if key == "network key":
            expected = declared_len * 2
            if len(hex_part) < expected:
                self._pending = ("network_key", expected, hex_part)
                return None
            return self._apply_network_key(hex_part[:expected])
        mapped = self.FIELD_MAP.get(key)
        if not mapped:
            return None
        expected = PixieData.FIELD_BYTES[mapped[1]] * 2
        if len(hex_part) < expected:
            self._pending = (mapped[1], expected, hex_part)
            return None
        return self._apply_hex(mapped[1], hex_part[:expected])

    def _apply_hex(self, name: str, hex_value: str) -> str | None:
        ok = self.state.pixie.set_hex(name, hex_value)
        return f"Captured {name}" if ok else None

    def _apply_ssid(self, hex_value: str) -> str | None:
        try:
            text = bytes.fromhex(hex_value).decode("utf-8", errors="replace")
        except ValueError:
            return None
        if text:
            self.state.essid = text
        return f"SSID: {text}" if text else None

    def _apply_network_key(self, hex_value: str) -> str | None:
        try:
            decoded = bytes.fromhex(hex_value).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            decoded = ""
        if decoded and all(ch.isprintable() for ch in decoded):
            self.state.psk = decoded
        else:
            self.state.psk = hex_value.upper()
        self.state.status = "GOT_PSK"
        self.state.detail = "WPS credential received"
        return "Got WPS credential"

    @staticmethod
    def _extract_hex_continuation(line: str) -> str | None:
        text = line.strip()
        if text.upper().startswith("WPS:"):
            text = text[4:].strip()
        candidate = re.sub(r"[^0-9A-Fa-f]", "", text)
        if not candidate or len(candidate) % 2 != 0:
            return None
        if not SupplicantDebugParser.HEX_LINE_RE.match(line.strip()):
            return None
        return candidate.upper()

    @staticmethod
    def _extract_fail_detail(line: str) -> str:
        match = re.search(r"(?i)(?:msg|config_error|reason|retry)=[^ ]+", line)
        if match:
            return "WPS failed: " + match.group(0)
        return "WPS exchange failed"


class WpsSupplicant:
    """Runs a private wpa_supplicant instance and talks to its control socket."""

    def __init__(
        self,
        runner: Runner,
        interface: str,
        *,
        root: RootAccess | None = None,
        driver: str = "nl80211,wext,hostapd,wired",
        startup_timeout: float = 10.0,
        verbose: bool = False,
        line_callback: Callable[[str], None] | None = None,
    ) -> None:
        self.runner = runner
        self.interface = interface
        self.root = root or runner.detect_root()
        if not self.root.available:
            raise SupplicantError(self.root.detail)
        self.driver = driver
        self.startup_timeout = startup_timeout
        self.verbose = verbose
        self.line_callback = line_callback
        self.workdir: Path | None = None
        self.ctrl_dir: Path | None = None
        self.ctrl_path: Path | None = None
        self.client_path: Path | None = None
        self.conf_path: Path | None = None
        self.proc: subprocess.Popen | None = None
        self.client: socket.socket | None = None
        self._buf = b""
        self._tail: deque[str] = deque(maxlen=120)
        self._eof = False
        self.last_state = WpsState()
        self._start()

    def _start(self) -> None:
        wpa = self.runner.which("wpa_supplicant")
        if not wpa:
            raise SupplicantError(
                "wpa_supplicant is not installed. Run: pkg install root-repo wpa-supplicant"
            )
        workdir = Path(tempfile.mkdtemp(prefix="fuxwifi-"))
        try:
            os.chmod(workdir, 0o700)
        except OSError:
            pass
        self.workdir = workdir
        self.ctrl_dir = workdir / "ctrl"
        self.ctrl_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.ctrl_path = self.ctrl_dir / self.interface
        self.client_path = workdir / "client.sock"
        self.conf_path = workdir / "wpa_supplicant.conf"
        self.conf_path.write_text(
            f"ctrl_interface={self.ctrl_dir}\n"
            "ctrl_interface_group=0\n"
            "update_config=1\n"
            "ap_scan=1\n",
            encoding="utf-8",
        )
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        client.bind(str(self.client_path))
        client.setblocking(False)
        self.client = client
        wpa_args = [
            wpa,
            "-K",
            "-d",
            f"-D{self.driver}",
            "-i",
            self.interface,
            "-c",
            str(self.conf_path),
        ]
        if self.root.method in {"su", "tsu"}:
            argv = [self.root.binary, "-c", "exec " + shlex.join(wpa_args)]
        else:
            argv = self.root.wrap(wpa_args)
        try:
            self.proc = self.runner.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=False)
        except OSError as exc:
            self.cleanup()
            raise SupplicantError(f"Could not start wpa_supplicant: {exc}") from exc
        try:
            self._wait_ready()
        except Exception:
            self.cleanup()
            raise

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + self.startup_timeout
        chmod_done = False
        while time.monotonic() < deadline:
            for line in self._pump(0.08):
                self._tail.append(line)
            if self.ctrl_path and self.ctrl_path.exists():
                if not chmod_done:
                    self.runner.run_root(["chmod", "0666", str(self.ctrl_path)], timeout=5)
                    chmod_done = True
                return
            if self.proc and self.proc.poll() is not None:
                self._drain_after_exit()
                raise SupplicantError(
                    "wpa_supplicant exited during startup. " + self._startup_hint()
                )
        self._drain_after_exit()
        raise SupplicantError(
            f"wpa_supplicant did not create its control socket within {self.startup_timeout:.0f}s. "
            + self._startup_hint()
        )

    def _startup_hint(self) -> str:
        tail = " | ".join(list(self._tail)[-8:])
        lower = tail.lower()
        if "nl80211" in lower or "driver" in lower or "could not" in lower:
            hint = (
                "The driver rejected the generic wpa_supplicant. Try toggling Android Wi-Fi off, "
                "or use --iface-down / --mtk-wifi on MediaTek ROMs."
            )
        elif "wps" in lower and "not supported" in lower:
            hint = "This wpa_supplicant was built without CONFIG_WPS=y."
        elif "rfkill" in lower or "blocked" in lower:
            hint = "Wi-Fi is blocked by rfkill or the Android Wi-Fi stack still owns the interface."
        elif "busy" in lower or "in use" in lower:
            hint = "Another process owns the interface. Disable Android Wi-Fi before starting."
        else:
            hint = "Check that root works, the interface exists, and Android Wi-Fi is disabled."
        return f"{hint} Debug: {tail or 'no output'}"

    def _pump(self, timeout: float) -> list[str]:
        if not self.proc or not self.proc.stdout:
            return []
        fd = self.proc.stdout.fileno()
        try:
            ready, _, _ = select.select([fd], [], [], timeout)
        except (OSError, ValueError):
            self._eof = True
            return []
        if not ready:
            return []
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            self._eof = True
            return []
        if not chunk:
            self._eof = True
            return self._split_buffered(final=True)
        self._buf += chunk
        return self._split_buffered(final=False)

    def _split_buffered(self, final: bool) -> list[str]:
        lines: list[str] = []
        while b"\n" in self._buf:
            raw, self._buf = self._buf.split(b"\n", 1)
            lines.append(raw.decode("utf-8", errors="replace").rstrip("\r"))
        if final and self._buf:
            lines.append(self._buf.decode("utf-8", errors="replace").rstrip("\r"))
            self._buf = b""
        return lines

    def _drain_after_exit(self) -> None:
        if not self.proc:
            return
        try:
            if self.proc.stdout:
                self._eof = True
                data = self.proc.stdout.read() or b""
                if isinstance(data, str):
                    data = data.encode("utf-8", errors="replace")
                self._buf += data
                for line in self._split_buffered(final=True):
                    self._tail.append(line)
        except OSError:
            pass

    def _drain_client(self) -> None:
        if not self.client:
            return
        while True:
            try:
                self.client.recv(4096)
            except (BlockingIOError, OSError):
                break

    def send_command(
        self,
        command: str,
        *,
        timeout: float = 5.0,
        expect_reply: bool = True,
    ) -> str | None:
        if not self.client or not self.ctrl_path:
            raise SupplicantError("wpa_supplicant session is not started")
        self._drain_client()
        try:
            self.client.sendto((command + "\n").encode("utf-8"), str(self.ctrl_path))
        except OSError as exc:
            raise SupplicantError(f"Control socket write failed: {exc}") from exc
        if not expect_reply:
            return None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                ready, _, _ = select.select([self.client], [], [], min(0.1, remaining))
            except (OSError, ValueError) as exc:
                raise SupplicantError(f"Control socket select failed: {exc}") from exc
            if ready:
                try:
                    data = self.client.recv(8192)
                except (BlockingIOError, OSError):
                    continue
                return data.decode("utf-8", errors="replace").strip()
            self._pump(0.0)
        raise SupplicantError(f"No reply from wpa_supplicant for command: {command.split()[0]}")

    def exchange_pin(
        self,
        bssid: str,
        pin: str,
        *,
        timeout: float = 30.0,
        on_event: Callable[[str], None] | None = None,
    ) -> WpsState:
        command = f"WPS_REG {bssid} {pin}".rstrip()
        return self._exchange(command, timeout=timeout, on_event=on_event)

    def exchange_pbc(
        self,
        bssid: str | None = None,
        *,
        timeout: float = 120.0,
        on_event: Callable[[str], None] | None = None,
    ) -> WpsState:
        command = f"WPS_PBC {bssid}".strip() if bssid else "WPS_PBC"
        return self._exchange(command, timeout=timeout, on_event=on_event)

    def _exchange(
        self,
        command: str,
        *,
        timeout: float,
        on_event: Callable[[str], None] | None = None,
    ) -> WpsState:
        parser = SupplicantDebugParser()
        self._discard_pending_output()
        reply = self.send_command(command, timeout=6.0)
        if reply is None or "OK" not in reply.split():
            detail = reply or "no reply"
            if "UNKNOWN COMMAND" in detail.upper():
                detail = "wpa_supplicant was built without WPS support (CONFIG_WPS=y is required)"
            state = WpsState(status="WPS_FAIL", detail=f"wpa_supplicant rejected {command.split()[0]}: {detail}")
            state.debug_tail = list(self._tail)[-40:]
            self.last_state = state
            return state

        deadline = time.monotonic() + max(0.1, timeout)
        timed_out = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            lines = self._pump(min(0.1, remaining))
            for line in lines:
                if not line.strip():
                    continue
                if self.line_callback:
                    self.line_callback(line)
                event = parser.feed(line)
                if event and on_event:
                    on_event(event)
            if parser.state.terminal:
                break
            if self._eof or (self.proc and self.proc.poll() is not None):
                for line in self._drain_remaining():
                    event = parser.feed(line)
                    if event and on_event:
                        on_event(event)
                if not parser.state.terminal:
                    parser.state.status = "WPS_FAIL"
                    parser.state.detail = parser.state.detail or "wpa_supplicant exited during WPS exchange"
                break

        if timed_out:
            try:
                self.send_command("WPS_CANCEL", expect_reply=False)
            except SupplicantError:
                pass
            if not parser.state.terminal:
                parser.state.status = "WPS_FAIL"
                parser.state.detail = f"WPS exchange timed out after {int(timeout)}s"
            parser.state.timed_out = True
        parser.state.debug_tail = list(parser._tail)
        self.last_state = parser.state
        return parser.state

    def _discard_pending_output(self) -> None:
        for line in self._pump(0.04):
            if line.strip():
                self._tail.append(line)

    def _drain_remaining(self) -> list[str]:
        if not self.proc or not self.proc.stdout:
            return []
        try:
            if self.proc.stdout:
                data = self.proc.stdout.read()
                if data:
                    if isinstance(data, str):
                        data = data.encode("utf-8", errors="replace")
                    self._buf += data
        except (OSError, ValueError):
            pass
        lines = self._split_buffered(final=True)
        for line in lines:
            if line.strip():
                self._tail.append(line)
        return lines

    def stop(self) -> None:
        if self.proc is None:
            return
        try:
            if self.ctrl_path and self.ctrl_path.exists():
                self.send_command("WPS_CANCEL", expect_reply=False)
                self.send_command("TERMINATE", expect_reply=False)
        except SupplicantError:
            pass
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and self.proc.poll() is None:
            time.sleep(0.05)
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
        if self.proc.stdout:
            try:
                self.proc.stdout.close()
            except OSError:
                pass
        self.proc = None

    def cleanup(self) -> None:
        self.stop()
        if self.client:
            try:
                self.client.close()
            except OSError:
                pass
            self.client = None
        if self.workdir:
            shutil.rmtree(self.workdir, ignore_errors=True)
            self.workdir = None
        self.ctrl_path = None
        self.ctrl_dir = None
        self.client_path = None
        self.conf_path = None

    def __enter__(self) -> "WpsSupplicant":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.cleanup()
