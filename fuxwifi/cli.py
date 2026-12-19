from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Sequence, TextIO

from . import __version__
from .config import Paths, RuntimeConfig
from .console import Console
from .environment import (
    AndroidInfo,
    Runner,
    discover_interfaces,
    rfkill_status,
    select_interface,
)
from .models import AttackOutcome, CrackResult, Network
from .reports import FORMATS, write_report
from .storage import Database
from .update import UpdateError, apply_update, check_for_update
from .utils import normalize_bssid, utc_now
from .wps import pins
from .wps.engine import EngineError, FuxEngine
from .wps.routes import attack_plan, pixie_score, recommended_command
from .wps.scanner import ScanError, filter_wps, signal_analysis, sort_networks

COMMANDS = (
    "menu",
    "scan",
    "pixie",
    "bruteforce",
    "brute",
    "bf",
    "pbc",
    "auto",
    "autopwn",
    "sessions",
    "results",
    "report",
    "doctor",
    "update",
    "legacy",
    "help",
)

TOOL_NAMES = (
    "su",
    "tsu",
    "sudo",
    "iw",
    "wpa_supplicant",
    "wpa_cli",
    "pixiewps",
    "ip",
    "rfkill",
    "cmd",
    "settings",
    "svc",
    "getprop",
)

_VERBOSE_HELP = argparse.SUPPRESS


# --------------------------------------------------------------------- helpers


class _Tee:
    def __init__(self, first: TextIO, second: TextIO) -> None:
        self.first = first
        self.second = second

    def write(self, data: str) -> int:
        self.first.write(data)
        self.second.write(data)
        return len(data)

    def flush(self) -> None:
        self.first.flush()
        self.second.flush()

    def isatty(self) -> bool:
        try:
            return bool(self.first.isatty())
        except (AttributeError, OSError):
            return False

    @property
    def encoding(self) -> str:
        return getattr(self.first, "encoding", "utf-8")


def _default(value: Any, fallback: Any) -> Any:
    return fallback if value is None else value


def _section(console: Console, title: str) -> None:
    console.write("")
    console.write(console.style(title.upper(), "bold", "cyan") if console.color else title.upper())


def _add_common(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("runtime options")
    group.add_argument("-i", "--interface", help="Wireless interface (default: auto-detect)")
    group.add_argument("--no-colors", action="store_true", help="Disable ANSI colours (also honors NO_COLOR)")
    group.add_argument(
        "--no-wifi-toggle",
        "--dont-touch-settings",
        "--dts",
        dest="no_wifi_toggle",
        action="store_true",
        help="Do not temporarily disable Android Wi-Fi while wpa_supplicant owns the interface",
    )
    group.add_argument("--mtk-wifi", action="store_true", help="Use the MediaTek /dev/wmtWifi control path")
    group.add_argument(
        "--handle-rfkill",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=_VERBOSE_HELP,
    )
    group.add_argument("--iface-down", action="store_true", help="Take the interface down when finished")
    group.add_argument("-M", "--mac-changer", action="store_true", help="Randomise the interface MAC per attempt")
    group.add_argument("--keep-vendor-mac", action="store_true", help="Keep the vendor MAC bytes when randomising")
    group.add_argument("-v", "--verbose", action="store_true", help="Stream wpa_supplicant debug events")
    group.add_argument("-y", "--yes", action="store_true", help="Assume yes for confirmations")
    group.add_argument("-t", "--timeout", type=float, default=None, help="Per-PIN exchange timeout in seconds (default 15)")
    group.add_argument(
        "-T", "--m57-timeout", type=float, default=None, help="First-half probe timeout in seconds (default 5)"
    )
    group.add_argument("-d", "--delay", type=float, default=None, help="Extra delay before each attempt in seconds")
    group.add_argument("--lock-delay", type=float, default=None, help="Wait after a detected WPS lock (default 60)")
    group.add_argument("--fail-wait", type=float, default=None, help="Wait after consecutive M5/M7 failures")
    group.add_argument(
        "-g", "--max-attempts", type=int, default=None,
        help="Stop after this many attempts in this run (0 = unlimited)",
    )
    group.add_argument("-L", "--ignore-locks", action="store_true", help="Keep retrying after WPS lock responses")
    group.add_argument("--json-output", metavar="FILE", help="Append recovered credentials to a JSON list file")
    group.add_argument("--csv-output", metavar="FILE", help="Append recovered credentials to a CSV file")
    group.add_argument("--html-report", action="store_true", help="Write an HTML report after success")
    group.add_argument("--report-format", choices=FORMATS, help="Write a report in this format after success")
    group.add_argument("--write-legacy", action="store_true", help="Append results to legacy stored.csv / stored.txt")


def _build_context(args: argparse.Namespace, *, quiet: bool = False) -> tuple[Any, ...]:
    paths = Paths.default().ensure()
    no_colors = bool(getattr(args, "no_colors", False))
    console = Console(color=not no_colors, quiet=quiet)
    config = RuntimeConfig(
        paths=paths,
        interface=getattr(args, "interface", None),
        wifi_toggle=not bool(getattr(args, "no_wifi_toggle", False)),
        handle_rfkill=bool(getattr(args, "handle_rfkill", True)),
        mtk_wifi=bool(getattr(args, "mtk_wifi", False)),
        iface_down=bool(getattr(args, "iface_down", False)),
        mac_changer=bool(getattr(args, "mac_changer", False)),
        keep_vendor_mac=bool(getattr(args, "keep_vendor_mac", False)),
        verbose=bool(getattr(args, "verbose", False)),
        no_colors=no_colors,
        json_output=bool(getattr(args, "json_output", None)),
        assume_yes=bool(getattr(args, "yes", False)),
        timeout=_default(getattr(args, "timeout", None), 15.0),
        m57_timeout=_default(getattr(args, "m57_timeout", None), 5.0),
        delay=_default(getattr(args, "delay", None), 0.0),
        lock_delay=_default(getattr(args, "lock_delay", None), 60.0),
        fail_wait=_default(getattr(args, "fail_wait", None), 0.0),
        max_attempts=_default(getattr(args, "max_attempts", None), 0),
        ignore_locks=bool(getattr(args, "ignore_locks", False)),
    )
    runner = Runner()
    db = Database(paths.db)
    engine = FuxEngine(runner, db, config, console)
    return paths, console, config, runner, db, engine


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def _network_json(net: Network) -> dict[str, Any]:
    score, reason = pixie_score(net)
    data = net.to_dict()
    data["pixie_score"] = score
    data["pixie_reason"] = reason
    data["recommended_command"] = recommended_command(net)
    return data


def _print_scan_table(console: Console, networks: list[Network]) -> None:
    rows = []
    for net in networks:
        score, _reason = pixie_score(net)
        if not net.wps:
            wps_label = "-"
        elif net.pbc:
            wps_label = "PBC"
        else:
            wps_label = "Yes"
        if net.wps_locked is True:
            lock_label = "Locked"
        elif net.wps_locked is False:
            lock_label = "No"
        else:
            lock_label = "?"
        rows.append(
            [
                net.bssid,
                net.ssid or "<hidden>",
                net.signal_label,
                net.channel_label,
                wps_label,
                lock_label,
                str(score) if net.wps else "-",
                net.vendor_label,
                net.model_name or "-",
            ]
        )
    console.table(
        ["BSSID", "SSID", "Signal", "Ch", "WPS", "Locked", "Score", "Vendor", "Model"],
        rows,
        max_widths=[17, 24, 9, 5, 6, 7, 5, 18, 20],
    )


def _common_argv(args: argparse.Namespace) -> list[str]:
    argv: list[str] = []
    if getattr(args, "interface", None):
        argv += ["--interface", str(args.interface)]
    if getattr(args, "no_colors", False):
        argv.append("--no-colors")
    if getattr(args, "no_wifi_toggle", False):
        argv.append("--no-wifi-toggle")
    if getattr(args, "mtk_wifi", False):
        argv.append("--mtk-wifi")
    if getattr(args, "handle_rfkill", True) is False:
        argv.append("--no-handle-rfkill")
    if getattr(args, "iface_down", False):
        argv.append("--iface-down")
    if getattr(args, "mac_changer", False):
        argv.append("--mac-changer")
    if getattr(args, "keep_vendor_mac", False):
        argv.append("--keep-vendor-mac")
    if getattr(args, "verbose", False):
        argv.append("--verbose")
    if getattr(args, "yes", False):
        argv.append("--yes")
    if getattr(args, "timeout", None) is not None:
        argv += ["--timeout", str(args.timeout)]
    if getattr(args, "m57_timeout", None) is not None:
        argv += ["--m57-timeout", str(args.m57_timeout)]
    if getattr(args, "delay", None) is not None:
        argv += ["--delay", str(args.delay)]
    if getattr(args, "lock_delay", None) is not None:
        argv += ["--lock-delay", str(args.lock_delay)]
    if getattr(args, "fail_wait", None) is not None:
        argv += ["--fail-wait", str(args.fail_wait)]
    if getattr(args, "max_attempts", None) is not None:
        argv += ["--max-attempts", str(args.max_attempts)]
    if getattr(args, "ignore_locks", False):
        argv.append("--ignore-locks")
    if getattr(args, "json_output", None):
        argv += ["--json-output", str(args.json_output)]
    if getattr(args, "csv_output", None):
        argv += ["--csv-output", str(args.csv_output)]
    if getattr(args, "html_report", False):
        argv.append("--html-report")
    if getattr(args, "report_format", None):
        argv += ["--report-format", str(args.report_format)]
    if getattr(args, "write_legacy", False):
        argv.append("--write-legacy")
    return argv


def _make_result(outcome: AttackOutcome, method: str) -> CrackResult:
    return CrackResult(
        bssid=outcome.bssid,
        ssid=outcome.essid or "",
        pin=outcome.pin,
        psk=outcome.psk,
        method=method,
        created_at=utc_now(),
        verified=True,
    )


def _append_outputs(
    console: Console,
    db: Database,
    args: argparse.Namespace,
    outcome: AttackOutcome,
    method: str,
    paths: Paths,
) -> None:
    result: CrackResult | None = None
    for stored in reversed(db.get_results(outcome.bssid)):
        if stored.pin == outcome.pin and stored.psk == outcome.psk:
            result = stored
            break
    if result is None:
        result = _make_result(outcome, method)

    json_path = getattr(args, "json_output", None)
    if json_path:
        path = Path(json_path).expanduser()
        entries: list[Any] = []
        if path.exists() and path.stat().st_size > 0:
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                entries = loaded if isinstance(loaded, list) else [loaded]
            except (OSError, ValueError) as exc:
                console.warn(f"Could not read {path} as JSON ({exc}); replacing it")
        entries.append(result.to_dict())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        console.info(f"Appended credential to {path}")

    csv_path = getattr(args, "csv_output", None)
    if csv_path:
        path = Path(csv_path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        new_file = not path.exists() or path.stat().st_size == 0
        with path.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            if new_file:
                writer.writerow(["bssid", "ssid", "pin", "psk", "method", "created_at"])
            writer.writerow([result.bssid, result.ssid, result.pin, result.psk, result.method, result.created_at])
        try:
            path.chmod(0o600)
        except OSError:
            pass
        console.info(f"Appended credential to {path}")

    if getattr(args, "write_legacy", False):
        txt_path = Path.cwd() / "stored.txt"
        csv_legacy = Path.cwd() / "stored.csv"
        with txt_path.open("a", encoding="utf-8") as handle:
            handle.write(
                f"BSSID: {result.bssid}\nSSID: {result.ssid}\nPIN: {result.pin}\nPSK: {result.psk}\n\n"
            )
        new_legacy = not csv_legacy.exists() or csv_legacy.stat().st_size == 0
        with csv_legacy.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            if new_legacy:
                writer.writerow(["bssid", "ssid", "pin", "psk"])
            writer.writerow([result.bssid, result.ssid, result.pin, result.psk])
        console.info(f"Wrote legacy result files {txt_path} and {csv_legacy}")

    report_format = getattr(args, "report_format", None)
    if getattr(args, "html_report", False) or report_format:
        fmt = report_format or "html"
        report_path = write_report(db, fmt=fmt, reports_dir=paths.reports)
        console.info(f"Report written to {report_path}")


def _finalize_attack(
    console: Console,
    db: Database,
    args: argparse.Namespace,
    outcome: AttackOutcome,
    method: str,
    paths: Paths,
) -> int:
    if outcome.success:
        console.success(f"Recovered credentials for {outcome.bssid} {outcome.essid or '<hidden>'}")
        console.write(f"    PIN: {outcome.pin or '<empty>'}")
        console.write(f"    PSK: {outcome.psk}")
        _append_outputs(console, db, args, outcome, method, paths)
        return 0
    if outcome.status == "STOPPED":
        message = outcome.message or ""
        if "already" in message.lower() and "finished" in message.lower():
            console.error(message)
            return 1
        console.warn(message or f"Stopped after {outcome.attempts} attempt(s). Re-run the same command to resume.")
        return 0
    if outcome.locked:
        console.error(outcome.message or "The AP locked WPS. Wait, then resume or try --lock-delay.")
        return 1
    console.error(outcome.message or f"Attack failed ({outcome.status})")
    if outcome.timed_out:
        console.info("Hint: try a larger --timeout, or --no-wifi-toggle if Android Wi-Fi is holding the interface.")
    return 1


# -------------------------------------------------------------------- commands


def _run_scan(args: argparse.Namespace) -> int:
    _paths, console, config, runner, _db, engine = _build_context(args, quiet=bool(args.json))
    if args.analyze:
        iface = engine.resolve_interface(args.interface)

        def collect() -> list[Any]:
            return signal_analysis(
                runner,
                iface.name,
                samples=args.samples,
                interval=args.interval,
                timeout=config.timeout,
                wps_only=args.wps_only,
            )

        try:
            stats = collect()
        except ScanError as first_error:
            root = runner.detect_root()
            if not (config.wifi_toggle and bool(getattr(engine.android, "is_android", False)) and root.available):
                raise EngineError(str(first_error)) from first_error
            console.info("System Wi-Fi is holding the interface; toggling briefly for signal analysis")
            with engine.prepared_device(iface, mac_changer=False):
                stats = collect()
        if args.json:
            payload = []
            for stat in stats:
                item = asdict(stat)
                item["stable"] = stat.stable
                payload.append(item)
            _print_json(payload)
            return 0
        if not stats:
            console.warn("No networks observed during signal analysis")
            return 0
        rows = [
            [
                stat.bssid,
                stat.ssid or "<hidden>",
                str(stat.samples),
                f"{stat.minimum} dBm",
                f"{stat.maximum} dBm",
                f"{stat.average:.1f} dBm",
                f"{stat.jitter:.1f} dB",
                "yes" if stat.stable else "no",
            ]
            for stat in stats
        ]
        console.info(f"Signal analysis: {len(stats)} network(s), {args.samples} sample(s)")
        console.table(
            ["BSSID", "SSID", "Samples", "Min", "Max", "Avg", "Jitter", "Stable"],
            rows,
            max_widths=[17, 24, 7, 9, 9, 11, 8, 6],
        )
        return 0

    networks = engine.scan(
        args.interface,
        trigger=not args.no_trigger,
        timeout=config.timeout,
        toggle_on_busy=config.wifi_toggle,
        save=not args.no_save,
    )
    if args.wps_only:
        networks = filter_wps(networks)
    networks = sort_networks(networks, args.sort, reverse=args.reverse)
    if args.json:
        _print_json([_network_json(net) for net in networks])
        return 0
    if not networks:
        console.warn("No networks found")
        return 0
    console.info(f"{len(networks)} network(s) visible on {engine.resolve_interface(args.interface).name}")
    _print_scan_table(console, networks)
    wps_count = sum(1 for net in networks if net.wps)
    console.info(f"{wps_count} network(s) advertise WPS. Scores are heuristics, not guarantees.")
    return 0


def _run_pixie(args: argparse.Namespace) -> int:
    paths, console, _config, _runner, db, engine = _build_context(args)
    initial_pin = args.pin
    if initial_pin is not None:
        initial_pin = pins.parse_pin(initial_pin)
    outcome = engine.pixie(
        args.bssid,
        interface=args.interface,
        initial_pin=initial_pin,
        default_pins=args.default_pins,
        force=args.pixie_force,
        show_cmd=args.show_pixie_cmd,
        resume=not args.fresh,
        timeout=args.timeout,
    )
    return _finalize_attack(console, db, args, outcome, "pixie", paths)


def _run_bruteforce(args: argparse.Namespace) -> int:
    paths, console, config, _runner, db, engine = _build_context(args)
    first_half = args.first_half
    full_pin = None
    if args.pin is not None:
        text = args.pin.strip()
        if first_half is not None:
            raise EngineError("Use either --pin or --first-half, not both")
        if len(text) == 4:
            first_half = pins.parse_first_half(text)
        else:
            full_pin = pins.parse_pin(text)
    probe_timeout = min(config.timeout, config.m57_timeout)
    outcome = engine.bruteforce(
        args.bssid,
        interface=args.interface,
        first_half=first_half,
        start_first=args.start_first,
        start_second=args.start_second,
        fresh=args.fresh,
        timeout=config.timeout,
        probe_timeout=probe_timeout,
        delay=config.delay,
        lock_delay=config.lock_delay,
        fail_wait=config.fail_wait,
        ignore_locks=config.ignore_locks,
        max_attempts=config.max_attempts,
        full_pin=full_pin,
    )
    return _finalize_attack(console, db, args, outcome, "bruteforce", paths)


def _run_pbc(args: argparse.Namespace) -> int:
    paths, console, _config, _runner, db, engine = _build_context(args)
    timeout = args.timeout if args.timeout is not None else 120.0
    outcome = engine.pbc(
        args.bssid,
        interface=args.interface,
        timeout=timeout,
    )
    return _finalize_attack(console, db, args, outcome, "pbc", paths)


def _run_auto(args: argparse.Namespace) -> int:
    paths, console, _config, _runner, db, engine = _build_context(args, quiet=bool(args.json))
    if args.json and not args.dry_run and not args.yes:
        raise EngineError("--json with auto requires --dry-run or --yes")
    if not args.dry_run and not args.yes and not console.confirm(
        "Start the automated audit on eligible WPS targets? Only continue on networks you may test.",
        default=False,
    ):
        console.warn("Cancelled. Pass --yes for non-interactive runs.")
        return 0
    if args.yes:
        engine.config.assume_yes = True
    outcomes = engine.auto(
        interface=args.interface,
        signal=args.signal,
        max_targets=args.max_targets,
        dry_run=args.dry_run,
        reset=args.reset,
        timeout=args.auto_timeout,
        pin_timeout=args.auto_pin_timeout,
    )
    if args.json:
        _print_json([outcome.to_dict() for outcome in outcomes])
        return 0
    if not outcomes:
        return 0
    console.write("")
    console.info(f"Auto audit finished: {len(outcomes)} target(s) processed")
    rows = []
    for outcome in outcomes:
        result_label = (outcome.pin or "<empty>") if outcome.success else "-"
        rows.append(
            [
                outcome.bssid,
                outcome.essid or "<hidden>",
                outcome.status,
                str(outcome.attempts),
                result_label,
                outcome.message or "",
            ]
        )
    console.table(
        ["BSSID", "SSID", "Status", "Attempts", "PIN", "Detail"],
        rows,
        max_widths=[17, 20, 9, 8, 10, 32],
    )
    for outcome in outcomes:
        if outcome.success:
            console.success(
                f"{outcome.bssid} {outcome.essid or ''} PIN {outcome.pin or '<empty>'} PSK {outcome.psk}"
            )
    return 0


def _session_progress(session: Any) -> str:
    if session.kind != "bruteforce":
        pin = session.state.get("pin", "") if isinstance(session.state, dict) else ""
        return f"pin {pin}" if pin else "-"
    state = session.state if isinstance(session.state, dict) else {}
    phase = str(state.get("phase", "first"))
    if phase == "second":
        return f"{state.get('first_half', '?')}: {state.get('next_second', 0)}/1000"
    return f"first {state.get('next_first', 0)}/10000"


def _run_sessions(args: argparse.Namespace) -> int:
    _paths, console, _config, _runner, db, engine = _build_context(
        args, quiet=bool(getattr(args, "json", False))
    )
    action = getattr(args, "action", "list") or "list"
    json_mode = bool(getattr(args, "json", False))
    bssid_arg = getattr(args, "bssid", None)
    bssid = normalize_bssid(bssid_arg) if bssid_arg else None

    if action == "list":
        sessions = db.list_sessions()
        if json_mode:
            _print_json([session.to_dict() for session in sessions])
            return 0
        if not sessions:
            console.info("No saved sessions.")
            return 0
        rows = [
            [
                session.bssid,
                session.kind,
                session.status,
                session.interface,
                str(session.attempts),
                session.updated_at or "-",
                _session_progress(session),
            ]
            for session in sessions
        ]
        console.table(
            ["BSSID", "Kind", "Status", "Interface", "Attempts", "Updated (UTC)", "Progress"],
            rows,
            max_widths=[17, 10, 10, 11, 8, 20, 24],
        )
        return 0

    if not bssid:
        console.error(f"sessions {action} needs a BSSID")
        return 2

    matching = [session for session in db.list_sessions() if session.bssid == bssid]
    if action == "show":
        if json_mode:
            _print_json([session.to_dict() for session in matching])
            return 0
        if not matching:
            console.warn(f"No saved sessions for {bssid}")
            return 1
        for session in matching:
            console.write(console.style(f"{session.kind} · {session.bssid}", "bold"))
            console.write(f"  status     {session.status}")
            console.write(f"  interface  {session.interface}")
            console.write(f"  attempts   {session.attempts}")
            console.write(f"  created    {session.created_at or '-'}")
            console.write(f"  updated    {session.updated_at or '-'}")
            state_text = json.dumps(session.state, indent=2, default=str).replace("\n", "\n             ")
            console.write(f"  state      {state_text}")
        return 0

    if action == "delete":
        if not matching:
            console.info(f"No saved sessions for {bssid}")
            return 0
        if not args.yes and not console.confirm(
            f"Delete {len(matching)} saved session(s) for {bssid}?", default=False
        ):
            console.warn("Cancelled")
            return 0
        for session in matching:
            db.delete_session(session.kind, session.bssid)
        console.success(f"Deleted saved sessions for {bssid}")
        return 0

    if action == "resume":
        brute = db.get_session("bruteforce", bssid)
        pixie = db.get_session("pixie", bssid)
        auto = db.get_session("auto", bssid)
        paths = Paths.default().ensure()
        if brute is not None and brute.status != "done":
            outcome = engine.bruteforce(
                bssid,
                interface=args.interface,
                fresh=False,
                timeout=None,
                probe_timeout=None,
                delay=None,
                lock_delay=None,
                fail_wait=None,
                ignore_locks=False,
                max_attempts=engine.config.max_attempts or None,
            )
            return _finalize_attack(console, db, args, outcome, "bruteforce", paths)
        if pixie is not None and pixie.status != "done":
            outcome = engine.pixie(
                bssid,
                interface=args.interface,
                resume=True,
                timeout=None,
            )
            return _finalize_attack(console, db, args, outcome, "pixie", paths)
        if auto is not None:
            console.info(
                f"{bssid} has an auto-audit record ({auto.status}). Re-run `fuxwifi auto` to scan again."
            )
            return 0
        console.error(f"No resumable session for {bssid}")
        return 1

    console.error(f"Unknown sessions action: {action}")
    return 2


def _run_results(args: argparse.Namespace) -> int:
    _paths, console, _config, _runner, db, _engine = _build_context(args, quiet=bool(args.json))
    bssid = normalize_bssid(args.bssid) if args.bssid else None
    results = db.get_results(bssid=bssid)
    if args.json:
        _print_json([result.to_dict() for result in results])
        return 0
    if not results:
        console.info("No recovered credentials stored yet.")
        return 0
    rows = [
        [
            result.bssid,
            result.ssid or "<hidden>",
            result.pin or "<empty>",
            result.psk,
            result.method,
            result.created_at,
        ]
        for result in results
    ]
    console.table(
        ["BSSID", "SSID", "PIN", "PSK", "Method", "Created (UTC)"],
        rows,
        max_widths=[17, 22, 10, 18, 11, 20],
    )
    return 0


def _run_report(args: argparse.Namespace) -> int:
    paths, console, _config, _runner, db, _engine = _build_context(args)
    path = write_report(
        db,
        fmt=args.format,
        output=args.output,
        reports_dir=paths.reports,
    )
    console.success(f"Report written to {path}")
    return 0


def _tool_version(runner: Runner, name: str, path: str) -> str:
    args: list[str]
    if name == "wpa_supplicant":
        args = ["-v"]
    elif name in {"iw", "pixiewps", "wpa_cli"}:
        args = ["--version"]
    else:
        return ""
    try:
        result = runner.run([path, *args], timeout=3)
    except Exception:
        return ""
    text = (result.stdout or result.stderr or "").strip()
    if not result.ok and name in {"iw", "pixiewps", "wpa_cli"}:
        try:
            result = runner.run([path, "-v"], timeout=3)
            text = (result.stdout or result.stderr or "").strip()
        except Exception:
            return ""
    first_line = text.splitlines()[0].strip() if text else ""
    return first_line[:80]


def _run_doctor(args: argparse.Namespace) -> int:
    paths, console, config, runner, _db, engine = _build_context(args, quiet=bool(args.json))
    android = engine.android
    chipset = engine.chipset
    root = runner.detect_root()
    tools: dict[str, dict[str, Any]] = {}
    for name in TOOL_NAMES:
        path = runner.which(name)
        entry: dict[str, Any] = {"path": path, "found": bool(path)}
        if path and name in {"iw", "wpa_supplicant", "wpa_cli", "pixiewps"}:
            version = _tool_version(runner, name, path)
            if version:
                entry["version"] = version
        tools[name] = entry
    try:
        interfaces = discover_interfaces(runner)
    except Exception as exc:
        interfaces = []
        console.debug(f"Interface discovery error: {exc}")
    preferred = args.interface or config.interface
    selected = None
    selection_error = ""
    try:
        selected = select_interface(interfaces, preferred)
    except ValueError as exc:
        selection_error = str(exc)
    rfkill = rfkill_status(runner)
    soft_blocked = int(rfkill.get("soft", 0) or 0) > 0
    hard_blocked = int(rfkill.get("hard", 0) or 0) > 0

    checks = {
        "root": bool(root.available),
        "android": bool(android.is_android),
        "iw": bool(tools["iw"]["found"]),
        "wpa_supplicant": bool(tools["wpa_supplicant"]["found"]),
        "interface": selected is not None,
        "rfkill_unblocked": not (soft_blocked or hard_blocked),
    }
    ready = all(
        [
            checks["root"],
            checks["iw"],
            checks["wpa_supplicant"],
            checks["interface"],
            checks["rfkill_unblocked"],
        ]
    )
    pixie_ready = ready and bool(tools["pixiewps"]["found"])

    recommendations: list[str] = []
    if not root.available:
        recommendations.append(
            "Root is required: grant superuser in Magisk, KernelSU or APatch and confirm `su -c id` works in Termux."
        )
    if not checks["android"]:
        recommendations.append(
            "This does not look like Android/Termux. You can still test parsers and reports, but scanning needs nl80211."
        )
    if not checks["iw"]:
        recommendations.append("Install iw: `pkg install iw`.")
    if not checks["wpa_supplicant"]:
        recommendations.append(
            "Install wpa_supplicant: `pkg install root-repo && pkg install wpa-supplicant`."
        )
    if not tools["pixiewps"]["found"]:
        recommendations.append(
            "Install pixiewps for Pixie Dust: `pkg install root-repo && pkg install pixiewps`."
        )
    if selection_error:
        recommendations.append(selection_error + ".")
    if not interfaces:
        recommendations.append(
            "No wireless interface was found. Check that Wi-Fi is on and that root can list /sys/class/net."
        )
    if hard_blocked:
        recommendations.append("Wi-Fi is hard-blocked by rfkill; check hardware switch or firmware state.")
    if soft_blocked:
        recommendations.append(
            "Wi-Fi is soft-blocked; run `rfkill unblock wifi` or let FuxWiFi unblock it (default)."
        )
    vendor = getattr(chipset, "vendor", "")
    if android.is_android and vendor in {"mediatek", "unisoc", "hisilicon"}:
        recommendations.append(
            f"Chipset is {getattr(chipset, 'label', vendor)}; vendor Wi-Fi drivers often need --mtk-wifi or lack nl80211 WPS support."
        )
    if android.is_android and vendor == "unknown":
        recommendations.append(
            "Chipset was not identified; if exchanges fail, check whether the driver exposes nl80211 WPS commands."
        )
    if ready and not recommendations:
        recommendations.append("Environment looks ready for WPS auditing on networks you are authorised to test.")

    android_summary = {
        "is_android": bool(android.is_android),
        "manufacturer": getattr(android, "manufacturer", ""),
        "model": getattr(android, "model", ""),
        "device": getattr(android, "device", ""),
        "release": getattr(android, "release", ""),
        "sdk": getattr(android, "sdk", ""),
        "abi": getattr(android, "abi", ""),
        "label": android.api_label,
    }
    chipset_summary = {
        "vendor": getattr(chipset, "vendor", ""),
        "name": getattr(chipset, "name", ""),
        "label": chipset.label,
        "confidence": getattr(chipset, "confidence", ""),
        "source": getattr(chipset, "source", ""),
    }
    report = {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "android": android_summary,
        "chipset": chipset_summary,
        "root": {
            "available": bool(root.available),
            "method": getattr(root, "method", ""),
            "binary": getattr(root, "binary", ""),
            "detail": getattr(root, "detail", ""),
        },
        "tools": tools,
        "interfaces": [asdict(iface) for iface in interfaces],
        "interface": selected.name if selected is not None else None,
        "rfkill": rfkill,
        "checks": checks,
        "ready": ready,
        "pixie_ready": pixie_ready,
        "recommendations": recommendations,
        "paths": {
            "home": str(paths.home),
            "db": str(paths.db),
            "reports": str(paths.reports),
        },
    }
    if args.json:
        _print_json(report)
        return 0 if ready else 1

    console.banner(__version__)
    _section(console, "Environment")
    console.write(
        f"  FuxWiFi {__version__} · Python {platform.python_version()} · {platform.system()} {platform.release()}"
    )
    console.write(f"  Data directory  {paths.home}")
    _section(console, "Device")
    console.write(f"  Android         {'yes' if android.is_android else 'no (non-Android host)'}")
    console.write(f"  Device          {android.device_label}")
    console.write(
        f"  Android build   {android.release or '-'} (SDK {android.sdk if android.sdk is not None else '-'}, {android.abi or '-'})"
    )
    console.write(f"  Chipset         {chipset.label}")
    root_label = f"yes · {root.method}" if root.available else "no"
    console.write(f"  Root            {root_label}")
    _section(console, "Interfaces")
    if interfaces:
        rows = [
            [
                iface.name,
                getattr(iface, "mac", "") or "-",
                getattr(iface, "type", "") or "-",
                "yes" if getattr(iface, "is_wireless", False) else "no",
            ]
            for iface in interfaces
        ]
        console.table(["Name", "MAC", "Type", "Wireless"], rows)
    else:
        console.write("  No wireless interfaces detected.")
    console.write(
        f"  Selected        {selected.name if selected is not None else 'none'}"
        + (" (preferred interface not found)" if selection_error else "")
    )
    console.write(
        f"  rfkill          soft={rfkill.get('soft', 0)} hard={rfkill.get('hard', 0)}"
        + (" (tool missing)" if not tools.get("rfkill", {}).get("found") else "")
    )
    _section(console, "Tools")
    tool_rows = []
    for name in TOOL_NAMES:
        entry = tools[name]
        tool_rows.append([name, entry.get("path") or "missing", entry.get("version", "-")])
    console.table(["Tool", "Path", "Version"], tool_rows, max_widths=[15, 40, 32])
    _section(console, "Checks")
    for key, value in checks.items():
        console.write(f"  {'[ok]  ' if value else '[fail]'} {key}")
    console.write(f"  Audit ready: {'yes' if ready else 'no'} · Pixie ready: {'yes' if pixie_ready else 'no'}")
    _section(console, "Recommendations")
    for line in recommendations:
        console.write(f"  - {line}")
    return 0 if ready else 1


def _run_update(args: argparse.Namespace) -> int:
    _paths, console, _config, _runner, _db, _engine = _build_context(args)
    if args.apply:
        info, applied = apply_update(force=bool(args.force))
        console.write(f"  Current  {info.current}")
        console.write(f"  Latest   {info.latest}")
        console.write(f"  Source   {info.source}")
        if info.release_url:
            console.write(f"  Release  {info.release_url}")
        if applied:
            console.success(
                f"Updated FuxWiFi to {info.latest} in the active install directory. Restart fuxwifi to use it."
            )
        else:
            console.info(f"No update applied; running {info.current} (latest is {info.latest}).")
        return 0
    info = check_for_update()
    console.write(f"  Current  {info.current}")
    console.write(f"  Latest   {info.latest}")
    console.write(f"  Source   {info.source}")
    if info.release_url:
        console.write(f"  Release  {info.release_url}")
    if info.available:
        console.info("Update available. Run `fuxwifi update --apply` to install it.")
    else:
        console.success("FuxWiFi is up to date.")
    return 0


# ---------------------------------------------------------------------- legacy


def _legacy_algorithm_table(console: Console, bssid: str | None = None) -> int:
    rows = []
    for algorithm in pins.ALGORITHM_IDS:
        if algorithm == "pinEmpty":
            kind = "static"
        elif algorithm in pins.DYNAMIC_ALGOS:
            kind = "dynamic"
        elif algorithm == "pinCisco":
            kind = "common"
        else:
            kind = "static"
        try:
            example = pins.generate_pin(algorithm, bssid) if bssid else "-"
        except Exception:
            example = "-"
        rows.append([algorithm, pins.algorithm_name(algorithm), kind, example or "<empty>"])
    console.table(
        ["Algorithm", "Label", "Kind", "PIN" + (f" for {bssid}" if bssid else "")],
        rows,
        max_widths=[18, 34, 8, 14],
    )
    console.info(
        "Supported chipsets: Qualcomm, Google Tensor, Samsung Exynos, MediaTek, Unisoc and HiSilicon Kirin "
        "(driver WPS support varies; run `fuxwifi doctor`)."
    )
    return 0


def _legacy_check_vuln(args: argparse.Namespace) -> int:
    _paths, console, config, _runner, db, engine = _build_context(args)
    bssid = normalize_bssid(args.bssid)
    network = db.get_target_network(bssid)
    if network is None or args.reverse_scan:
        console.info("Target is not in scan history; scanning now")
        networks = engine.scan(
            args.interface, timeout=config.timeout, toggle_on_busy=config.wifi_toggle
        )
        network = next((net for net in networks if net.bssid == bssid), None)
    if network is None:
        console.error(f"BSSID {bssid} was not found in the scan or saved targets")
        return 1
    score, reason = pixie_score(network)
    _section(console, f"Vulnerability check · {network.bssid}")
    console.write(f"  SSID      {network.ssid or '<hidden>'}")
    console.write(f"  Signal    {network.signal_label}")
    console.write(f"  WPS       {'yes' if network.wps else 'no'}")
    locked = "locked" if network.wps_locked is True else ("not locked" if network.wps_locked is False else "unknown")
    console.write(f"  Locked    {locked}")
    console.write(f"  Pixie     {score}/100 (heuristic) — {reason or 'no strong signals'}")
    plan = attack_plan(network)
    if plan:
        console.table(
            ["Approach", "Command", "Time", "Note"],
            [[item["name"], item["command"], item["time"], item["note"]] for item in plan],
            max_widths=[24, 46, 10, 42],
        )
    candidates = pins.suggested_candidates(bssid)
    if candidates:
        console.table(
            ["Suggested PIN", "Algorithm", "Source"],
            [[cand.pin or "<empty>", cand.name, cand.source] for cand in candidates[:8]],
            max_widths=[14, 30, 12],
        )
    return 0


def _handle_legacy(args: argparse.Namespace) -> int:
    common = _common_argv(args)
    if args.list_sessions:
        return main(["sessions", "list", *common])
    if args.resume_session:
        return main(["sessions", "resume", args.resume_session, *common])
    if args.pixie_list or args.list_all_models:
        _paths, console, *_ = _build_context(args)
        return _legacy_algorithm_table(console, args.bssid)
    if args.signal_analysis:
        return main(["scan", "--analyze", *common])
    if args.check_vuln:
        return _legacy_check_vuln(args)

    if args.loop or args.recurring_delay or args.vuln_list or args.auto_vuln_list:
        _paths, console, *_ = _build_context(args)
        skipped = []
        if args.loop:
            skipped.append("--loop")
        if args.recurring_delay:
            skipped.append("--recurring-delay")
        if args.vuln_list:
            skipped.append("--vuln-list")
        if args.auto_vuln_list:
            skipped.append("--auto-vuln-list")
        console.warn(
            "v2 does not run recurring scans or legacy vendor-list files; ignoring "
            + ", ".join(skipped)
            + " (use `fuxwifi auto` or a shell loop instead)"
        )

    if args.detect_weak_algo and not (args.pixie_dust or args.bruteforce or args.auto or args.pbc):
        _paths, console, *_ = _build_context(args)
        if not args.bssid:
            console.error("--detect-weak-algo needs --bssid")
            return 2
        bssid = normalize_bssid(args.bssid)
        console.info(f"Generated WPS PIN candidates for {bssid} (cached locally, no traffic sent)")
        return _legacy_algorithm_table(console, bssid)

    if args.auto:
        argv = ["auto", "--yes", *common]
        if args.auto_signal is not None:
            argv += ["--signal", str(args.auto_signal)]
        if args.auto_timeout is not None:
            argv += ["--auto-timeout", str(args.auto_timeout)]
        if args.auto_pin_timeout is not None:
            argv += ["--auto-pin-timeout", str(args.auto_pin_timeout)]
        if args.auto_reset:
            argv.append("--reset")
        return main(argv)

    if args.pbc:
        argv = ["pbc"]
        if args.bssid:
            argv += ["--bssid", args.bssid]
        return main([*argv, *common])

    if args.bruteforce:
        if not args.bssid:
            _build_context(args)[1].error("Bruteforce needs --bssid")
            return 2
        argv = ["bruteforce", "--bssid", args.bssid]
        if args.pin is not None:
            text = args.pin.strip()
            if len(text) == 4:
                argv += ["--first-half", text]
            else:
                argv += ["--pin", args.pin]
        return main([*argv, *common])

    if args.pixie_dust or args.pin is not None:
        if not args.bssid:
            _build_context(args)[1].error("Pixie Dust needs --bssid")
            return 2
        argv = ["pixie", "--bssid", args.bssid]
        pin = args.pin
        if pin is None and args.pin_algo:
            bssid = normalize_bssid(args.bssid)
            pin = pins.generate_pin(args.pin_algo, bssid)
        if pin is not None and pin.strip() != "":
            argv += ["--pin", pin]
        if args.pixie_force:
            argv.append("--pixie-force")
        if args.show_pixie_cmd:
            argv.append("--show-pixie-cmd")
        return main([*argv, *common])

    if args.pin_algo:
        _build_context(args)[1].warn("--pin-algo has no effect on a scan")
    argv = ["scan"]
    if args.reverse_scan:
        argv.append("--reverse")
    return main([*argv, *common])


# ---------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fuxwifi",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "FuxWiFi 2 — a fast, auditable WPS audit toolkit for rooted Android/Termux.\n"
            "Use only on wireless networks you own or have explicit permission to test."
        ),
        epilog=(
            "Examples:\n"
            "  fuxwifi menu\n"
            "  fuxwifi doctor\n"
            "  fuxwifi scan --wps-only --sort score\n"
            "  fuxwifi pixie --bssid AA:BB:CC:DD:EE:FF\n"
            "  fuxwifi bruteforce --bssid AA:BB:CC:DD:EE:FF\n"
            "  fuxwifi pixie --bssid AA:BB:CC:DD:EE:FF --json-output results.json\n"
            "\nLegacy WiFuX flags still work: fuxwifi -b <bssid> -K"
        ),
    )
    parser.add_argument("--version", action="version", version=f"fuxwifi {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_menu = sub.add_parser("menu", help="Interactive numbered menu")
    p_menu.set_defaults(func=_run_menu_command)

    p_scan = sub.add_parser("scan", help="Scan nearby networks and score WPS targets")
    _add_common(p_scan)
    p_scan.add_argument("--wps-only", action="store_true", help="Only show networks advertising WPS")
    p_scan.add_argument("--sort", choices=("score", "signal", "ssid", "bssid"), default="score", help="Sort order")
    p_scan.add_argument("--reverse", action="store_true", help="Reverse the sort order")
    p_scan.add_argument("--no-trigger", action="store_true", help="Use the scan cache instead of triggering")
    p_scan.add_argument("--no-save", action="store_true", help="Do not store scan results in the database")
    p_scan.add_argument("--json", action="store_true", help="Print JSON")
    p_scan.add_argument("--analyze", action="store_true", help="Measure signal stability over multiple samples")
    p_scan.add_argument("--samples", type=int, default=3, help="Samples for --analyze (default 3)")
    p_scan.add_argument("--interval", type=float, default=1.0, help="Seconds between --analyze samples (default 1.0)")
    p_scan.set_defaults(func=_run_scan)

    p_pixie = sub.add_parser("pixie", help="Pixie Dust attack (offline key recovery from M1/M2)")
    _add_common(p_pixie)
    p_pixie.add_argument("-b", "--bssid", required=True, help="Target BSSID (AA:BB:CC:DD:EE:FF)")
    p_pixie.add_argument("-p", "--pin", help="Specific PIN to try (7/8 digits or empty)")
    p_pixie.add_argument("--default-pins", action="store_true", help="Try vendor defaults and all generated PINs")
    p_pixie.add_argument("-F", "--pixie-force", action="store_true", help="Pass --force to pixiewps")
    p_pixie.add_argument("-X", "--show-pixie-cmd", action="store_true", help="Print the pixiewps command")
    p_pixie.add_argument("--fresh", action="store_true", help="Ignore a saved pending pixie session")
    p_pixie.set_defaults(func=_run_pixie)

    for name, aliases in (("bruteforce", ["brute", "bf"]),):
        p_brute = sub.add_parser(
            name,
            aliases=aliases,
            help="Resumable online WPS PIN bruteforce",
        )
        _add_common(p_brute)
        p_brute.add_argument("-b", "--bssid", required=True, help="Target BSSID (AA:BB:CC:DD:EE:FF)")
        p_brute.add_argument("-p", "--pin", help="4-digit first half, or a 7/8-digit PIN for a single attempt")
        p_brute.add_argument("--first-half", help="Known 4-digit first half of the PIN")
        p_brute.add_argument("--start-first", type=int, default=0, help="First value for the first-half sweep (0-9999)")
        p_brute.add_argument("--start-second", type=int, default=0, help="First value for the second-half sweep (0-999)")
        p_brute.add_argument("--fresh", action="store_true", help="Discard a saved brute-force session and start over")
        p_brute.set_defaults(func=_run_bruteforce)

    p_pbc = sub.add_parser("pbc", help="Push-button connect attempt")
    _add_common(p_pbc)
    p_pbc.add_argument("-b", "--bssid", help="Target BSSID (optional)")
    p_pbc.set_defaults(func=_run_pbc)

    for name, aliases in (("auto", ["autopwn"]),):
        p_auto = sub.add_parser(
            name,
            aliases=aliases,
            help="Scan, rank and Pixie-audit eligible WPS targets",
        )
        _add_common(p_auto)
        p_auto.add_argument("--signal", type=int, help="Minimum signal in dBm (default -85)")
        p_auto.add_argument("--max-targets", type=int, help="Maximum targets to try (0 = all)")
        p_auto.add_argument("--dry-run", action="store_true", help="Show the ranked plan without touching the radio")
        p_auto.add_argument("--reset", action="store_true", help="Clear previous auto-audit records first")
        p_auto.add_argument("--auto-timeout", type=float, help="Per-target Pixie timeout (default 30s)")
        p_auto.add_argument("--auto-pin-timeout", type=float, help="PIN verification timeout (default 12s)")
        p_auto.add_argument("--json", action="store_true", help="Print outcomes as JSON")
        p_auto.set_defaults(func=_run_auto)

    p_sessions = sub.add_parser("sessions", help="List, show, resume or delete saved sessions")
    _add_common(p_sessions)
    p_sessions.add_argument("action", nargs="?", choices=("list", "show", "resume", "delete"), default="list")
    p_sessions.add_argument("bssid", nargs="?", help="Target BSSID for show/resume/delete")
    p_sessions.add_argument("--json", action="store_true", help="Print JSON")
    p_sessions.set_defaults(func=_run_sessions)

    p_results = sub.add_parser("results", help="Show recovered credentials")
    _add_common(p_results)
    p_results.add_argument("-b", "--bssid", help="Filter by BSSID")
    p_results.add_argument("--json", action="store_true", help="Print JSON")
    p_results.set_defaults(func=_run_results)

    p_report = sub.add_parser("report", help="Write an HTML, JSON, CSV, Markdown or text report")
    _add_common(p_report)
    p_report.add_argument("-f", "--format", choices=FORMATS, default="html", help="Report format (default html)")
    p_report.add_argument("-o", "--output", help="Output file path (default: reports directory)")
    p_report.set_defaults(func=_run_report)

    p_doctor = sub.add_parser("doctor", help="Check root, tools, interface, rfkill and chipset readiness")
    _add_common(p_doctor)
    p_doctor.add_argument("--json", action="store_true", help="Print JSON")
    p_doctor.set_defaults(func=_run_doctor)

    p_update = sub.add_parser("update", help="Check GitHub for a newer FuxWiFi or apply it safely")
    _add_common(p_update)
    p_update.add_argument("--check", action="store_true", help="Check for updates (default)")
    p_update.add_argument("--apply", action="store_true", help="Download, verify and install the latest main branch")
    p_update.add_argument("--force", action="store_true", help="With --apply: reinstall even if versions match")
    p_update.set_defaults(func=_run_update)

    p_legacy = sub.add_parser(
        "legacy", help="Run legacy WiFuX flags (usually invoked without the word 'legacy')"
    )
    _add_common(p_legacy)
    p_legacy.add_argument("-b", "--bssid", help="Target BSSID")
    p_legacy.add_argument("-p", "--pin", help="WPS PIN")
    p_legacy.add_argument("-K", "--pixie-dust", action="store_true", help="Pixie Dust attack")
    p_legacy.add_argument("-F", "--pixie-force", action="store_true", help="Force pixiewps")
    p_legacy.add_argument("-X", "--show-pixie-cmd", action="store_true", help="Show pixiewps command")
    p_legacy.add_argument("-B", "--bruteforce", action="store_true", help="Bruteforce WPS PIN")
    p_legacy.add_argument("--pbc", "--push-button-connect", dest="pbc", action="store_true", help="PBC attempt")
    p_legacy.add_argument("--recurring-delay", type=float, help="Legacy recurring delay (not supported)")
    p_legacy.add_argument("--vuln-list", action="store_true", help="Legacy vendor list (not supported)")
    p_legacy.add_argument("-l", "--loop", action="store_true", help="Legacy loop mode (not supported)")
    p_legacy.add_argument("-r", "--reverse-scan", action="store_true", help="Rescan instead of using history")
    p_legacy.add_argument("--auto-vuln-list", action="store_true", help="Legacy auto vendor list (not supported)")
    p_legacy.add_argument("--list-sessions", action="store_true", help="List saved sessions")
    p_legacy.add_argument("--resume-session", metavar="BSSID", help="Resume a saved session")
    p_legacy.add_argument("--detect-weak-algo", action="store_true", help="Show generated PIN candidates")
    p_legacy.add_argument("--signal-analysis", action="store_true", help="Analyse signal stability")
    p_legacy.add_argument("--check-vuln", action="store_true", help="Show WPS vulnerability plan and heuristics")
    p_legacy.add_argument(
        "--detailed-report", action="store_true", help="Legacy alias: write HTML report after success"
    )
    p_legacy.add_argument("--pin-algo", help="Generate a PIN with this algorithm")
    p_legacy.add_argument("--pixie-list", action="store_true", help="List PIN algorithms")
    p_legacy.add_argument("--auto", action="store_true", help="Run automated audit")
    p_legacy.add_argument("--auto-timeout", type=float, help="Auto audit per-target timeout")
    p_legacy.add_argument("--auto-pin-timeout", type=float, help="Auto audit PIN verification timeout")
    p_legacy.add_argument("--auto-reset", action="store_true", help="Clear auto history first")
    p_legacy.add_argument("--auto-signal", type=int, help="Minimum signal for auto audit")
    p_legacy.add_argument("--list-all-models", action="store_true", help="List supported algorithms and chipsets")
    p_legacy.add_argument("--log-file", help="Append console output to a log file")
    p_legacy.set_defaults(func=_handle_legacy)
    return parser


def _run_menu_command(args: argparse.Namespace) -> int:
    from .menu import run_menu

    return run_menu()


# ------------------------------------------------------------------------ main


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] not in COMMANDS and raw[0] not in ("-h", "--help", "--version"):
        raw = ["legacy", *raw]
    parser = build_parser()
    if not raw:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return main(["menu"])
        parser.print_help()
        return 0
    if raw[0] == "help":
        parser.print_help()
        return 0
    args = parser.parse_args(raw)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    if getattr(args, "detailed_report", False):
        args.html_report = True
    log_file = getattr(args, "log_file", None)
    log_handle: TextIO | None = None
    original_out: TextIO | None = None
    original_err: TextIO | None = None
    if log_file:
        log_path = Path(log_file).expanduser()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_handle = log_path.open("a", encoding="utf-8")
        try:
            log_path.chmod(0o600)
        except OSError:
            pass
        original_out = sys.stdout
        original_err = sys.stderr
        sys.stdout = _Tee(original_out, log_handle)
        sys.stderr = _Tee(original_err, log_handle)
    console = Console(color=not bool(getattr(args, "no_colors", False)))
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        console.error("Interrupted")
        return 130
    except BrokenPipeError:
        try:
            devnull = open(os.devnull, "w")
            sys.stdout = devnull
        except OSError:
            pass
        return 0
    except (EngineError, UpdateError, ValueError) as exc:
        console.error(str(exc))
        return 1
    except PermissionError as exc:
        console.error(f"Permission error: {exc}")
        return 1
    finally:
        if log_handle is not None:
            if original_out is not None:
                sys.stdout = original_out
            if original_err is not None:
                sys.stderr = original_err
            log_handle.close()


if __name__ == "__main__":
    raise SystemExit(main())
