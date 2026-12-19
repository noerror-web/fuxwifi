from __future__ import annotations

import errno
import statistics
import time
from dataclasses import dataclass

from ..environment import Runner, parse_iw_scan
from ..models import Network
from .routes import pixie_score, rank_networks


class ScanError(RuntimeError):
    pass


@dataclass
class SignalStat:
    bssid: str
    ssid: str
    samples: int
    minimum: int
    maximum: int
    average: float
    jitter: float

    @property
    def stable(self) -> bool:
        return self.jitter <= 3.0


def scan_networks(
    runner: Runner,
    interface: str,
    *,
    trigger: bool = True,
    timeout: float = 20.0,
) -> list[Network]:
    iw = runner.which("iw")
    if not iw:
        raise ScanError("iw is not installed (pkg install iw)")
    root = runner.detect_root()

    def iw_run(args: list[str], command_timeout: float = 10.0):
        command = [iw, "dev", interface, *args]
        if root.available:
            return runner.run_root(command, timeout=command_timeout)
        return runner.run(command, timeout=command_timeout)

    if trigger:
        iw_run(["scan", "trigger"], timeout=8.0)

    result = iw_run(["scan", "dump"], timeout=timeout)
    if not result.ok or not result.stdout.strip():
        result = iw_run(["scan"], timeout=timeout)
    if not result.ok or not result.stdout.strip():
        detail = result.text or "iw returned no scan data"
        if result.returncode == errno.EBUSY or "busy" in detail.lower():
            raise ScanError(
                "The interface is busy. Disable Android Wi-Fi first, or let FuxWiFi toggle it "
                "without --no-wifi-toggle. Details: " + detail
            )
        raise ScanError("Wi-Fi scan failed: " + detail)
    networks = parse_iw_scan(result.stdout)
    if not networks:
        raise ScanError("No networks were parsed from iw output")
    return networks


def filter_wps(networks: list[Network]) -> list[Network]:
    return [network for network in networks if network.wps]


def sort_networks(
    networks: list[Network],
    sort_by: str = "score",
    reverse: bool = False,
) -> list[Network]:
    if sort_by == "signal":
        return sorted(networks, key=lambda n: n.signal_dbm if n.signal_dbm is not None else -999, reverse=not reverse)
    if sort_by == "ssid":
        return sorted(networks, key=lambda n: n.ssid.casefold(), reverse=reverse)
    if sort_by == "bssid":
        return sorted(networks, key=lambda n: n.bssid, reverse=reverse)
    ranked = rank_networks(networks)
    if reverse:
        ranked.reverse()
    return ranked


def signal_analysis(
    runner: Runner,
    interface: str,
    *,
    samples: int = 3,
    interval: float = 1.0,
    timeout: float = 20.0,
    wps_only: bool = False,
) -> list[SignalStat]:
    sample_count = max(1, samples)
    samples_by_bssid: dict[str, list[int]] = {}
    names: dict[str, Network] = {}
    for index in range(sample_count):
        networks = scan_networks(runner, interface, timeout=timeout)
        for network in networks:
            if wps_only and not network.wps:
                continue
            if network.signal_dbm is None:
                continue
            samples_by_bssid.setdefault(network.bssid, []).append(network.signal_dbm)
            names.setdefault(network.bssid, network)
        if index + 1 < sample_count and interval > 0:
            time.sleep(interval)
    stats: list[SignalStat] = []
    for bssid, values in samples_by_bssid.items():
        network = names[bssid]
        stats.append(
            SignalStat(
                bssid=bssid,
                ssid=network.ssid,
                samples=len(values),
                minimum=min(values),
                maximum=max(values),
                average=round(statistics.fmean(values), 1),
                jitter=round(statistics.pstdev(values), 1) if len(values) > 1 else 0.0,
            )
        )
    stats.sort(key=lambda item: item.average, reverse=True)
    return stats


__all__ = [
    "ScanError",
    "SignalStat",
    "filter_wps",
    "pixie_score",
    "scan_networks",
    "signal_analysis",
    "sort_networks",
]
