from __future__ import annotations

from . import __version__
from .console import Console


def _prompt(label: str) -> str:
    try:
        return input(label).strip()
    except EOFError:
        return ""


def run_menu() -> int:
    console = Console()
    while True:
        console.banner(__version__)
        console.write("  [1] Scan networks")
        console.write("  [2] Pixie Dust attack")
        console.write("  [3] Bruteforce PIN")
        console.write("  [4] Push-button connect (PBC)")
        console.write("  [5] Auto audit")
        console.write("  [6] Sessions")
        console.write("  [7] Results")
        console.write("  [8] Write report")
        console.write("  [9] Doctor (environment check)")
        console.write("  [10] Check for updates")
        console.write("  [0] Exit")
        console.write("")
        try:
            choice = input("Select an option: ").strip()
        except (EOFError, KeyboardInterrupt):
            console.write("")
            return 0
        if choice in {"0", "q", "quit", "exit"}:
            return 0
        if not choice:
            continue
        from .cli import main

        argv: list[str] | None = None
        if choice == "1":
            argv = ["scan"]
        elif choice == "2":
            bssid = _prompt("Target BSSID (AA:BB:CC:DD:EE:FF): ")
            if not bssid:
                continue
            argv = ["pixie", "--bssid", bssid]
            pin = _prompt("Specific PIN (leave blank for automatic candidates): ")
            if pin:
                argv += ["--pin", pin]
            if _prompt("Try vendor defaults and all generated PINs? [y/N]: ").lower() in {"y", "yes"}:
                argv.append("--default-pins")
        elif choice == "3":
            bssid = _prompt("Target BSSID (AA:BB:CC:DD:EE:FF): ")
            if not bssid:
                continue
            argv = ["bruteforce", "--bssid", bssid]
            first = _prompt("Known 4-digit first half (leave blank to sweep): ")
            if first:
                argv += ["--first-half", first]
        elif choice == "4":
            bssid = _prompt("Target BSSID (optional, leave blank to accept any): ")
            argv = ["pbc"] + (["--bssid", bssid] if bssid else [])
        elif choice == "5":
            if not console.confirm(
                "Auto audit will scan and try Pixie Dust on eligible WPS networks. Continue?", default=False
            ):
                continue
            argv = ["auto", "--yes"]
        elif choice == "6":
            argv = ["sessions"]
        elif choice == "7":
            argv = ["results"]
        elif choice == "8":
            fmt = _prompt("Report format [html/json/csv/md/txt] (default html): ") or "html"
            argv = ["report", "--format", fmt]
        elif choice == "9":
            argv = ["doctor"]
        elif choice == "10":
            argv = ["update"]
        else:
            console.warn("Unknown option")
            continue
        try:
            main(argv)
        except SystemExit:
            pass
        except KeyboardInterrupt:
            console.write("")
            continue
        if _prompt("Press Enter to return to the menu...") == "__exit__":
            return 0
