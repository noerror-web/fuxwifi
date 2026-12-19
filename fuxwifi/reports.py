from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any

from . import __version__
from .storage import Database
from .utils import safe_slug, utc_now


FORMATS = ("html", "json", "csv", "md", "txt")


def report_filename(fmt: str, stamp: str | None = None) -> str:
    stamp_value = (stamp or utc_now()).replace(":", "").replace("-", "").replace("T", "-").replace("Z", "")
    return f"fuxwifi-report-{safe_slug(stamp_value, 'latest')}.{fmt}"


def render_json(snapshot: dict[str, Any]) -> str:
    return json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n"


def render_csv(snapshot: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["record", "bssid", "ssid", "pin", "psk", "method", "status", "attempts", "created_at", "updated_at", "notes"])
    for result in snapshot.get("results", []):
        writer.writerow(
            [
                "result",
                result.get("bssid", ""),
                result.get("ssid", ""),
                result.get("pin", ""),
                result.get("psk", ""),
                result.get("method", ""),
                "cracked",
                "",
                result.get("created_at", ""),
                "",
                result.get("notes", ""),
            ]
        )
    for session in snapshot.get("sessions", []):
        writer.writerow(
            [
                "session",
                session.get("bssid", ""),
                "",
                "",
                "",
                session.get("kind", ""),
                session.get("status", ""),
                session.get("attempts", 0),
                session.get("created_at", ""),
                session.get("updated_at", ""),
                "",
            ]
        )
    return buffer.getvalue()


def _md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(snapshot: dict[str, Any]) -> str:
    summary = snapshot.get("summary", {})
    lines = [
        "# FuxWiFi audit report",
        "",
        f"Generated: {snapshot.get('generated_at', '')}  ",
        f"FuxWiFi: {__version__}",
        "",
        "## Summary",
        "",
        f"- Targets seen: {summary.get('targets', 0)}",
        f"- WPS-enabled targets: {summary.get('wps_targets', 0)}",
        f"- Recovered credentials: {summary.get('results', 0)}",
        f"- Saved sessions: {summary.get('sessions', 0)} ({summary.get('active_sessions', 0)} active)",
        "",
        "## Recovered credentials",
        "",
    ]
    results = snapshot.get("results", [])
    if not results:
        lines.append("No credentials were recovered yet.")
    else:
        lines.append("| BSSID | SSID | PIN | PSK | Method | Time (UTC) |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for row in results:
            lines.append(
                "| "
                + " | ".join(
                    _md_escape(row.get(key, ""))
                    for key in ("bssid", "ssid", "pin", "psk", "method", "created_at")
                )
                + " |"
            )
    lines.extend(["", "## Sessions", ""])
    sessions = snapshot.get("sessions", [])
    if not sessions:
        lines.append("No saved sessions.")
    else:
        lines.append("| Kind | BSSID | Interface | Status | Attempts | Updated (UTC) |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for row in sessions:
            lines.append(
                "| "
                + " | ".join(
                    _md_escape(row.get(key, ""))
                    for key in ("kind", "bssid", "interface", "status", "attempts", "updated_at")
                )
                + " |"
            )
    lines.extend(["", "## Target history", ""])
    targets = snapshot.get("targets", [])
    if not targets:
        lines.append("No scan history.")
    else:
        lines.append("| BSSID | SSID | Signal | Channel | WPS | Locked | Pixie score | Vendor | Last seen |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for row in targets:
            locked = row.get("wps_locked")
            locked_label = "?" if locked is None else ("yes" if int(locked) else "no")
            lines.append(
                "| "
                + " | ".join(
                    _md_escape(value)
                    for value in (
                        row.get("bssid", ""),
                        row.get("ssid", ""),
                        row.get("signal_dbm", "-"),
                        row.get("channel", "-"),
                        "yes" if int(row.get("wps") or 0) else "no",
                        locked_label,
                        row.get("pixie_score", 0),
                        row.get("vendor", ""),
                        row.get("last_seen", ""),
                    )
                )
                + " |"
            )
    lines.extend(
        [
            "",
            "---",
            "Generated by FuxWiFi. Use only on networks you own or are explicitly authorised to test.",
            "",
        ]
    )
    return "\n".join(lines)


def render_text(snapshot: dict[str, Any]) -> str:
    summary = snapshot.get("summary", {})
    lines = [
        "FuxWiFi audit report",
        "Generated: " + str(snapshot.get("generated_at", "")),
        "",
        f"Targets: {summary.get('targets', 0)}  WPS: {summary.get('wps_targets', 0)}  "
        f"Results: {summary.get('results', 0)}  Sessions: {summary.get('sessions', 0)}",
        "",
        "CREDENTIALS",
    ]
    results = snapshot.get("results", [])
    if not results:
        lines.append("  (none)")
    for row in results:
        lines.append(
            f"  {row.get('bssid', '')}  SSID={row.get('ssid', '')!r}  PIN={row.get('pin', '') or '<empty>'}  "
            f"PSK={row.get('psk', '')}  method={row.get('method', '')}  {row.get('created_at', '')}"
        )
    lines.append("")
    lines.append("SESSIONS")
    sessions = snapshot.get("sessions", [])
    if not sessions:
        lines.append("  (none)")
    for row in sessions:
        lines.append(
            f"  {row.get('kind', ''):<14} {row.get('bssid', '')}  status={row.get('status', '')}  "
            f"attempts={row.get('attempts', 0)}  updated={row.get('updated_at', '')}"
        )
    lines.append("")
    return "\n".join(lines)


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _html_table(headers: list[str], rows: list[list[Any]], empty_text: str) -> str:
    if not rows:
        return f'<p class="empty">{_e(empty_text)}</p>'
    head = "".join(f"<th scope=\"col\">{_e(item)}</th>" for item in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_e(cell)}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def render_html(snapshot: dict[str, Any]) -> str:
    summary = snapshot.get("summary", {})
    result_rows = [
        [
            row.get("bssid", ""),
            row.get("ssid", ""),
            row.get("pin", "") or "<empty>",
            row.get("psk", ""),
            row.get("method", ""),
            row.get("created_at", ""),
        ]
        for row in snapshot.get("results", [])
    ]
    session_rows = [
        [
            row.get("kind", ""),
            row.get("bssid", ""),
            row.get("interface", ""),
            row.get("status", ""),
            row.get("attempts", 0),
            row.get("updated_at", ""),
        ]
        for row in snapshot.get("sessions", [])
    ]
    target_rows = []
    for row in snapshot.get("targets", []):
        locked = row.get("wps_locked")
        target_rows.append(
            [
                row.get("bssid", ""),
                row.get("ssid", ""),
                "n/a" if row.get("signal_dbm") is None else f"{row.get('signal_dbm')} dBm",
                row.get("channel", "") or "-",
                "yes" if int(row.get("wps") or 0) else "no",
                "?" if locked is None else ("yes" if int(locked) else "no"),
                row.get("pixie_score", 0),
                row.get("vendor", ""),
                row.get("last_seen", ""),
            ]
        )
    event_rows = [
        [row.get("ts", ""), row.get("level", ""), row.get("bssid", "") or "-", row.get("message", "")]
        for row in snapshot.get("events", [])[:25]
    ]
    generated = _e(snapshot.get("generated_at", ""))
    version = _e(__version__)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FuxWiFi audit report</title>
<style>
:root {{
  --bg: #0b0d10;
  --surface: #12161c;
  --surface-2: #19202a;
  --text: #e8edf3;
  --muted: #a5b0bf;
  --accent: #f2b84b;
  --accent-ink: #1a1408;
  --ok: #62d394;
  --border: #2a3340;
  --radius: 10px;
  --radius-sm: 6px;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}}
@media (prefers-color-scheme: light) {{
  :root {{
    --bg: #f4f2ec;
    --surface: #ffffff;
    --surface-2: #ebe8df;
    --text: #14181f;
    --muted: #4d5867;
    --accent: #8c5a00;
    --accent-ink: #ffffff;
    --ok: #0e6b3e;
    --border: #d5d0c4;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
  overflow-x: hidden;
}}
.wrap {{ width: min(1120px, 100%); margin: 0 auto; padding: 24px 16px 56px; }}
.hero {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: clamp(20px, 5vw, 40px);
  position: relative;
  overflow: hidden;
}}
.hero::after {{
  content: "";
  position: absolute;
  inset: 0 0 auto auto;
  width: 220px;
  height: 220px;
  background: repeating-linear-gradient(135deg, transparent 0 10px, color-mix(in srgb, var(--accent) 22%, transparent) 10px 11px);
  mask-image: linear-gradient(225deg, #000, transparent 75%);
  pointer-events: none;
}}
.eyebrow {{ margin: 0 0 8px; color: var(--accent); font: 600 12px/1.4 var(--mono); letter-spacing: .14em; text-transform: uppercase; }}
h1 {{ margin: 0; font-size: clamp(30px, 7vw, 54px); line-height: 1.05; letter-spacing: -0.035em; }}
.lede {{ margin: 12px 0 0; max-width: 62ch; color: var(--muted); font-size: 16px; }}
.stats {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 20px 0 0; }}
.stat {{ background: var(--surface-2); border-radius: var(--radius-sm); padding: 14px 16px; min-width: 0; }}
.stat b {{ display: block; font: 700 clamp(22px, 4vw, 32px)/1.1 var(--mono); font-variant-numeric: tabular-nums; }}
.stat span {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .08em; }}
section {{ margin-top: 28px; }}
.section-head {{ display: flex; align-items: baseline; justify-content: space-between; gap: 12px; margin-bottom: 10px; }}
h2 {{ margin: 0; font-size: clamp(20px, 3.5vw, 26px); letter-spacing: -0.02em; }}
.section-note {{ color: var(--muted); font-size: 13px; font-family: var(--mono); }}
.table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); -webkit-overflow-scrolling: touch; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; min-width: 680px; }}
th, td {{ text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--border); white-space: nowrap; }}
th {{ color: var(--muted); font: 600 11px/1.3 var(--mono); letter-spacing: .08em; text-transform: uppercase; background: var(--surface-2); position: sticky; top: 0; }}
td {{ font-family: var(--mono); font-variant-numeric: tabular-nums; }}
td:nth-child(2), td:last-child {{ font-family: var(--sans); }}
tbody tr:nth-child(even) {{ background: color-mix(in srgb, var(--surface-2) 45%, transparent); }}
tbody tr:last-child td {{ border-bottom: 0; }}
.empty {{ margin: 0; padding: 22px; border: 1px dashed var(--border); border-radius: var(--radius); color: var(--muted); background: var(--surface); }}
.empty code {{ color: var(--accent); font-family: var(--mono); }}
.footer {{ margin-top: 36px; padding-top: 16px; border-top: 1px solid var(--border); color: var(--muted); font-size: 13px; }}
.footer strong {{ color: var(--text); }}
@media (max-width: 720px) {{
  .stats {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .wrap {{ padding: 14px 12px 40px; }}
}}
@media print {{
  body {{ background: #fff; color: #000; }}
  .hero::after {{ display: none; }}
  .table-wrap {{ overflow: visible; }}
  table {{ min-width: 0; }}
  th {{ position: static; }}
}}
</style>
</head>
<body>
<main class="wrap">
  <header class="hero">
    <p class="eyebrow">FuxWiFi / audit report</p>
    <h1>Wireless assessment<br>evidence pack</h1>
    <p class="lede">Recovered WPS credentials, scanned access points and resumable session state from this device. Generated {generated}.</p>
    <div class="stats" aria-label="Report summary">
      <div class="stat"><b>{summary.get('targets', 0)}</b><span>targets seen</span></div>
      <div class="stat"><b>{summary.get('wps_targets', 0)}</b><span>WPS enabled</span></div>
      <div class="stat"><b>{summary.get('results', 0)}</b><span>credentials</span></div>
      <div class="stat"><b>{summary.get('active_sessions', 0)}</b><span>active sessions</span></div>
    </div>
  </header>

  <section>
    <div class="section-head"><h2>Recovered credentials</h2><span class="section-note">PSK values are sensitive</span></div>
    {_html_table(["BSSID", "SSID", "PIN", "PSK", "Method", "Created (UTC)"], result_rows, "No credentials yet. Run <code>fuxwifi pixie --bssid &lt;bssid&gt;</code> or <code>fuxwifi bruteforce --bssid &lt;bssid&gt;</code>.")}
  </section>

  <section>
    <div class="section-head"><h2>Saved sessions</h2><span class="section-note">Resume with --resume</span></div>
    {_html_table(["Kind", "BSSID", "Interface", "Status", "Attempts", "Updated (UTC)"], session_rows, "No sessions saved yet.")}
  </section>

  <section>
    <div class="section-head"><h2>Target history</h2><span class="section-note">Pixie score is a heuristic</span></div>
    {_html_table(["BSSID", "SSID", "Signal", "Channel", "WPS", "Locked", "Pixie score", "Vendor", "Last seen"], target_rows, "No scan history yet. Run `fuxwifi scan`.")}
  </section>

  <section>
    <div class="section-head"><h2>Recent activity</h2><span class="section-note">Last 25 events</span></div>
    {_html_table(["Time (UTC)", "Level", "BSSID", "Message"], event_rows, "No events recorded yet.")}
  </section>

  <footer class="footer">
    <strong>FuxWiFi {version}</strong> · Report generated {generated}. Use only on networks you own or are explicitly authorised to test.
  </footer>
</main>
</body>
</html>
"""


def render_report(snapshot: dict[str, Any], fmt: str) -> str:
    if fmt == "html":
        return render_html(snapshot)
    if fmt == "json":
        return render_json(snapshot)
    if fmt == "csv":
        return render_csv(snapshot)
    if fmt == "md":
        return render_markdown(snapshot)
    if fmt == "txt":
        return render_text(snapshot)
    raise ValueError(f"Unsupported report format: {fmt}")


def write_report(
    db: Database,
    *,
    fmt: str = "html",
    output: Path | str | None = None,
    reports_dir: Path | None = None,
) -> Path:
    if fmt not in FORMATS:
        raise ValueError(f"Unsupported report format: {fmt}. Choose from {', '.join(FORMATS)}")
    snapshot = db.snapshot()
    if output:
        destination = Path(output).expanduser()
        if destination.exists() and destination.is_dir():
            destination = destination / report_filename(fmt)
    else:
        base = reports_dir or Path.cwd()
        base.mkdir(parents=True, exist_ok=True)
        destination = base / report_filename(fmt)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_report(snapshot, fmt), encoding="utf-8")
    try:
        destination.chmod(0o600)
    except OSError:
        pass
    return destination
