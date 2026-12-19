from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Iterable

from .models import CrackResult, Network, SessionState
from .utils import utc_now
from .wps.routes import pixie_score


SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    bssid TEXT PRIMARY KEY,
    ssid TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    manufacturer TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    signal_dbm INTEGER,
    channel INTEGER,
    band TEXT NOT NULL DEFAULT '',
    wps INTEGER NOT NULL DEFAULT 0,
    wps_locked INTEGER,
    pixie_score INTEGER NOT NULL DEFAULT 0,
    last_seen TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bssid TEXT NOT NULL,
    ssid TEXT NOT NULL DEFAULT '',
    pin TEXT NOT NULL,
    psk TEXT NOT NULL,
    method TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_results_bssid ON results(bssid);
CREATE INDEX IF NOT EXISTS idx_results_created ON results(created_at);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    bssid TEXT NOT NULL,
    interface TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    state_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(kind, bssid)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    bssid TEXT,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=8000")
        return conn

    def _init(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(_SCHEMA)
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row else 0

    def save_scan(self, networks: Iterable[Network], scanned_at: str | None = None) -> int:
        stamp = scanned_at or utc_now()
        rows: list[tuple[Any, ...]] = []
        count = 0
        for net in networks:
            score, _reason = pixie_score(net)
            locked = None if net.wps_locked is None else int(net.wps_locked)
            data = json.dumps(net.to_dict(), ensure_ascii=False)
            rows.append(
                (
                    net.bssid,
                    net.ssid,
                    net.vendor,
                    net.manufacturer,
                    net.model_name or net.model_number,
                    net.signal_dbm,
                    net.channel,
                    net.band,
                    int(net.wps),
                    locked,
                    score,
                    stamp,
                    data,
                )
            )
            count += 1
        if not rows:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO targets(
                    bssid, ssid, vendor, manufacturer, model, signal_dbm, channel,
                    band, wps, wps_locked, pixie_score, last_seen, data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(bssid) DO UPDATE SET
                    ssid=excluded.ssid,
                    vendor=excluded.vendor,
                    manufacturer=excluded.manufacturer,
                    model=excluded.model,
                    signal_dbm=excluded.signal_dbm,
                    channel=excluded.channel,
                    band=excluded.band,
                    wps=excluded.wps,
                    wps_locked=excluded.wps_locked,
                    pixie_score=excluded.pixie_score,
                    last_seen=excluded.last_seen,
                    data_json=excluded.data_json
                """,
                rows,
            )
        return count

    def get_targets(self, *, wps_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM targets"
        params: tuple[Any, ...] = ()
        if wps_only:
            query += " WHERE wps=1"
        query += " ORDER BY wifi_score DESC, pixie_score DESC, last_seen DESC"
        query = query.replace("wifi_score", "COALESCE(signal_dbm, -999)")
        with self._connect() as conn:
            return [dict(row) for row in conn.execute(query, params).fetchall()]

    def get_target_network(self, bssid: str) -> Network | None:
        with self._connect() as conn:
            row = conn.execute("SELECT data_json FROM targets WHERE bssid=?", (bssid,)).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["data_json"])
        except (TypeError, json.JSONDecodeError):
            return None
        return Network.from_dict(data)

    def save_result(self, result: CrackResult) -> int:
        created = result.created_at or utc_now()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO results(bssid, ssid, pin, psk, method, created_at, verified, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.bssid,
                    result.ssid,
                    result.pin,
                    result.psk,
                    result.method,
                    created,
                    int(result.verified),
                    result.notes,
                ),
            )
            return int(cursor.lastrowid)

    def get_results(self, bssid: str | None = None) -> list[CrackResult]:
        query = "SELECT * FROM results"
        params: tuple[Any, ...] = ()
        if bssid:
            query += " WHERE bssid=?"
            params = (bssid,)
        query += " ORDER BY created_at DESC, id DESC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            CrackResult(
                id=int(row["id"]),
                bssid=row["bssid"],
                ssid=row["ssid"],
                pin=row["pin"],
                psk=row["psk"],
                method=row["method"],
                created_at=row["created_at"],
                verified=bool(row["verified"]),
                notes=row["notes"],
            )
            for row in rows
        ]

    def save_session(self, session: SessionState) -> SessionState:
        now = utc_now()
        created = session.created_at or now
        payload = json.dumps(session.state, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions(kind, bssid, interface, status, attempts, created_at, updated_at, state_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(kind, bssid) DO UPDATE SET
                    interface=excluded.interface,
                    status=excluded.status,
                    attempts=excluded.attempts,
                    updated_at=excluded.updated_at,
                    state_json=excluded.state_json
                """,
                (
                    session.kind,
                    session.bssid,
                    session.interface,
                    session.status,
                    session.attempts,
                    created,
                    now,
                    payload,
                ),
            )
            row = conn.execute(
                "SELECT * FROM sessions WHERE kind=? AND bssid=?",
                (session.kind, session.bssid),
            ).fetchone()
        if row:
            session.id = int(row["id"])
            session.created_at = row["created_at"]
            session.updated_at = row["updated_at"]
        return session

    def get_session(self, kind: str, bssid: str) -> SessionState | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE kind=? AND bssid=?",
                (kind, bssid),
            ).fetchone()
        return self._row_to_session(row) if row else None

    def list_sessions(self, *, status: str | None = None, kind: str | None = None) -> list[SessionState]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status=?")
            params.append(status)
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        query = "SELECT * FROM sessions"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [self._row_to_session(row) for row in rows]

    def delete_session(self, kind: str, bssid: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM sessions WHERE kind=? AND bssid=?", (kind, bssid))
            return cursor.rowcount > 0

    def set_session_status(self, kind: str, bssid: str, status: str, state: dict[str, Any] | None = None) -> None:
        session = self.get_session(kind, bssid)
        if session is None:
            return
        session.status = status
        if state is not None:
            session.state = state
        self.save_session(session)

    def record_event(self, level: str, message: str, bssid: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO events(ts, bssid, level, message) VALUES (?, ?, ?, ?)",
                (utc_now(), bssid, level, message),
            )

    def list_events(self, limit: int = 100, bssid: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM events"
        params: list[Any] = []
        if bssid:
            query += " WHERE bssid=?"
            params.append(bssid)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        with self._connect() as conn:
            return [dict(row) for row in conn.execute(query, tuple(params)).fetchall()]

    def snapshot(self) -> dict[str, Any]:
        targets = self.get_targets()
        results = [result.to_dict() for result in self.get_results()]
        sessions = [session.to_dict() for session in self.list_sessions()]
        events = self.list_events(limit=50)
        return {
            "generated_at": utc_now(),
            "schema_version": self.schema_version(),
            "targets": targets,
            "results": results,
            "sessions": sessions,
            "events": events,
            "summary": {
                "targets": len(targets),
                "wps_targets": sum(1 for target in targets if int(target.get("wps") or 0)),
                "results": len(results),
                "sessions": len(sessions),
                "active_sessions": sum(1 for session in sessions if session.get("status") == "active"),
            },
        }

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> SessionState:
        try:
            state = json.loads(row["state_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            state = {}
        return SessionState(
            id=int(row["id"]),
            kind=row["kind"],
            bssid=row["bssid"],
            interface=row["interface"],
            status=row["status"],
            attempts=int(row["attempts"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            state=state if isinstance(state, dict) else {},
        )
