"""
RansomSentinel Dashboard API (FastAPI + SQLite).

Receives live telemetry from:
  - Detector (main.py): POST /api/status, /api/event, /api/alert
  - Recovery Agent (recovery_agent.py): POST /api/backup-status
  - Restore Tool (tools/restore.py): POST /api/recovery

Serves the React dashboard with detection, attribution, backup guardrails,
and SHA-256 verified recovery reports.

Run:
  uvicorn api:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DEFAULT_DB_PATH = BASE_DIR / "dashboard.db"
DB_PATH = Path(os.environ.get("RS_DASHBOARD_DB", str(DEFAULT_DB_PATH)))
DIST_DIR = BASE_DIR / "frontend" / "dist"

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    action TEXT NOT NULL,
    path TEXT NOT NULL,
    dest TEXT,
    entropy REAL,
    points INTEGER NOT NULL DEFAULT 0,
    score INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL UNIQUE,
    score INTEGER NOT NULL,
    reasons TEXT NOT NULL DEFAULT '{}',
    pid INTEGER,
    process TEXT,
    response TEXT NOT NULL DEFAULT '',
    decided_ts REAL,
    files_involved TEXT NOT NULL DEFAULT '[]',
    expected_bytes INTEGER DEFAULT 0,
    suspects TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts (ts DESC);

CREATE TABLE IF NOT EXISTS recoveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    cutoff REAL,
    dry_run INTEGER NOT NULL DEFAULT 0,
    files_checked INTEGER NOT NULL DEFAULT 0,
    already_ok INTEGER NOT NULL DEFAULT 0,
    damaged INTEGER NOT NULL DEFAULT 0,
    restored INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 0,
    recovery_success_pct REAL NOT NULL DEFAULT 100.0,
    quarantined TEXT NOT NULL DEFAULT '[]',
    no_backup_files TEXT NOT NULL DEFAULT '[]',
    failures TEXT NOT NULL DEFAULT '[]',
    files TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX IF NOT EXISTS idx_recoveries_ts ON recoveries (ts DESC);

CREATE TABLE IF NOT EXISTS agent_status (
    component TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    state TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS backup_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    relpath TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    sha256 TEXT DEFAULT '',
    entropy REAL,
    reason TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_backup_events_ts ON backup_events (ts DESC);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    action TEXT NOT NULL,
    params TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    message TEXT NOT NULL DEFAULT '',
    updated_ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_commands_status ON commands (status, id ASC);
"""


class DashboardStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def _loads(self, raw: Any, default: Any):
        if raw is None or raw == "":
            return default
        if isinstance(raw, (dict, list)):
            return raw
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return default

    def insert_event(self, ev: dict[str, Any]) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO events (ts, action, path, dest, entropy, points, score) VALUES (?,?,?,?,?,?,?)",
                (
                    float(ev["ts"]),
                    ev["action"],
                    ev["path"],
                    ev.get("dest"),
                    ev.get("entropy"),
                    int(ev.get("points", 0)),
                    int(ev.get("score", 0)),
                ),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def upsert_alert(self, al: dict[str, Any]) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO alerts (ts, score, reasons, pid, process, response, decided_ts,
                                    files_involved, expected_bytes, suspects)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(ts) DO UPDATE SET
                    score=excluded.score,
                    reasons=excluded.reasons,
                    pid=COALESCE(excluded.pid, alerts.pid),
                    process=COALESCE(excluded.process, alerts.process),
                    response=CASE WHEN excluded.response != '' THEN excluded.response ELSE alerts.response END,
                    decided_ts=COALESCE(excluded.decided_ts, alerts.decided_ts),
                    files_involved=CASE WHEN excluded.files_involved != '[]' THEN excluded.files_involved ELSE alerts.files_involved END,
                    expected_bytes=CASE WHEN excluded.expected_bytes > 0 THEN excluded.expected_bytes ELSE alerts.expected_bytes END,
                    suspects=CASE WHEN excluded.suspects != '[]' THEN excluded.suspects ELSE alerts.suspects END
                """,
                (
                    float(al["ts"]),
                    int(al.get("score", 0)),
                    json.dumps(al.get("reasons") or {}),
                    al.get("pid"),
                    al.get("process"),
                    al.get("response") or "",
                    al.get("decided_ts"),
                    json.dumps(al.get("files_involved") or []),
                    int(al.get("expected_bytes") or 0),
                    json.dumps(al.get("suspects") or []),
                ),
            )
            self.conn.commit()

    def insert_recovery(self, rep: dict[str, Any], source: str = "live") -> int:
        ts = float(rep.get("time") or rep.get("ts") or time.time())
        with self._lock:
            # Avoid duplicate import of the exact same timestamp + damaged + verified
            existing = self.conn.execute(
                "SELECT id FROM recoveries WHERE ABS(ts - ?) < 0.001 AND damaged = ? AND verified = ?",
                (ts, int(rep.get("damaged", 0)), int(rep.get("verified", 0))),
            ).fetchone()
            if existing:
                return int(existing["id"])
            cur = self.conn.execute(
                """
                INSERT INTO recoveries (
                    ts, cutoff, dry_run, files_checked, already_ok, damaged, restored, verified,
                    recovery_success_pct, quarantined, no_backup_files, failures, files, source
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    ts,
                    rep.get("cutoff"),
                    1 if rep.get("dry_run") else 0,
                    int(rep.get("files_checked", 0)),
                    int(rep.get("already_ok", 0)),
                    int(rep.get("damaged", 0)),
                    int(rep.get("restored", 0)),
                    int(rep.get("verified", 0)),
                    float(rep.get("recovery_success_pct", 100.0)),
                    json.dumps(rep.get("quarantined") or []),
                    json.dumps(rep.get("no_backup_files") or []),
                    json.dumps(rep.get("failures") or []),
                    json.dumps(rep.get("files") or []),
                    source,
                ),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def upsert_status(self, component: str, ts: float, state: str, details: dict[str, Any]) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO agent_status (component, ts, state, details)
                VALUES (?,?,?,?)
                ON CONFLICT(component) DO UPDATE SET
                    ts=excluded.ts,
                    state=excluded.state,
                    details=excluded.details
                """,
                (component, float(ts), state, json.dumps(details)),
            )
            self.conn.commit()

    def insert_backup_events(self, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        with self._lock:
            self.conn.executemany(
                "INSERT INTO backup_events (ts, kind, relpath, size, sha256, entropy, reason) VALUES (?,?,?,?,?,?,?)",
                [
                    (
                        float(it.get("ts") or time.time()),
                        it.get("kind", "info"),
                        it.get("relpath", ""),
                        int(it.get("size") or 0),
                        it.get("sha256", ""),
                        it.get("entropy"),
                        it.get("reason", ""),
                    )
                    for it in items
                ],
            )
            self.conn.commit()

    def clear_all(self) -> None:
        with self._lock:
            for tbl in ("events", "alerts", "recoveries", "agent_status", "backup_events", "commands"):
                self.conn.execute(f"DELETE FROM {tbl}")
            self.conn.commit()

    def enqueue_command(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO commands (ts, action, params, status, message, updated_ts) VALUES (?,?,?,?,?,?)",
                (now, action, json.dumps(params or {}), "pending", "Queued for VM guard", now),
            )
            self.conn.commit()
            cid = int(cur.lastrowid)
            row = self.conn.execute("SELECT * FROM commands WHERE id=?", (cid,)).fetchone()
        return self._cmd_dict(row)

    def claim_next_command(self) -> Optional[dict[str, Any]]:
        now = time.time()
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM commands WHERE status='pending' ORDER BY id ASC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            self.conn.execute(
                "UPDATE commands SET status='running', message='Executing on VM...', updated_ts=? WHERE id=?",
                (now, row["id"]),
            )
            self.conn.commit()
            updated = self.conn.execute("SELECT * FROM commands WHERE id=?", (row["id"],)).fetchone()
        return self._cmd_dict(updated)

    def finish_command(self, cmd_id: int, status: str, message: str) -> Optional[dict[str, Any]]:
        now = time.time()
        with self._lock:
            self.conn.execute(
                "UPDATE commands SET status=?, message=?, updated_ts=? WHERE id=?",
                (status, message, now, cmd_id),
            )
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM commands WHERE id=?", (cmd_id,)).fetchone()
        return self._cmd_dict(row) if row else None

    def get_commands(self, limit: int = 15) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM commands ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._cmd_dict(r) for r in rows]

    def _cmd_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["params"] = self._loads(d.get("params"), {})
        return d

    def get_events(self, since: Optional[float] = None, limit: int = 50, only_scoring: bool = False) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        if only_scoring:
            clauses.append("points > 0")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self.conn.execute(
                f"SELECT * FROM events {where} ORDER BY ts DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def get_alerts(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM alerts ORDER BY ts DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["reasons"] = self._loads(d.get("reasons"), {})
            d["files_involved"] = self._loads(d.get("files_involved"), [])
            d["suspects"] = self._loads(d.get("suspects"), [])
            d["decide_s"] = round(d["decided_ts"] - d["ts"], 2) if d.get("decided_ts") else None
            out.append(d)
        return out

    def get_recoveries(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM recoveries ORDER BY ts DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["dry_run"] = bool(d["dry_run"])
            d["quarantined"] = self._loads(d.get("quarantined"), [])
            d["no_backup_files"] = self._loads(d.get("no_backup_files"), [])
            d["failures"] = self._loads(d.get("failures"), [])
            d["files"] = self._loads(d.get("files"), [])
            out.append(d)
        return out

    def get_backups(self, limit: int = 40) -> dict[str, Any]:
        with self._lock:
            status_row = self.conn.execute(
                "SELECT * FROM agent_status WHERE component='recovery_agent'"
            ).fetchone()
            rows = self.conn.execute(
                "SELECT * FROM backup_events ORDER BY ts DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            refused_count = self.conn.execute(
                "SELECT COUNT(*) FROM backup_events WHERE kind='refused'"
            ).fetchone()[0]
        agent = None
        if status_row:
            agent = {
                "ts": status_row["ts"],
                "state": status_row["state"],
                **self._loads(status_row["details"], {}),
            }
        return {
            "agent": agent,
            "refused_total": refused_count,
            "events": [dict(r) for r in rows],
        }

    def get_score_history(self, window: int = 60) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            latest_ev = self.conn.execute("SELECT MAX(ts) FROM events").fetchone()[0]
            latest_al = self.conn.execute("SELECT MAX(ts) FROM alerts").fetchone()[0]
        latest = max(latest_ev or 0.0, latest_al or 0.0)
        is_live_window = bool(latest and (now - latest) <= window)
        end_ts = now if (is_live_window or not latest) else (latest + 2.0)
        start_ts = end_ts - window

        with self._lock:
            rows = self.conn.execute(
                "SELECT ts, score, points, action, path FROM events WHERE ts BETWEEN ? AND ? ORDER BY ts ASC, id ASC",
                (start_ts, end_ts),
            ).fetchall()
            alerts = self.conn.execute(
                "SELECT ts, score, process, pid, response FROM alerts WHERE ts BETWEEN ? AND ? ORDER BY ts ASC",
                (start_ts, end_ts),
            ).fetchall()
        return {
            "window": window,
            "start_ts": start_ts,
            "end_ts": end_ts,
            "is_live_window": is_live_window,
            "points": [dict(r) for r in rows],
            "alerts": [dict(r) for r in alerts],
        }

    def get_stats(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            total_events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            total_alerts = self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            suspended_count = self.conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE response LIKE 'suspended%'"
            ).fetchone()[0]
            latest_event = self.conn.execute("SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT 1").fetchone()
            latest_alert = self.conn.execute("SELECT * FROM alerts ORDER BY ts DESC, id DESC LIMIT 1").fetchone()
            avg_decide = self.conn.execute(
                "SELECT AVG(decided_ts - ts) FROM alerts WHERE decided_ts IS NOT NULL"
            ).fetchone()[0]
            slow_jumps = self.conn.execute(
                "SELECT COUNT(*) FROM events WHERE points >= 10 AND ts >= ?",
                (now - 60.0,),
            ).fetchone()[0]
            detector_row = self.conn.execute(
                "SELECT * FROM agent_status WHERE component='detector'"
            ).fetchone()
            recovery_row = self.conn.execute(
                "SELECT * FROM agent_status WHERE component='recovery_agent'"
            ).fetchone()
            guard_row = self.conn.execute(
                "SELECT * FROM agent_status WHERE component='vm_guard'"
            ).fetchone()
            rec_agg = self.conn.execute(
                """
                SELECT COUNT(*) as runs,
                       COALESCE(SUM(damaged), 0) as damaged,
                       COALESCE(SUM(restored), 0) as restored,
                       COALESCE(SUM(verified), 0) as verified
                FROM recoveries WHERE dry_run = 0
                """
            ).fetchone()
            latest_rec = self.conn.execute(
                "SELECT * FROM recoveries WHERE dry_run = 0 ORDER BY ts DESC, id DESC LIMIT 1"
            ).fetchone()
            refused_backups = self.conn.execute(
                "SELECT COUNT(*) FROM backup_events WHERE kind='refused'"
            ).fetchone()[0]

        detector = None
        if detector_row:
            detector = {
                "ts": detector_row["ts"],
                "state": detector_row["state"],
                **self._loads(detector_row["details"], {}),
            }
        recovery_agent = None
        if recovery_row:
            recovery_agent = {
                "ts": recovery_row["ts"],
                "state": recovery_row["state"],
                **self._loads(recovery_row["details"], {}),
            }
        vm_guard = None
        if guard_row:
            online = (now - guard_row["ts"]) <= 5.0 and guard_row["state"] != "stopped"
            vm_guard = {
                "ts": guard_row["ts"],
                "state": guard_row["state"] if online else "offline",
                "online": online,
                **self._loads(guard_row["details"], {}),
            }

        # Score decays to 0 after 10 s (SCORE_WINDOW)
        current_score = 0
        if latest_event and (now - latest_event["ts"]) <= 10.0:
            current_score = int(latest_event["score"])

        last_alert_ts = latest_alert["ts"] if latest_alert else None
        latest_rec_dict = None
        if latest_rec:
            latest_rec_dict = {
                "id": latest_rec["id"],
                "ts": latest_rec["ts"],
                "damaged": latest_rec["damaged"],
                "restored": latest_rec["restored"],
                "verified": latest_rec["verified"],
                "recovery_success_pct": latest_rec["recovery_success_pct"],
                "quarantined_count": len(self._loads(latest_rec["quarantined"], [])),
                "failures_count": len(self._loads(latest_rec["failures"], [])),
            }

        files_watched = (detector or {}).get("files_watched") or (recovery_agent or {}).get("files_protected") or 0
        total_quarantined = 0
        for r in self.get_recoveries(limit=100):
            if not r["dry_run"]:
                total_quarantined += len(r["quarantined"])

        return {
            "now": now,
            "files_watched": files_watched,
            "total_events": total_events,
            "total_alerts": total_alerts,
            "programs_suspended": suspended_count,
            "current_score": current_score,
            "alert_threshold": (detector or {}).get("alert_threshold", 60),
            "slow_jumps_60s": slow_jumps,
            "last_alert_ts": last_alert_ts,
            "avg_decide_s": round(avg_decide, 2) if avg_decide is not None else None,
            "detector": detector,
            "recovery_agent": recovery_agent,
            "vm_guard": vm_guard,
            "recovery_runs": rec_agg["runs"],
            "total_damaged": rec_agg["damaged"],
            "total_restored": rec_agg["restored"],
            "total_verified": rec_agg["verified"],
            "total_quarantined": total_quarantined,
            "refused_backups": refused_backups,
            "latest_recovery": latest_rec_dict,
        }


store = DashboardStore(DB_PATH)
app = FastAPI(title="RansomSentinel Dashboard API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------- Pydantic payloads
class EventIn(BaseModel):
    ts: float = Field(default_factory=time.time)
    action: str
    path: str
    dest: Optional[str] = None
    entropy: Optional[float] = None
    points: int = 0
    score: int = 0


class SuspectIn(BaseModel):
    pid: Optional[int] = None
    name: str = "?"
    written_bytes: int = 0
    match: float = 0.0


class AlertIn(BaseModel):
    ts: float = Field(default_factory=time.time)
    score: int
    reasons: dict[str, Any] = Field(default_factory=dict)
    pid: Optional[int] = None
    process: Optional[str] = None
    response: str = ""
    decided_ts: Optional[float] = None
    files_involved: list[str] = Field(default_factory=list)
    expected_bytes: int = 0
    suspects: list[SuspectIn] = Field(default_factory=list)


class StatusIn(BaseModel):
    ts: float = Field(default_factory=time.time)
    component: str = "detector"
    state: str = "watching"
    files_watched: int = 0
    watch_dir: str = ""
    poll_interval: float = 0.5
    alert_threshold: int = 60
    dry_run: bool = False


class BackupStatusIn(BaseModel):
    ts: float = Field(default_factory=time.time)
    state: str = "calm"
    reason: str = ""
    files_protected: int = 0
    versions_stored: int = 0
    backed_up: int = 0
    unchanged: int = 0
    refused: int = 0
    events: list[dict[str, Any]] = Field(default_factory=list)


class RecoveryIn(BaseModel):
    time: Optional[float] = None
    ts: Optional[float] = None
    cutoff: Optional[float] = None
    dry_run: bool = False
    files_checked: int = 0
    already_ok: int = 0
    damaged: int = 0
    restored: int = 0
    verified: int = 0
    recovery_success_pct: float = 100.0
    quarantined: list[str] = Field(default_factory=list)
    no_backup_files: list[str] = Field(default_factory=list)
    failures: list[Any] = Field(default_factory=list)
    files: list[dict[str, Any]] = Field(default_factory=list)


class CommandIn(BaseModel):
    action: str
    params: dict[str, Any] | None = None


class CommandResultIn(BaseModel):
    status: str = "done"
    message: str = ""


# ---------------------------------------------------------------- Demo state
_demo_lock = threading.Lock()
_demo_status = {"running": False, "phase": "idle", "message": ""}


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _run_demo_sequence():
    global _demo_status
    try:
        store.clear_all()
        t0 = time.time()
        _demo_status = {"running": True, "phase": "baseline", "message": "Detector watching & backup agent calm"}
        store.upsert_status("detector", t0, "watching", {
            "files_watched": 62,
            "watch_dir": r"C:\TestData",
            "poll_interval": 0.5,
            "alert_threshold": 60,
            "dry_run": False,
        })
        store.upsert_status("recovery_agent", t0, "calm", {
            "reason": "score 0",
            "files_protected": 62,
            "versions_stored": 62,
            "backed_up": 62,
            "unchanged": 0,
            "refused": 0,
        })
        store.insert_backup_events([
            {
                "ts": t0,
                "kind": "backed_up",
                "relpath": rf"docs\document_{i:03d}.txt",
                "size": 32768 + i * 512,
                "sha256": _sha(f"good-doc-{i}"),
                "entropy": 4.42,
                "reason": "baseline snapshot",
            }
            for i in range(4)
        ])
        time.sleep(1.0)

        # Attack starts: canary touched + 3 docs encrypted & renamed before suspension
        _demo_status = {"running": True, "phase": "attack", "message": "Simulated ransomware attacking C:\\TestData"}
        attack_files = [
            (r"C:\TestData\!0000_accounts_backup.txt", r"C:\TestData\!0000_accounts_backup.txt.sim", 7.98, 60, 60),
            (r"C:\TestData\docs\document_000.txt", r"C:\TestData\docs\document_000.txt.sim", 7.99, 20, 80),
            (r"C:\TestData\docs\document_001.txt", r"C:\TestData\docs\document_001.txt.sim", 7.97, 20, 100),
            (r"C:\TestData\docs\document_002.txt", r"C:\TestData\docs\document_002.txt.sim", 7.99, 20, 120),
        ]
        alert_ts = None
        for idx, (orig, locked, ent, pts, cum) in enumerate(attack_files):
            ev_ts = time.time()
            store.insert_event({
                "ts": ev_ts,
                "action": "modified",
                "path": orig,
                "dest": None,
                "entropy": ent,
                "points": pts,
                "score": cum,
            })
            if idx == 0:
                alert_ts = ev_ts
                store.upsert_alert({
                    "ts": alert_ts,
                    "score": cum,
                    "reasons": {"canary": 1, "entropy_jump": 1},
                    "pid": None,
                    "process": None,
                    "response": "attributing...",
                    "decided_ts": None,
                    "files_involved": [orig],
                    "expected_bytes": 30720,
                    "suspects": [],
                })
                store.upsert_status("recovery_agent", ev_ts, "paused", {
                    "reason": "alert 0s ago",
                    "files_protected": 62,
                    "versions_stored": 62,
                })
                store.insert_backup_events([{
                    "ts": ev_ts,
                    "kind": "paused",
                    "relpath": "",
                    "reason": "not calm (alert active)",
                }])
            time.sleep(0.35)
            store.insert_event({
                "ts": time.time(),
                "action": "moved",
                "path": orig,
                "dest": locked,
                "entropy": ent,
                "points": 10 if idx > 0 else 0,
                "score": cum + (10 if idx > 0 else 0),
            })
            time.sleep(0.3)

        # Attribution + Suspension
        _demo_status = {"running": True, "phase": "contained", "message": "Suspect python.exe(4484) suspended in 12 ms"}
        decided = time.time()
        store.upsert_alert({
            "ts": alert_ts,
            "score": 150,
            "reasons": {"canary": 1, "entropy_jump": 4, "type_mismatch": 3},
            "pid": 4484,
            "process": "python.exe",
            "response": "suspended (12 ms)",
            "decided_ts": decided,
            "files_involved": [f[0] for f in attack_files],
            "expected_bytes": 131072,
            "suspects": [
                {"pid": 4484, "name": "python.exe", "written_bytes": 135168, "match": 0.97},
                {"pid": 1524, "name": "msedgewebview2.exe", "written_bytes": 864256, "match": 0.15},
            ],
        })
        time.sleep(1.2)

        # Recovery agent refuses encrypted leftovers
        _demo_status = {"running": True, "phase": "guardrails", "message": "Recovery agent refusing encrypted .sim files"}
        now_r = time.time()
        store.upsert_status("recovery_agent", now_r, "calm", {
            "reason": "score 0 (post-containment)",
            "files_protected": 62,
            "versions_stored": 62,
            "backed_up": 0,
            "unchanged": 58,
            "refused": 4,
        })
        store.insert_backup_events([
            {"ts": now_r, "kind": "resumed", "relpath": "", "reason": "calm again (score 0)"},
            {"ts": now_r + 0.05, "kind": "refused", "relpath": "!0000_accounts_backup.txt.sim", "reason": "ransomware-style extension"},
            {"ts": now_r + 0.10, "kind": "refused", "relpath": r"docs\document_000.txt.sim", "reason": "ransomware-style extension"},
            {"ts": now_r + 0.15, "kind": "refused", "relpath": r"docs\document_001.txt.sim", "reason": "ransomware-style extension"},
            {"ts": now_r + 0.20, "kind": "refused", "relpath": r"docs\document_002.txt.sim", "reason": "ransomware-style extension"},
        ])
        time.sleep(1.2)

        # Restore + SHA-256 verification
        _demo_status = {"running": True, "phase": "restoring", "message": "tools/restore.py verifying SHA-256 & quarantining .sim leftovers"}
        restored_entries = []
        quarantined_list = []
        rels = [
            "!0000_accounts_backup.txt",
            r"docs\document_000.txt",
            r"docs\document_001.txt",
            r"docs\document_002.txt",
        ]
        for rel in rels:
            q_name = rel + ".sim"
            quarantined_list.append(q_name)
            restored_entries.append({
                "file": rel,
                "problem": "missing",
                "sha256_expected": _sha(f"good-{rel}"),
                "sha256_found_before": None,
                "restored": True,
                "verified": True,
                "error": "",
                "quarantined": [q_name],
            })
        store.insert_recovery({
            "time": time.time(),
            "cutoff": alert_ts,
            "dry_run": False,
            "files_checked": 62,
            "already_ok": 58,
            "damaged": len(restored_entries),
            "restored": len(restored_entries),
            "verified": len(restored_entries),
            "recovery_success_pct": 100.0,
            "quarantined": quarantined_list,
            "no_backup_files": [],
            "failures": [],
            "files": restored_entries,
        }, source="demo")
        _demo_status = {"running": False, "phase": "complete", "message": "Demo complete: threat contained & 4/4 files restored (100% SHA-256 verified)"}
    except Exception as exc:
        _demo_status = {"running": False, "phase": "error", "message": str(exc)}


# ---------------------------------------------------------------- Routes
@app.post("/api/event")
def ingest_event(ev: EventIn):
    eid = store.insert_event(ev.model_dump())
    return {"ok": True, "id": eid}


@app.post("/api/alert")
def ingest_alert(al: AlertIn):
    store.upsert_alert(al.model_dump())
    return {"ok": True}


@app.post("/api/status")
def ingest_status(st: StatusIn):
    store.upsert_status(
        st.component,
        st.ts,
        st.state,
        {
            "files_watched": st.files_watched,
            "watch_dir": st.watch_dir,
            "poll_interval": st.poll_interval,
            "alert_threshold": st.alert_threshold,
            "dry_run": st.dry_run,
        },
    )
    return {"ok": True}


@app.post("/api/backup-status")
def ingest_backup_status(bs: BackupStatusIn):
    store.upsert_status(
        "recovery_agent",
        bs.ts,
        bs.state,
        {
            "reason": bs.reason,
            "files_protected": bs.files_protected,
            "versions_stored": bs.versions_stored,
            "backed_up": bs.backed_up,
            "unchanged": bs.unchanged,
            "refused": bs.refused,
        },
    )
    store.insert_backup_events(bs.events)
    return {"ok": True}


@app.post("/api/recovery")
def ingest_recovery(rep: RecoveryIn):
    rid = store.insert_recovery(rep.model_dump(), source="live")
    return {"ok": True, "id": rid}


@app.get("/api/stats")
def get_stats():
    return store.get_stats()


@app.get("/api/events")
def get_events(
    since: Optional[float] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    only_scoring: bool = Query(default=False),
):
    return {"events": store.get_events(since=since, limit=limit, only_scoring=only_scoring)}


@app.get("/api/score-history")
def get_score_history(window: int = Query(default=60, ge=10, le=600)):
    return store.get_score_history(window=window)


@app.get("/api/alerts")
def get_alerts(limit: int = Query(default=25, ge=1, le=200)):
    return {"alerts": store.get_alerts(limit=limit)}


@app.get("/api/recoveries")
def get_recoveries(limit: int = Query(default=20, ge=1, le=100)):
    return {"recoveries": store.get_recoveries(limit=limit)}


@app.get("/api/backups")
def get_backups(limit: int = Query(default=40, ge=1, le=200)):
    return store.get_backups(limit=limit)


@app.post("/api/commands")
def create_command(cmd: CommandIn):
    allowed = {"restore", "reset_testdata", "resume"}
    if cmd.action not in allowed:
        raise HTTPException(status_code=400, detail=f"Unsupported action: {cmd.action}")
    if cmd.action == "resume" and not cmd.params.get("pid"):
        raise HTTPException(status_code=400, detail="pid is required for resume")
    created = store.enqueue_command(cmd.action, cmd.params)
    return {"ok": True, "command": created}


@app.get("/api/commands")
def list_commands(limit: int = Query(default=15, ge=1, le=100)):
    return {"commands": store.get_commands(limit=limit)}


@app.get("/api/commands/next")
def next_command(guard: bool = Query(default=True), host: str = Query(default="")):
    if guard:
        store.upsert_status("vm_guard", time.time(), "online", {"host": host})
    cmd = store.claim_next_command()
    return {"command": cmd}


@app.post("/api/commands/{cmd_id}/result")
def report_command_result(cmd_id: int, res: CommandResultIn):
    if res.status not in {"done", "failed"}:
        raise HTTPException(status_code=400, detail="status must be 'done' or 'failed'")
    updated = store.finish_command(cmd_id, res.status, res.message)
    if not updated:
        raise HTTPException(status_code=404, detail="Command not found")
    return {"ok": True, "command": updated}


@app.post("/api/clear")
def clear_data():
    store.clear_all()
    return {"ok": True}


@app.post("/api/demo/run")
def run_demo():
    with _demo_lock:
        if _demo_status["running"]:
            return {"ok": True, "started": False, **_demo_status}
        _demo_status["running"] = True
        _demo_status["phase"] = "starting"
        _demo_status["message"] = "Starting live simulation..."
        threading.Thread(target=_run_demo_sequence, daemon=True).start()
    return {"ok": True, "started": True, **_demo_status}


@app.get("/api/demo/status")
def demo_status():
    return _demo_status


@app.post("/api/sync-local")
def sync_local(data_dir: Optional[str] = Query(default=None)):
    """Import existing events.db, status.json, and restore_*.json from RS_DATA_DIR / project root."""
    target = Path(data_dir) if data_dir else Path(os.environ.get("RS_DATA_DIR", str(PROJECT_ROOT)))
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Directory not found: {target}")

    imported = {"events": 0, "alerts": 0, "recoveries": 0}
    db_file = target / "events.db"
    if db_file.exists():
        conn = sqlite3.connect(str(db_file))
        conn.row_factory = sqlite3.Row
        try:
            for r in conn.execute("SELECT ts, action, path, dest, entropy, points, score FROM events ORDER BY id DESC LIMIT 200"):
                store.insert_event(dict(r))
                imported["events"] += 1
            for r in conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 50"):
                d = dict(r)
                try:
                    d["reasons"] = json.loads(d.get("reasons") or "{}")
                except ValueError:
                    d["reasons"] = {}
                store.upsert_alert(d)
                imported["alerts"] += 1
        finally:
            conn.close()

    for rfile in sorted(target.glob("restore_*.json")):
        try:
            rep = json.loads(rfile.read_text(encoding="utf-8"))
            store.insert_recovery(rep, source=rfile.name)
            imported["recoveries"] += 1
        except (OSError, ValueError):
            continue

    status_file = target / "status.json"
    if status_file.exists():
        try:
            st = json.loads(status_file.read_text(encoding="utf-8"))
            store.upsert_status("detector", st.get("ts", time.time()), "synced", {
                "files_watched": 0,
                "watch_dir": str(target),
                "alert_threshold": 60,
                "dry_run": False,
            })
        except (OSError, ValueError):
            pass

    return {"ok": True, "source": str(target), "imported": imported}


@app.get("/api/test-results")
def get_test_results(data_dir: Optional[str] = Query(default=None)):
    """Read results.csv if present (from run_all.py) for benchmark context."""
    target = Path(data_dir) if data_dir else Path(os.environ.get("RS_DATA_DIR", str(PROJECT_ROOT)))
    csv_path = target / "results.csv"
    if not csv_path.exists():
        return {"present": False, "rows": []}
    with open(csv_path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return {"present": True, "rows": rows}


# Serve built React app if present (single-command production mode)
if DIST_DIR.exists() and (DIST_DIR / "index.html").exists():
    assets_dir = DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = DIST_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(DIST_DIR / "index.html"))
