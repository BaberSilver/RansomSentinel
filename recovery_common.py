"""
Recovery store: the pieces shared by recovery_agent.py (makes backups) and tools\\restore.py (puts them back).

Layout of the store (C:\\RecoveryStore, readable only by the sentinel-svc account and SYSTEM):

  manifest.db            SQLite: one row per backed-up VERSION of a file (path, SHA-256, size, time, entropy)
  objects\\ab\\<sha256>    the backed-up file contents, named by their own SHA-256 (never overwritten)
  quarantine\\<run>\\...   encrypted leftovers (x.txt.sim) moved out of the protected folder by restore.py
  reports\\               one report per restore

A file is stored under its SHA-256, so a version can never be overwritten by a later one, and the
name itself proves what the content must be (restore.py re-hashes it before using it).
"""
import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config as C  # noqa: E402

# ---------------------------------------------------------------- settings (recovery part)
STORE_DIR = Path(os.environ.get("RS_STORE_DIR", r"C:\RecoveryStore"))
STATUS_PATH = C.DATA_DIR / "status.json"     # optional: written by the detector (see RECOVERY.md)
AGENT_POLL = 2.0             # seconds between backup passes
KEEP_VERSIONS = 3            # versions kept per file
CALM_AFTER_ALERT = 30        # no backups until this many seconds after the last alert
CALM_SCORE = 30              # ...and none while the risk score is this high or higher
SETTLE_SECONDS = 1.0         # a file changed less than this long ago may still be being written
STATUS_STALE = C.SCORE_WINDOW   # a score older than the score window has already decayed to 0
SUSPICIOUS_EXT = {".sim", ".locked", ".encrypted", ".enc", ".crypt", ".crypted"}   # never backed up


def object_path(store, sha):
    return Path(store) / "objects" / sha[:2] / sha


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def clock(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))


def set_hidden(path, hidden):
    """Canary files are hidden; a hidden file cannot be opened for writing on Windows."""
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02 if hidden else 0x80)


# ---------------------------------------------------------------- manifest
SCHEMA = """
CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY,
    relpath TEXT NOT NULL,      -- path inside the protected folder, e.g. docs\\document_001.txt
    sha256 TEXT NOT NULL,
    size INTEGER,
    mtime_ns INTEGER,           -- modification time of the original when it was copied
    entropy REAL,               -- entropy of its first 64 KB at backup time
    backed_up_ts REAL           -- unix time of the backup
);
CREATE INDEX IF NOT EXISTS versions_path ON versions (relpath, backed_up_ts);
"""


class Manifest:
    def __init__(self, store_dir):
        self.store = Path(store_dir)
        (self.store / "objects").mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.store / "manifest.db"), timeout=5)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def latest(self, relpath):
        return self.conn.execute("SELECT * FROM versions WHERE relpath=? ORDER BY backed_up_ts DESC, id DESC LIMIT 1",
                                 (relpath,)).fetchone()

    def version_before(self, relpath, ts):
        """The newest version backed up strictly before time `ts` (None = no good backup)."""
        return self.conn.execute("SELECT * FROM versions WHERE relpath=? AND backed_up_ts < ? "
                                 "ORDER BY backed_up_ts DESC, id DESC LIMIT 1", (relpath, ts)).fetchone()

    def paths_before(self, ts):
        return [r[0] for r in self.conn.execute(
            "SELECT DISTINCT relpath FROM versions WHERE backed_up_ts < ? ORDER BY relpath", (ts,))]

    def touch(self, row_id, size, mtime_ns):
        self.conn.execute("UPDATE versions SET size=?, mtime_ns=? WHERE id=?", (size, mtime_ns, row_id))
        self.conn.commit()

    def add(self, relpath, sha, size, mtime_ns, entropy, ts):
        self.conn.execute("INSERT INTO versions (relpath, sha256, size, mtime_ns, entropy, backed_up_ts) "
                          "VALUES (?,?,?,?,?,?)", (relpath, sha, size, mtime_ns, entropy, ts))
        self.conn.commit()
        self.prune(relpath)

    def prune(self, relpath):
        """Keep only the newest KEEP_VERSIONS versions of a file; delete stored contents nobody uses any more."""
        old = self.conn.execute("SELECT id, sha256 FROM versions WHERE relpath=? ORDER BY backed_up_ts DESC, id DESC "
                                "LIMIT -1 OFFSET ?", (relpath, KEEP_VERSIONS)).fetchall()
        for row in old:
            self.conn.execute("DELETE FROM versions WHERE id=?", (row["id"],))
        self.conn.commit()
        for row in old:
            still_used = self.conn.execute("SELECT 1 FROM versions WHERE sha256=? LIMIT 1", (row["sha256"],)).fetchone()
            if not still_used:
                try:
                    object_path(self.store, row["sha256"]).unlink()
                except OSError:
                    pass

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------- is it calm?
def read_state(now=None):
    """
    Where does the detector stand? Returns (score, last_alert_ts, source), or None if nothing is available.
    1. status.json (written by the detector: {"ts": ..., "score": ..., "last_alert_ts": ...})
    2. else the detector's own events.db (read-only): last alert + score after the last event
    A score older than STATUS_STALE seconds has decayed to 0 (the detector only keeps 10 s of points).
    Returns ("error", ...) if a source exists but could not be read right now (treat as NOT calm).
    """
    now = now or time.time()
    try:
        if STATUS_PATH.exists():
            d = json.loads(STATUS_PATH.read_text())
            score = d.get("score", 0) if now - float(d.get("ts", 0)) <= STATUS_STALE else 0
            return float(score), d.get("last_alert_ts"), "status.json"
    except (OSError, ValueError, TypeError):
        return "error", None, "status.json"
    try:
        if C.DB_PATH.exists():
            conn = sqlite3.connect(C.DB_PATH.as_uri() + "?mode=ro", uri=True, timeout=1)
            try:
                alert = conn.execute("SELECT MAX(ts) FROM alerts").fetchone()[0]
                ev = conn.execute("SELECT ts, score FROM events ORDER BY id DESC LIMIT 1").fetchone()
            finally:
                conn.close()
            score = ev[1] if ev and now - ev[0] <= STATUS_STALE else 0
            return float(score or 0), alert, "events.db"
    except sqlite3.Error:
        return "error", None, "events.db"
    return None


def is_calm(now=None):
    """(calm?, why). No status source at all = calm (the detector may simply not be running)."""
    now = now or time.time()
    state = read_state(now)
    if state is None:
        return True, "no status source"
    score, last_alert, source = state
    if score == "error":
        return False, f"cannot read {source} (waiting)"
    if last_alert and now - float(last_alert) < CALM_AFTER_ALERT:
        return False, f"alert {now - float(last_alert):.0f}s ago"
    if score >= CALM_SCORE:
        return False, f"risk score {score:.0f}"
    return True, f"score {score:.0f}"


def last_alert_ts():
    """Time of the newest alert in the detector's events.db, or None."""
    try:
        conn = sqlite3.connect(C.DB_PATH.as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            return conn.execute("SELECT MAX(ts) FROM alerts").fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error:
        return None
