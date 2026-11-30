"""
Shared by the backup agent (makes backups) and the restore tool (puts files back).

The backup folder (C:\\RecoveryStore by default, openable only by one secure user and Windows) holds:

  manifest.db            one row per saved version of a file (name, fingerprint, size, time)
  objects\\ab\\<hash>      the saved contents, named after their own fingerprint (SHA-256)
  quarantine\\<run>\\...   scrambled leftovers (x.txt.sim) moved out of the protected folder by a restore
  reports\\               one report per restore

Because a file is saved under its own fingerprint, a saved version can never be overwritten by a
later one, and the restore tool can check a copy is untouched before using it.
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

# ---------------------------------------------------------------- settings
STORE_DIR = Path(os.environ.get("RS_STORE_DIR", r"C:\RecoveryStore"))
STATUS_PATH = C.DATA_DIR / "status.json"     # written by the detector
AGENT_POLL = 2.0             # seconds between backup rounds
KEEP_VERSIONS = 3            # how many old versions of each file we keep
CALM_AFTER_ALERT = 30        # no backups for this many seconds after an alert
CALM_SCORE = 30              # ...and none while the risk score is this high
SETTLE_SECONDS = 1.0         # a file changed this recently may still be being written
STATUS_STALE = C.SCORE_WINDOW   # an older score has already faded to zero
SUSPICIOUS_EXT = {".sim", ".locked", ".encrypted", ".enc", ".crypt", ".crypted"}   # ransomware-style endings: never backed up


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
    """The decoy files are hidden, and Windows will not let you overwrite a hidden file, so unhide to restore."""
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02 if hidden else 0x80)


# ---------------------------------------------------------------- list of saved versions
SCHEMA = """
CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY,
    relpath TEXT NOT NULL,      -- path inside the protected folder
    sha256 TEXT NOT NULL,
    size INTEGER,
    mtime_ns INTEGER,           -- when the original was last changed
    entropy REAL,               -- how random the file looked when saved
    backed_up_ts REAL           -- when it was saved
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
        """The newest version saved before the given time (None = there is no good copy)."""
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
        """Keep only the newest few versions of a file and delete saved contents nobody uses any more."""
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


# ---------------------------------------------------------------- is it calm right now?
def read_state(now=None):
    """
    How is the detector doing? Returns (score, time of last alert, where we learned it), or None if unknown.
    It reads status.json, and if that is missing, the detector's own log (read-only).
    A score older than a few seconds has already faded to zero.
    "error" as the score means the information exists but could not be read right now (counts as NOT calm).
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
    """Is it safe to back up now? Returns (yes/no, why). If there is no information at all we assume yes."""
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
    """When the newest alert happened, from the detector's log, or None."""
    try:
        conn = sqlite3.connect(C.DB_PATH.as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            return conn.execute("SELECT MAX(ts) FROM alerts").fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error:
        return None
