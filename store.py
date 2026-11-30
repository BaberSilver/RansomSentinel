"""
The detector's log (events.db). Two tables: every file event, and every alert.
Only the main loop writes to it, so no locking is needed.
"""
import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts REAL,              -- unix time we noticed the event
    action TEXT,          -- created / modified / deleted / moved
    path TEXT,
    dest TEXT,            -- new name for 'moved'
    entropy REAL,         -- how random the file looks (empty if not measured)
    points INTEGER,       -- risk points this event added
    score INTEGER         -- risk score right after this event
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    ts REAL,
    score INTEGER,
    reasons TEXT,         -- which warning signs fired, and how often
    pid INTEGER,
    process TEXT,
    response TEXT,        -- e.g. 'dry-run', 'suspended (12 ms)', 'no suspect'
    decided_ts REAL       -- when the culprit was chosen and handled
);
"""


class Store:
    def __init__(self, db_path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.executescript(SCHEMA)
        try:   # very old logs do not have this column yet
            self.conn.execute("ALTER TABLE alerts ADD COLUMN decided_ts REAL")
        except sqlite3.OperationalError:
            pass
        self.conn.commit()

    def log_event(self, ts, action, path, dest, entropy, points, score):
        self.conn.execute(
            "INSERT INTO events (ts, action, path, dest, entropy, points, score) VALUES (?,?,?,?,?,?,?)",
            (ts, action, path, dest, entropy, points, score))
        self.conn.commit()

    def log_alert(self, ts, score, reasons, pid, process, response, decided_ts):
        self.conn.execute(
            "INSERT INTO alerts (ts, score, reasons, pid, process, response, decided_ts) VALUES (?,?,?,?,?,?,?)",
            (ts, score, json.dumps(reasons), pid, process, response, decided_ts))
        self.conn.commit()

    def close(self):
        self.conn.close()


def write_status(path, score, last_alert):
    """Keep status.json up to date so the backup agent knows when things are calm.
    It is written in one step so a reader never sees half a file."""
    tmp = path.with_suffix(".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"ts": time.time(), "score": score, "last_alert_ts": last_alert}), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass                                              # a status file must never crash the detector
