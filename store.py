"""
SQLite event log. Only the main thread writes to it (events arrive through a queue),
so we don't need locks. Two tables: every file event, and every alert.
"""
import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts REAL,              -- unix time we received the event
    action TEXT,          -- created / modified / deleted / moved
    path TEXT,
    dest TEXT,            -- new path for 'moved'
    entropy REAL,         -- NULL if not measured
    points INTEGER,       -- risk points this event added
    score INTEGER         -- risk score right after this event
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    ts REAL,
    score INTEGER,
    reasons TEXT,         -- JSON: which signals fired and how often
    pid INTEGER,
    process TEXT,
    response TEXT,        -- e.g. 'dry-run', 'suspended (12 ms)', 'no suspect'
    decided_ts REAL       -- when the suspect was chosen / response done (can be after ts)
);
"""


class Store:
    def __init__(self, db_path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.executescript(SCHEMA)
        try:   # databases made by v0.1-v0.3 don't have this column yet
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
