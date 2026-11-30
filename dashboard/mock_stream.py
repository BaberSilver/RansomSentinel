"""
Streams a realistic attack + containment + recovery sequence over HTTP to the dashboard API.
Useful for testing the live ingestion endpoints without running the Windows VM.

  python dashboard/mock_stream.py
  python dashboard/mock_stream.py --url http://127.0.0.1:8000
"""
import argparse
import hashlib
import time
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from telemetry import post_once  # noqa: E402


def sha(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    args = ap.parse_args()
    url = args.url

    print(f"Streaming mock RansomSentinel sequence to {url} ...")
    now = time.time()
    post_once(url, "/api/status", {
        "ts": now,
        "component": "detector",
        "state": "watching",
        "files_watched": 62,
        "watch_dir": r"C:\TestData",
        "poll_interval": 0.5,
        "alert_threshold": 60,
        "dry_run": False,
    })
    post_once(url, "/api/backup-status", {
        "ts": now,
        "state": "calm",
        "reason": "score 0",
        "files_protected": 62,
        "versions_stored": 62,
        "backed_up": 62,
        "unchanged": 0,
        "refused": 0,
        "events": [],
    })
    time.sleep(0.8)

    files = [
        (r"C:\TestData\!0000_accounts_backup.txt", 7.98, 60, 60),
        (r"C:\TestData\docs\document_000.txt", 7.99, 20, 80),
        (r"C:\TestData\docs\document_001.txt", 7.97, 20, 100),
    ]
    alert_ts = None
    for idx, (path, ent, pts, score) in enumerate(files):
        t = time.time()
        post_once(url, "/api/event", {
            "ts": t, "action": "modified", "path": path, "dest": None,
            "entropy": ent, "points": pts, "score": score,
        })
        if idx == 0:
            alert_ts = t
            post_once(url, "/api/alert", {
                "ts": alert_ts, "score": score, "reasons": {"canary": 1, "entropy_jump": 1},
                "response": "attributing...", "files_involved": [path],
            })
            post_once(url, "/api/backup-status", {
                "ts": t, "state": "paused", "reason": "alert 0s ago",
                "files_protected": 62, "versions_stored": 62,
                "events": [{"ts": t, "kind": "paused", "reason": "alert active"}],
            })
        time.sleep(0.4)
        post_once(url, "/api/event", {
            "ts": time.time(), "action": "moved", "path": path, "dest": path + ".sim",
            "entropy": ent, "points": 10 if idx > 0 else 0, "score": score + (10 if idx > 0 else 0),
        })

    time.sleep(0.5)
    post_once(url, "/api/alert", {
        "ts": alert_ts,
        "score": 120,
        "reasons": {"canary": 1, "entropy_jump": 3, "type_mismatch": 2},
        "pid": 4484,
        "process": "python.exe",
        "response": "suspended (11 ms)",
        "decided_ts": time.time(),
        "files_involved": [f[0] for f in files],
        "expected_bytes": 98304,
        "suspects": [{"pid": 4484, "name": "python.exe", "written_bytes": 102400, "match": 0.96}],
    })
    time.sleep(1.0)
    rels = ["!0000_accounts_backup.txt", r"docs\document_000.txt", r"docs\document_001.txt"]
    post_once(url, "/api/recovery", {
        "time": time.time(),
        "cutoff": alert_ts,
        "dry_run": False,
        "files_checked": 62,
        "already_ok": 59,
        "damaged": 3,
        "restored": 3,
        "verified": 3,
        "recovery_success_pct": 100.0,
        "quarantined": [r + ".sim" for r in rels],
        "no_backup_files": [],
        "failures": [],
        "files": [
            {
                "file": r,
                "problem": "missing",
                "sha256_expected": sha(r),
                "sha256_found_before": None,
                "restored": True,
                "verified": True,
                "error": "",
                "quarantined": [r + ".sim"],
            }
            for r in rels
        ],
    })
    print("Done.")


if __name__ == "__main__":
    main()
