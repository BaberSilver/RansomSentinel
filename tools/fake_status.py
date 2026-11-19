"""
Writes a fake status.json so recovery_agent.py can be tested without the detector running.

  python tools\\fake_status.py calm            score 0, no alert
  python tools\\fake_status.py alert           an alert just happened, score 150
  python tools\\fake_status.py 45              any score you like (45 = busy, no backups)
  python tools\\fake_status.py clear           delete status.json again (agent falls back to events.db)

Format (this is what the detector should write after every event, see RECOVERY.md):
  {"ts": <unix time of this write>, "score": <risk score now>, "last_alert_ts": <unix time or null>}
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import recovery_common as R  # noqa: E402


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    what = sys.argv[1].lower()
    if what == "clear":
        R.STATUS_PATH.unlink(missing_ok=True)
        print("status.json removed")
        return
    now = time.time()
    if what == "calm":
        data = {"ts": now, "score": 0, "last_alert_ts": None}
    elif what == "alert":
        data = {"ts": now, "score": 150, "last_alert_ts": now}
    else:
        data = {"ts": now, "score": float(what), "last_alert_ts": None}
    R.STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
    R.STATUS_PATH.write_text(json.dumps(data))
    print(f"wrote {R.STATUS_PATH}: {data}")
    print("(a score older than 10 s counts as 0, so re-run this to keep it 'busy')")


if __name__ == "__main__":
    main()
