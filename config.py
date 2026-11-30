"""
All settings live here. Change numbers here, not inside the other files.
The numbers are the ones we settled on after testing. The Settings tab in the app can also
change the main ones and saves them in settings.json.
"""
import os
from pathlib import Path

# ---------------------------------------------------------------- folders
# The RS_* environment variables are only for trying things out somewhere else.
WATCH_DIR = Path(os.environ.get("RS_WATCH_DIR", r"C:\TestData"))        # the folder we protect
DATA_DIR = Path(os.environ.get("RS_DATA_DIR", r"C:\RansomSentinel"))    # must be on the VM's own disk, not a shared folder
DB_PATH = DATA_DIR / "events.db"
STATUS_PATH = DATA_DIR / "status.json"                                   # lets the backup agent know if things are calm

# ---------------------------------------------------------------- watching
POLL_INTERVAL = 0.5          # seconds between folder checks (1 second missed too many files in fast attacks)

# ---------------------------------------------------------------- warning signs
ENTROPY_SAMPLE_BYTES = 64 * 1024   # only the first 64 KB of a file is checked
HIGH_ENTROPY = 7.5                 # "randomness" score (0-8). Scrambled data is close to 8
ENTROPY_JUMP = 1.5                 # an existing file getting this much more random is suspicious
RATE_WINDOW = 10                   # seconds used for counting changed files
RATE_THRESHOLD = 20                # this many different files changed inside that time is suspicious

# Decoy files: hidden, sort first, and no real person ever opens them.
CANARY_NAMES = {"!0000_accounts_backup.txt", "!0000_passwords_old.txt"}

# ---------------------------------------------------------------- risk score
SCORE_WINDOW = 10            # points older than this many seconds stop counting
WEIGHTS = {
    "canary": 50,            # a decoy file was touched
    "entropy_jump": 10,      # an existing file suddenly looks scrambled
    "new_high_entropy": 0,   # a NEW random-looking file scores nothing (copying photos or zips is normal)
    "type_mismatch": 10,     # the file no longer matches its type, or its ending was changed
    "rate": 20,              # too many files changed at once
}
ALERT_THRESHOLD = 60
ALERT_COOLDOWN = 15          # seconds before another alert can fire

# A very slow attack never reaches 60 points in 10 seconds, so many scrambled files
# over a longer time also raise an alert.
SLOW_WINDOW = 60             # seconds
SLOW_JUMPS = 8               # scrambled files inside that time

# ---------------------------------------------------------------- finding and stopping the culprit
SAMPLE_EVERY = 1.0           # seconds between checks of how much each program has written
HISTORY = 60                 # seconds of that history we keep
ATTRIB_WINDOW = 5            # seconds of history used to pick the culprit
MIN_SUSPECT_BYTES = 16 * 1024   # ignore programs that wrote almost nothing
MIN_MATCH = 0.3              # a suspect must have written at least this close to the damaged files' size
CONFIDENT_MATCH = 0.5        # act at once when the best match is this good...
MATCH_MARGIN = 0.3           # ...and this far ahead of the second best (otherwise keep watching)
ATTRIB_RETRY = 5             # seconds to keep looking if no clear culprit yet
DRY_RUN = True               # True = only say who WOULD be frozen. The Start button decides live or dry.

# Never freeze these: stopping them would stop Windows itself.
NEVER_SUSPEND = {
    "system", "system idle process", "registry", "memory compression", "smss.exe",
    "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe", "taskhostw.exe", "wmiprvse.exe",
    "msmpeng.exe", "nissrv.exe", "searchindexer.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "sihost.exe", "fontdrvhost.exe", "conhost.exe",
    "vboxservice.exe", "vboxtray.exe",          # VirtualBox helpers (only in the VM)
    "tiworker.exe", "trustedinstaller.exe",     # Windows Update
    "usocoreworker.exe", "mousocoreworker.exe", "compattelrunner.exe", "spoolsv.exe",
    "audiodg.exe", "runtimebroker.exe", "smartscreen.exe", "securityhealthservice.exe",
}


# ---------------------------------------------------------------- settings saved from the app
def _load_saved_settings():
    import json
    try:
        saved = json.loads((DATA_DIR / "settings.json").read_text())
    except (OSError, ValueError):
        return
    for key, name, kind in (("alert_threshold", "ALERT_THRESHOLD", int), ("slow_jumps", "SLOW_JUMPS", int),
                            ("poll_interval", "POLL_INTERVAL", float), ("match_margin", "MATCH_MARGIN", float)):
        if key in saved:
            try:
                globals()[name] = kind(saved[key])
            except (TypeError, ValueError):
                pass
    if "watch_dir" in saved and "RS_WATCH_DIR" not in os.environ:
        globals()["WATCH_DIR"] = Path(saved["watch_dir"])


_load_saved_settings()
