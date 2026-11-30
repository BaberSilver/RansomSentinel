"""
All settings in one place. Change numbers here, not inside the code.
The weights and thresholds are STARTING values - tune them from test runs
and record why you chose the final values (that goes in the report).
"""
import os
from pathlib import Path

# ---------------------------------------------------------------- paths
# (the RS_* environment variables are only for testing somewhere else; normally leave them unset)
WATCH_DIR = Path(os.environ.get("RS_WATCH_DIR", r"C:\TestData"))        # folder we protect
DATA_DIR = Path(os.environ.get("RS_DATA_DIR", r"C:\RansomSentinel"))    # local disk (SQLite must NOT live in the VirtualBox shared folder)
DB_PATH = DATA_DIR / "events.db"
STATUS_PATH = DATA_DIR / "status.json"                                   # calm/score state read by recovery_agent.py
DASHBOARD_URL = os.environ.get("RS_DASHBOARD_URL", "http://192.168.56.1:8000").strip()

# ---------------------------------------------------------------- change detection
POLL_INTERVAL = 0.5          # seconds; polling was the only mode that was fast and complete on our VM.
                             # 1.0 s lost 6-9 files in fast attacks (5 files/s); 0.5 s halves the wait.

# ---------------------------------------------------------------- signals
ENTROPY_SAMPLE_BYTES = 64 * 1024   # read only the first 64 KB of a file
HIGH_ENTROPY = 7.5                 # bits per byte; encrypted/random data is close to 8
ENTROPY_JUMP = 1.5                 # a jump this big on an EXISTING file is suspicious
RATE_WINDOW = 10                   # seconds for the change-rate signal
RATE_THRESHOLD = 20                # distinct files changed inside RATE_WINDOW

# Canary (decoy) files: hidden, names sort first, never opened by a real user.
CANARY_NAMES = {"!0000_accounts_backup.txt", "!0000_passwords_old.txt"}

# ---------------------------------------------------------------- risk score
SCORE_WINDOW = 10            # seconds of points that count towards the score
WEIGHTS = {
    "canary": 50,            # any change to a canary file
    "entropy_jump": 10,      # an existing file jumped to near-random content
    "new_high_entropy": 0,   # a NEW high-entropy file (0 = ignore: copying photos/zips must not alarm)
    "type_mismatch": 10,     # magic bytes no longer match the extension, or extension changed
    "rate": 20,              # too many distinct files changed in RATE_WINDOW
}
ALERT_THRESHOLD = 60
ALERT_COOLDOWN = 15          # seconds before another alert can fire

# Slow-attack rule: a 1 file / 2 s attack only reaches ~50 points per 10 s and slipped under
# the threshold in our tests, so we also alert on many entropy jumps over a longer window.
SLOW_WINDOW = 60             # seconds
SLOW_JUMPS = 8               # entropy jumps inside SLOW_WINDOW

# ---------------------------------------------------------------- attribution / response
SAMPLE_EVERY = 1.0           # seconds between psutil write-counter samples
HISTORY = 60                 # seconds of samples kept (long enough for the slow-attack rule)
ATTRIB_WINDOW = 5            # seconds of samples used to pick the suspect
MIN_SUSPECT_BYTES = 16 * 1024   # ignore processes that wrote less than this (they were blamed with "0KB")
MIN_MATCH = 0.3              # a suspect's writes must be at least this close to the damaged files' size
CONFIDENT_MATCH = 0.5        # act at once if the best match is this good...
MATCH_MARGIN = 0.3           # ...and this far ahead of the second-best process (else keep watching)
ATTRIB_RETRY = 5             # seconds to keep retrying if no good suspect yet (alert can fire on the 1st canary)
DRY_RUN = True               # True = only print who WOULD be suspended (keep True until Week B)

# Never suspend these: freezing them would freeze Windows (fail-safe).
NEVER_SUSPEND = {
    "system", "system idle process", "registry", "memory compression", "smss.exe",
    "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe", "taskhostw.exe", "wmiprvse.exe",
    "msmpeng.exe", "nissrv.exe", "searchindexer.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "sihost.exe", "fontdrvhost.exe", "conhost.exe",
    "vboxservice.exe", "vboxtray.exe",          # VirtualBox Guest Additions (VM only)
    "tiworker.exe", "trustedinstaller.exe",     # Windows Update / servicing (TiWorker was once blamed)
    "usocoreworker.exe", "mousocoreworker.exe", "compattelrunner.exe", "spoolsv.exe",
    "audiodg.exe", "runtimebroker.exe", "smartscreen.exe", "securityhealthservice.exe",
}
