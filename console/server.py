"""
RansomSentinel: the one app for everything.

Open the page and use the buttons instead of typing commands. The page offers a few big actions
(start protection, simulate an attack, restore my files) and keeps the detail in the Setup tab.
It also shows live numbers, holds the settings, and can create a locked-down user and folder
for the backups.

Run it as Administrator (the detector needs that to freeze programs):
    python console\\server.py          or the packaged RansomSentinel.exe
Then open http://127.0.0.1:8800 (it opens by itself).

The exe also works like Python: "RansomSentinel.exe some_script.py args" runs that script.
That is how the page starts the detector and the other tools.
"""
import collections
import csv
import ctypes
import json
import os
import re
import runpy
import secrets
import sqlite3
import string
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil

FROZEN = getattr(sys, "frozen", False)
if FROZEN:
    ROOT = Path(sys._MEIPASS)
    HERE = ROOT / "console"
else:
    HERE = Path(__file__).resolve().parent
    ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import config as C  # noqa: E402

PY = sys.executable
PORT = int(os.environ.get("RS_CONSOLE_PORT", "8800"))
SETTINGS_FILE = C.DATA_DIR / "settings.json"
IS_WINDOWS = os.name == "nt"
NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
NEW_CONSOLE = 0x00000010 if IS_WINDOWS else 0

USER_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
FOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$")
RESERVED_USERS = {"administrator", "guest", "system", "defaultaccount", "wdagutilityaccount"}
DEFAULTS = {
    "store_dir": os.environ.get("RS_STORE_DIR", r"C:\RecoveryStore"),
    "secure_user": "sentinel-svc",
    "secure_base": r"C:\SecureFolders",
}
# Settings the page can change: name -> (type, lowest, highest)
TUNING = {
    "alert_threshold": (int, 10, 500),
    "slow_jumps": (int, 2, 50),
    "poll_interval": (float, 0.1, 5.0),
    "match_margin": (float, 0.05, 0.9),
}
# The attack choices on the page: name -> (how files are hit, speed, avoid decoys)
ATTACKS = {
    "fast": ("rename", "fast", False),
    "no_decoys": ("rename", "fast", True),
    "slow": ("rename", "1s", False),
    "stealth": ("rename", "2s", True),
}
SPEEDS = {"fast": ["--delay", "0.2", "--limit", "50"],
          "1s": ["--delay", "1", "--limit", "20"],
          "2s": ["--delay", "2", "--limit", "15"]}


class Refused(Exception):
    """The request is fine but cannot be done right now."""


# ================================================================ settings
_settings_lock = threading.Lock()


def load_settings():
    data = dict(DEFAULTS)
    try:
        data.update(json.loads(SETTINGS_FILE.read_text()))
    except (OSError, ValueError):
        pass
    return data


def save_settings(changes):
    with _settings_lock:
        data = {}
        try:
            data = json.loads(SETTINGS_FILE.read_text())
        except (OSError, ValueError):
            pass
        data.update(changes)
        SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(data, indent=2))


def current_settings():
    s = load_settings()
    out = {"watch_dir": s.get("watch_dir", str(C.WATCH_DIR)), "store_dir": s["store_dir"],
           "secure_user": s["secure_user"]}
    for key in TUNING:
        out[key] = s.get(key, getattr(C, key.upper()))
    return out


def update_settings(body):
    changes = {}
    for key, value in body.items():
        if key in TUNING:
            kind, low, high = TUNING[key]
            try:
                value = kind(value)
            except (TypeError, ValueError):
                raise Refused(f"{key.replace('_', ' ')} must be a number.")
            if not low <= value <= high:
                raise Refused(f"{key.replace('_', ' ')} must be between {low} and {high}.")
        elif key in ("watch_dir", "store_dir"):
            value = str(value).strip()
            if not Path(value).is_absolute():
                raise Refused(f"{key.replace('_', ' ')} must be a full path like C:\\TestData.")
        elif key == "secure_user":
            value = str(value).strip()
            if not USER_RE.match(value):
                raise Refused("User name: 1-20 letters, digits, - or _.")
        else:
            continue
        changes[key] = value
    save_settings(changes)
    return "Saved. Restart protection to use the new values."


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if IS_WINDOWS else False
    except OSError:
        return False


# ================================================================ programs started from the page
def kill_tree(pid):
    try:
        parent = psutil.Process(pid)
        for p in parent.children(recursive=True) + [parent]:
            try:
                p.kill()
            except psutil.Error:
                pass
    except psutil.Error:
        pass


class Job:
    """One program started from the page, with its recent output."""

    def __init__(self, name):
        self.name = name
        self.proc = None
        self.label = ""
        self.started = None
        self.lines = collections.deque(maxlen=800)
        self.total = 0
        self.lock = threading.Lock()

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def start(self, cmd, label, keep=False):
        if not keep:
            with self.lock:
                self.lines.clear()
                self.total = 0
        self.label = label
        self.started = time.time()
        self.proc = subprocess.Popen(cmd, cwd=ROOT, env=child_env(), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     creationflags=NO_WINDOW)
        self.note(f"> {label}")
        threading.Thread(target=self._pump, args=(self.proc,), daemon=True).start()

    def note(self, text):
        with self.lock:
            self.lines.append(text)
            self.total += 1

    def _pump(self, proc):
        for raw in iter(proc.stdout.readline, b""):
            self.note(raw.decode(errors="replace").rstrip())
        self.note(f"[finished, exit code {proc.wait()}]")

    def wait(self, timeout=300):
        if self.proc:
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.3)                      # let the last output lines arrive

    def stop(self):
        if self.running():
            kill_tree(self.proc.pid)

    def read(self, since):
        with self.lock:
            new = max(0, min(self.total - since, len(self.lines)))
            return self.total, list(self.lines)[len(self.lines) - new:]

    def info(self):
        return {"running": self.running(), "label": self.label,
                "exit": None if self.running() or not self.proc else self.proc.returncode}


JOBS = {n: Job(n) for n in ("detector", "recovery", "attack", "task")}
DETECTOR, BACKUPS, ATTACK, TASK = (JOBS[n] for n in ("detector", "recovery", "attack", "task"))
_sequence_lock = threading.Lock()


def child_env():
    env = os.environ.copy()
    env["RS_STORE_DIR"] = load_settings()["store_dir"]
    env["PYTHONUNBUFFERED"] = "1"
    return env


def py(script, *args):
    return [PY, "-u", str(ROOT / script), *args]


def in_background(steps, name):
    """Run a multi-step action without making the page wait. Only one at a time."""
    if not _sequence_lock.acquire(blocking=False):
        raise Refused("Another action is still running. Give it a moment.")

    def work():
        try:
            steps()
        except Exception as e:                   # show the problem on the page instead of failing silently
            TASK.note(f"Problem: {e}")
        finally:
            _sequence_lock.release()
    threading.Thread(target=work, daemon=True, name=name).start()


def run_to_end(script_args, label, keep=False):
    """Run a tool and wait for it to finish, showing its output in the Task panel."""
    TASK.start(py(*script_args), label, keep)
    TASK.wait()


def has_test_files():
    return watched_files(current_settings()["watch_dir"]) > 0


# ================================================================ the actions behind the buttons
ACTIONS = {}


def action(fn):
    ACTIONS[fn.__name__] = fn
    return fn


def need_no_task():
    if TASK.running() or _sequence_lock.locked():
        raise Refused("Wait for the current action to finish.")


@action
def protect(body):
    """Everything needed to be protected: test files, backups, then the detector."""
    if DETECTOR.running():
        raise Refused("Protection is already on.")
    need_no_task()
    live = body.get("live", True)

    def steps():
        if has_test_files():
            TASK.note("Test files found.")
        else:
            run_to_end(["tools/make_testdata.py"], "preparing test files")
        if not BACKUPS.running():
            BACKUPS.start(py("recovery_agent.py"), "backups")
            TASK.note("Making the first backups...")
            time.sleep(3)
        DETECTOR.start(py("main.py", "--live" if live else "--dry"), "detector " + ("(live)" if live else "(test mode)"))
        TASK.note("Protection is on.")
    in_background(steps, "protect")
    return "Starting protection..."


@action
def stop_protection(body):
    for job in (DETECTOR, BACKUPS, ATTACK):
        job.stop()
    return "Protection stopped."


@action
def attack(body):
    if ATTACK.running():
        raise Refused("An attack is already running.")
    kind = body.get("kind", "fast")
    if kind not in ATTACKS:
        raise Refused("Unknown attack.")
    if not has_test_files():
        raise Refused("There are no test files yet. Press Start protection first: it prepares them.")
    style, speed, skip = ATTACKS[kind]
    args = ["tools/simulate.py", *SPEEDS[speed], f"--{style}"] + (["--skip-canaries"] if skip else [])
    ATTACK.start(py(*args), f"attack: {kind.replace('_', ' ')}")
    return "Attack started."


@action
def recover(body):
    """Stop the attacker, put every damaged file back, then carry on protecting if it was on."""
    need_no_task()
    was_on = DETECTOR.running()
    live = "(test mode)" not in DETECTOR.label

    def steps():
        ATTACK.stop()
        DETECTOR.stop()                          # restoring rewrites the decoy files, which would raise an alert
        time.sleep(1)
        run_to_end(["tools/restore.py"], "restoring files")
        if was_on:
            DETECTOR.start(py("main.py", "--live" if live else "--dry"), "detector " + ("(live)" if live else "(test mode)"))
            TASK.note("Protection resumed.")
    in_background(steps, "recover")
    return "Restoring your files..."


@action
def reset(body):
    need_no_task()

    def steps():
        for job in (DETECTOR, BACKUPS, ATTACK):
            job.stop()
        time.sleep(1)
        run_to_end(["tools/make_testdata.py"], "reset test files")
    in_background(steps, "reset")
    return "Resetting the test files..."


@action
def preview_restore(body):
    need_no_task()
    if DETECTOR.running():
        raise Refused("Stop protection first.")
    TASK.start(py("tools/restore.py", "--dry-run"), "restore preview")
    return "Preview started."


@action
def unfreeze(body):
    need_no_task()
    try:
        pid = int(body.get("pid"))
    except (TypeError, ValueError):
        raise Refused("Enter the process number (PID) to unfreeze.")
    TASK.start(py("tools/resume.py", str(pid)), f"unfreeze process {pid}")
    return "Done."


@action
def normal_test(body):
    need_no_task()
    TASK.start(py("tools/benign.py"), "normal-use test")
    return "Normal-use test started."


@action
def full_test(body):
    need_no_task()
    if DETECTOR.running() or ATTACK.running():
        raise Refused("Stop protection first: the full test starts its own detector.")
    live = body.get("live", True)
    TASK.start(py("tools/run_all.py", *(["--live"] if live else [])), "full test run")
    return "Full test started. It takes about 5 minutes."


# ---- one step at a time (the Walkthrough tab)
@action
def backups_start(body):
    if BACKUPS.running():
        raise Refused("The backup agent is already running.")
    BACKUPS.start(py("recovery_agent.py"), "backups")
    return "Backups started."


@action
def backups_stop(body):
    BACKUPS.stop()
    return "Backups stopped."


@action
def detector_start(body):
    if DETECTOR.running():
        raise Refused("The detector is already running.")
    if not has_test_files():
        raise Refused("There are no test files yet. Do step 1 first.")
    live = body.get("live", True)
    DETECTOR.start(py("main.py", "--live" if live else "--dry"), "detector " + ("(live)" if live else "(test mode)"))
    return "Detector started."


@action
def detector_stop(body):
    DETECTOR.stop()
    return "Detector stopped."


@action
def attack_stop(body):
    ATTACK.stop()
    return "Attack stopped."


@action
def restore_only(body):
    """Stop the attacker and the detector, then restore. Protection stays off afterwards."""
    need_no_task()

    def steps():
        ATTACK.stop()
        DETECTOR.stop()
        time.sleep(1)
        run_to_end(["tools/restore.py"], "restoring files")
    in_background(steps, "restore")
    return "Restoring your files..."


@action
def run_everything(body):
    """The whole story in one go: reset, backups, detector, attack, restore, protection back on."""
    need_no_task()
    live = body.get("live", True)
    kind = body.get("kind", "fast")
    if kind not in ATTACKS:
        raise Refused("Unknown attack.")
    style, speed, skip = ATTACKS[kind]

    def steps():
        say = TASK.note
        for job in (DETECTOR, BACKUPS, ATTACK):
            job.stop()
        time.sleep(1)
        run_to_end(["tools/make_testdata.py"], "step 1 of 6: reset the test files")
        say("\nStep 2 of 6: start the backups")
        BACKUPS.start(py("recovery_agent.py"), "backups", keep=True)
        time.sleep(3)
        say("\nStep 3 of 6: start the detector")
        DETECTOR.start(py("main.py", "--live" if live else "--dry"), "detector " + ("(live)" if live else "(test mode)"))
        time.sleep(2)
        say("\nStep 4 of 6: launch the attack")
        alerts_before = detector_numbers()["alerts"]
        ATTACK.start(py("tools/simulate.py", *SPEEDS[speed], f"--{style}", *(["--skip-canaries"] if skip else [])),
                     f"attack: {kind.replace('_', ' ')}")
        deadline, alerted_at = time.time() + 45, None
        while time.time() < deadline and ATTACK.running():
            if alerted_at is None and detector_numbers()["alerts"] > alerts_before:
                alerted_at = time.time()
            if alerted_at and time.time() - alerted_at > 4:
                break
            time.sleep(0.5)
        ATTACK.stop()
        say("The attack is over (the attacker was frozen or finished).")
        say("\nStep 5 of 6: restore the damaged files")
        DETECTOR.stop()
        time.sleep(1)
        run_to_end(["tools/restore.py"], "restoring files", keep=True)
        say("\nStep 6 of 6: protection back on")
        DETECTOR.start(py("main.py", "--live" if live else "--dry"), "detector " + ("(live)" if live else "(test mode)"))
        say("Done. The whole story ran from start to finish.")
    in_background(steps, "everything")
    return "Running everything. Watch the Live tab."


def run_as_secure_user(script, label):
    s = load_settings()
    inner = f"set RS_STORE_DIR={s['store_dir']}&& cd /d {ROOT} && {PY} {script}"
    subprocess.Popen(f'runas /user:{s["secure_user"]} "cmd /k {inner}"', creationflags=NEW_CONSOLE)
    return f"{label}: a new window opened. Type the password for {s['secure_user']} there."


@action
def backups_as_user(body):
    return run_as_secure_user("recovery_agent.py", "Backups")


@action
def restore_as_user(body):
    if DETECTOR.running():
        raise Refused("Stop protection first: restoring rewrites the decoy files and would raise an alert.")
    return run_as_secure_user(r"tools\restore.py", "Restore")


# ================================================================ secure user + folder
def make_password():
    pools = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "-_"]
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice("".join(pools)) for _ in range(12)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def run_cmd(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, creationflags=NO_WINDOW)
    return r.returncode, (r.stdout + r.stderr).strip()


def create_secure_folder(user, folder, grant_testdata, use_as_store):
    if not IS_WINDOWS:
        raise Refused("Creating users and folder permissions only works on Windows.")
    if not is_admin():
        raise Refused("Start the app as Administrator to create users.")
    if not USER_RE.match(user) or user.lower() in RESERVED_USERS:
        raise Refused("User name: 1-20 letters, digits, - or _ (not a built-in account).")
    if not FOLDER_RE.match(folder):
        raise Refused("Folder name: letters, digits, - _ . only (no spaces or slashes).")

    path = Path(load_settings()["secure_base"]) / folder
    steps, password = [], None

    def step(name, ok, detail=""):
        steps.append({"step": name, "ok": ok, "detail": detail})
        return ok

    def result(ok_so_far=True):
        return {"ok": ok_so_far and all(s["ok"] for s in steps), "steps": steps, "password": password}

    if run_cmd(["net", "user", user])[0] == 0:
        step(f"User '{user}'", True, "already exists, left unchanged")
    else:
        password = make_password()
        code, out = run_cmd(["net", "user", user, password, "/add", "/passwordchg:no", "/expires:never"])
        if not step(f"Create user '{user}'", code == 0, "" if code == 0 else out):
            return result(False)

    try:
        path.mkdir(parents=True, exist_ok=True)
        step("Create folder", True, str(path))
    except OSError as e:
        step("Create folder", False, str(e))
        return result(False)

    code, out = run_cmd(["icacls", str(path), "/inheritance:r",
                         "/grant", f"{user}:(OI)(CI)F", "/grant", "SYSTEM:(OI)(CI)F"])
    if not step("Lock folder to this user and Windows", code == 0, "" if code == 0 else out):
        return result(False)

    watch = Path(current_settings()["watch_dir"])
    if grant_testdata:
        if watch.exists():
            code, out = run_cmd(["icacls", str(watch), "/grant", f"{user}:(OI)(CI)M"])
            step(f"Let '{user}' read and restore {watch}", code == 0, "" if code == 0 else out)
        else:
            step(f"Let '{user}' read and restore {watch}", False, "that folder does not exist yet")

    code, out = run_cmd(["icacls", str(path)])
    step("Check permissions", code == 0, out.replace(str(path), "").strip())
    if use_as_store:
        save_settings({"store_dir": str(path), "secure_user": user})
        step("Use as the backup folder", True, str(path))
    return result()


# ================================================================ numbers for the page
def open_ro(path):
    return sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=1)


def detector_numbers():
    out = {"alerts": 0, "score_now": 0, "recent_alerts": [], "series": [], "recent_events": [],
           "avg_decide_s": None, "window": [time.time() - 60, time.time()]}
    if not C.DB_PATH.exists():
        return out
    try:
        conn = open_ro(C.DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            now = time.time()
            out["alerts"] = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            last = conn.execute("SELECT ts, score FROM events ORDER BY id DESC LIMIT 1").fetchone()
            if last and now - last["ts"] <= C.SCORE_WINDOW:
                out["score_now"] = last["score"]
            avg = conn.execute("SELECT AVG(decided_ts - ts) FROM alerts WHERE decided_ts IS NOT NULL").fetchone()[0]
            out["avg_decide_s"] = round(avg, 2) if avg is not None else None
            for r in conn.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT 5"):
                out["recent_alerts"].append({
                    "ts": r["ts"], "score": r["score"], "process": r["process"], "pid": r["pid"],
                    "response": r["response"], "reasons": json.loads(r["reasons"] or "{}"),
                    "decide_s": round(r["decided_ts"] - r["ts"], 2) if r["decided_ts"] else None})
            end = now if last and now - last["ts"] <= 60 else ((last["ts"] + 2) if last else now)
            out["window"] = [end - 60, end]
            out["series"] = [[r["ts"], r["score"]] for r in conn.execute(
                "SELECT ts, score FROM events WHERE ts BETWEEN ? AND ? ORDER BY id", (end - 60, end))]
            out["recent_events"] = [
                {"ts": r["ts"], "action": r["action"], "file": Path(r["dest"] or r["path"]).name, "points": r["points"]}
                for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 12")]
        finally:
            conn.close()
    except (sqlite3.Error, ValueError):
        pass
    return out


def backup_numbers():
    store = Path(load_settings()["store_dir"])
    out = {"readable": False, "versions": 0, "files": 0}
    try:
        conn = open_ro(store / "manifest.db")
        try:
            out["versions"] = conn.execute("SELECT COUNT(*) FROM versions").fetchone()[0]
            out["files"] = conn.execute("SELECT COUNT(DISTINCT relpath) FROM versions").fetchone()[0]
            out["readable"] = True
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        pass
    return out


def restore_numbers():
    try:
        newest = max(C.DATA_DIR.glob("restore_*.json"), key=lambda p: p.stat().st_mtime)
        d = json.loads(newest.read_text())
        return {"damaged": d.get("damaged"), "verified": d.get("verified"),
                "pct": d.get("recovery_success_pct"), "dry_run": d.get("dry_run"), "ts": d.get("time")}
    except (ValueError, OSError):
        return None


def test_numbers():
    try:
        with open(C.DATA_DIR / "results.csv", newline="") as f:
            rows = list(csv.DictReader(f))
    except OSError:
        return None
    attacks = [r for r in rows if not r["run"].startswith("benign_")]
    benign = [r for r in rows if r["run"].startswith("benign_")]
    detected = [r for r in attacks if r["detected"] == "yes"]
    judged = [r for r in detected if r["correct_suspect"] in ("yes", "NO")]
    return {"attacks": len(attacks), "detected": len(detected), "judged": len(judged),
            "correct": sum(r["correct_suspect"] == "yes" for r in judged),
            "benign": len(benign), "false_alarms": sum(r["detected"] == "FALSE ALARM" for r in benign)}


def watched_files(folder):
    return sum(len(files) for _, _, files in os.walk(folder))


def headline(detector, files, restore):
    """One plain sentence about where things stand."""
    recent = detector["recent_alerts"][0] if detector["recent_alerts"] else None
    if recent and restore and not restore["dry_run"] and (restore["ts"] or 0) > recent["ts"] and time.time() - restore["ts"] < 180:
        return {"tone": "ok", "text": "Files restored", "sub": f"{restore['verified']} of {restore['damaged']} damaged files were put back and checked."}
    if recent and time.time() - recent["ts"] < 180:
        who = f" ({recent['process']})" if recent["process"] else ""
        if recent["response"].startswith("suspended"):
            return {"tone": "ok", "text": "Attack stopped", "sub": f"The attacker{who} was frozen. Use Restore to get your files back."}
        if recent["response"] in ("attributing...", ""):
            return {"tone": "warn", "text": "Attack detected", "sub": "Finding the attacker..."}
        return {"tone": "bad", "text": "Attack detected", "sub": f"Response: {recent['response']}. Use Restore to get your files back."}
    if DETECTOR.running() and BACKUPS.running():
        return {"tone": "ok", "text": "Protected", "sub": f"Watching {files} files. Backups are running."}
    if DETECTOR.running():
        return {"tone": "warn", "text": "Detector on, backups off", "sub": "Files are watched but not being backed up."}
    return {"tone": "off", "text": "Protection is off", "sub": "Press Start protection."}


def state():
    s = current_settings()
    files = watched_files(s["watch_dir"])
    det, restore = detector_numbers(), restore_numbers()
    return {"admin": is_admin(), "windows": IS_WINDOWS, "threshold": s["alert_threshold"], "settings": s,
            "files_watched": files, "headline": headline(det, files, restore),
            "busy": TASK.running() or _sequence_lock.locked(),
            "jobs": {n: j.info() for n, j in JOBS.items()},
            "detector": det, "backups": backup_numbers(), "restore": restore, "tests": test_numbers()}


# ================================================================ web server
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data, ctype="application/json"):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _host_ok(self):
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "forbidden"})
        path, _, query = self.path.partition("?")
        if path == "/":
            return self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if path == "/api/state":
            return self._send(200, state())
        if path == "/api/log":
            args = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
            job = JOBS.get(args.get("job", ""))
            if not job:
                return self._send(404, {"error": "no such job"})
            try:
                since = int(args.get("since", "0"))
            except ValueError:
                since = 0
            total, lines = job.read(since)
            return self._send(200, {"total": total, "lines": lines})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        # The custom header stops other websites from driving this page.
        if not self._host_ok() or self.headers.get("X-RS-Console") != "1":
            return self._send(403, {"error": "forbidden"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad request"})
        try:
            if self.path == "/api/run":
                fn = ACTIONS.get(body.get("action", ""))
                if not fn:
                    raise Refused("Unknown action.")
                return self._send(200, {"ok": True, "message": fn(body)})
            if self.path == "/api/settings":
                return self._send(200, {"ok": True, "message": update_settings(body), "settings": current_settings()})
            if self.path == "/api/secure-folder":
                return self._send(200, create_secure_folder(
                    str(body.get("user", "")).strip(), str(body.get("folder", "")).strip(),
                    bool(body.get("grant_testdata", True)), bool(body.get("use_as_store", True))))
        except Refused as e:
            return self._send(409, {"ok": False, "message": str(e)})
        self._send(404, {"error": "not found"})


def run_script(args):
    """Act like 'python script.py args', so the packaged exe can start the detector and the tools."""
    script = Path(args[0])
    sys.argv = [str(script)] + args[1:]
    sys.path.insert(0, str(script.resolve().parent))
    runpy.run_path(str(script), run_name="__main__")


def main():
    rest = [a for a in sys.argv[1:] if a != "-u"]
    if rest and rest[0].lower().endswith(".py"):
        return run_script(rest)
    if not is_admin():
        print("Warning: not running as Administrator. The detector cannot freeze programs and users cannot be created.")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    url = f"http://127.0.0.1:{PORT}"
    print(f"RansomSentinel is running at {url}   (close this window or press Ctrl+C to stop)")
    if not os.environ.get("RS_NO_BROWSER"):
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for job in JOBS.values():
            job.stop()


if __name__ == "__main__":
    main()
