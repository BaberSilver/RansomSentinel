"""
vm_guard.py — Single-window Windows supervisor for RansomSentinel
=================================================================
Run ONCE as Administrator.  Starts detector + recovery agent together,
polls the dashboard for commands (restore / reset_testdata / resume),
and executes them so you never need runas or multiple CMD windows.

Usage
-----
  python vm_guard.py --live --dashboard http://10.0.2.2:8000
  python vm_guard.py --live --no-dashboard          # offline / no dashboard
  python vm_guard.py --dry                          # read-only test run

Real Windows (non-VM)
---------------------
  python vm_guard.py --live --dashboard http://127.0.0.1:8000
  or, if dashboard is on another machine:
  python vm_guard.py --live --dashboard http://192.168.1.50:8000

Flags
-----
  --live            Actually suspend/kill processes (default: dry-run print)
  --dry             Don't touch processes (safe read-only mode)
  --dashboard URL   Dashboard API base URL (default: http://10.0.2.2:8000)
  --no-dashboard    Disable dashboard polling / telemetry
  --watch-dir DIR   Override RS_WATCH_DIR (defaults to config.py WATCH_DIR)
  --poll-ms MS      Command poll interval in ms (default: 1000)
"""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import threading
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths — resolve relative to this file so the script works from any cwd
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).parent.resolve()
PYTHON = sys.executable                        # same interpreter we were called with
MAIN_PY = SCRIPT_DIR / "main.py"
RECOVERY_PY = SCRIPT_DIR / "recovery_agent.py"
RESTORE_PY = SCRIPT_DIR / "tools" / "restore.py"
MAKE_TESTDATA_PY = SCRIPT_DIR / "tools" / "make_testdata.py"
RESUME_PY = SCRIPT_DIR / "tools" / "resume.py"

# ---------------------------------------------------------------------------
# CLI args
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="RansomSentinel VM Guardian — single-window supervisor"
    )
    p.add_argument("--live", action="store_true",
                   help="Actually suspend processes (default: dry-run)")
    p.add_argument("--dry", action="store_true",
                   help="Dry-run: print actions, don't execute them")
    p.add_argument("--dashboard", metavar="URL", default="http://10.0.2.2:8000",
                   help="Dashboard API base URL")
    p.add_argument("--no-dashboard", action="store_true",
                   help="Disable dashboard connection (offline mode)")
    p.add_argument("--watch-dir", metavar="DIR", default=None,
                   help="Override RS_WATCH_DIR (directory to protect)")
    p.add_argument("--poll-ms", type=int, default=1000,
                   help="Command poll interval in milliseconds")
    return p.parse_args()


# ---------------------------------------------------------------------------
# Tiny HTTP helpers (stdlib only — no requests/httpx needed)
# ---------------------------------------------------------------------------
def _http(method: str, url: str, body: dict | None = None,
          timeout: float = 3.0) -> dict | None:
    """Perform a simple HTTP request; return parsed JSON or None on error."""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return None


def api_get(base: str, path: str, **params) -> dict | None:
    qs = "&".join(f"{k}={v}" for k, v in params.items())
    url = f"{base}{path}?{qs}" if qs else f"{base}{path}"
    return _http("GET", url)


def api_post(base: str, path: str, body: dict) -> dict | None:
    return _http("POST", f"{base}{path}", body)


# ---------------------------------------------------------------------------
# Subprocess management
# ---------------------------------------------------------------------------
class ManagedProcess:
    """A subprocess that restarts automatically if it dies."""

    def __init__(self, name: str, cmd: list[str], env: dict | None = None):
        self.name = name
        self.cmd = cmd
        self.env = env or os.environ.copy()
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                return  # already running
            print(f"[guard] Starting {self.name}: {' '.join(self.cmd)}")
            self._proc = subprocess.Popen(
                self.cmd,
                env=self.env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            # Drain stdout in a daemon thread so the buffer never fills
            t = threading.Thread(target=self._drain, daemon=True)
            t.start()

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            if self._proc is None:
                return
            print(f"[guard] Stopping {self.name} (pid={self._proc.pid})")
            try:
                self._proc.terminate()
                self._proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None

    def is_alive(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def restart(self) -> None:
        self.stop()
        time.sleep(0.5)
        self.start()

    # ------------------------------------------------------------------
    def _drain(self) -> None:
        """Pipe subprocess stdout to our stdout with a name prefix."""
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                print(f"  [{self.name}] {line}", end="", flush=True)
        except (OSError, ValueError):
            pass


# ---------------------------------------------------------------------------
# Command executor — runs dashboard commands locally
# ---------------------------------------------------------------------------
class CommandExecutor:
    def __init__(
        self,
        args: argparse.Namespace,
        detector: ManagedProcess,
        recovery: ManagedProcess,
        base_env: dict,
    ):
        self.args = args
        self.detector = detector
        self.recovery = recovery
        self.env = base_env
        self.dry = args.dry or not args.live

    # ------------------------------------------------------------------
    def _run(self, cmd: list[str], label: str) -> tuple[bool, str]:
        """Run a blocking subprocess and return (ok, message)."""
        if self.dry:
            msg = f"[DRY] would run: {' '.join(cmd)}"
            print(msg)
            return True, msg
        print(f"[guard] Running: {' '.join(cmd)}")
        try:
            result = subprocess.run(
                cmd, env=self.env, capture_output=True, text=True, timeout=120
            )
            ok = result.returncode == 0
            msg = (result.stdout + result.stderr).strip()[-500:] or ("OK" if ok else "FAILED")
            if not ok:
                print(f"[guard] {label} exited {result.returncode}: {msg}")
            return ok, msg
        except subprocess.TimeoutExpired:
            return False, f"{label} timed out after 120s"
        except Exception as exc:
            return False, str(exc)

    # ------------------------------------------------------------------
    def execute(self, cmd: dict) -> tuple[bool, str]:
        """Dispatch a command dict from the dashboard."""
        action = cmd.get("action", "")
        params = cmd.get("params") or {}

        if action == "restore":
            return self._do_restore()
        elif action == "reset_testdata":
            return self._do_reset_testdata()
        elif action == "resume":
            pid = params.get("pid")
            if not pid:
                return False, "resume requires 'pid' param"
            return self._do_resume(int(pid))
        else:
            return False, f"Unknown action: {action!r}"

    # ------------------------------------------------------------------
    def _do_restore(self) -> tuple[bool, str]:
        print("[guard] Executing RESTORE — stopping detector…")
        self.detector.stop()
        ok, msg = self._run([PYTHON, str(RESTORE_PY)], "restore")
        print("[guard] Restarting detector…")
        self.detector.start()
        return ok, msg

    def _do_reset_testdata(self) -> tuple[bool, str]:
        print("[guard] Executing RESET_TESTDATA — stopping all…")
        self.detector.stop()
        self.recovery.stop()
        ok, msg = self._run([PYTHON, str(MAKE_TESTDATA_PY)], "make_testdata")
        print("[guard] Restarting all…")
        self.recovery.start()
        time.sleep(1)
        self.detector.start()
        return ok, msg

    def _do_resume(self, pid: int) -> tuple[bool, str]:
        return self._run([PYTHON, str(RESUME_PY), str(pid)], f"resume pid={pid}")


# ---------------------------------------------------------------------------
# Heartbeat — POST /api/status as "vm_guard"
# ---------------------------------------------------------------------------
def _send_heartbeat(base: str, state: str, extra: dict) -> None:
    payload = {
        "component": "vm_guard",
        "ts": time.time(),
        "state": state,
        "meta": {"host": socket.gethostname(), **extra},
    }
    api_post(base, "/api/status", payload)


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------
def main() -> None:
    args = parse_args()
    dashboard_url = None if args.no_dashboard else args.dashboard
    poll_interval = args.poll_ms / 1000.0

    # Build env for child processes
    env = os.environ.copy()
    if args.watch_dir:
        env["RS_WATCH_DIR"] = args.watch_dir

    # Detector flags
    detector_flags = ["--live"] if args.live else ["--dry"]
    if dashboard_url:
        detector_flags += ["--dashboard", dashboard_url]
    else:
        detector_flags.append("--no-dashboard")

    # Recovery agent flags
    recovery_flags = []
    if dashboard_url:
        recovery_flags += ["--dashboard", dashboard_url]
    else:
        recovery_flags.append("--no-dashboard")

    detector = ManagedProcess(
        "detector",
        [PYTHON, str(MAIN_PY)] + detector_flags,
        env=env,
    )
    recovery = ManagedProcess(
        "recovery",
        [PYTHON, str(RECOVERY_PY)] + recovery_flags,
        env=env,
    )
    executor = CommandExecutor(args, detector, recovery, env)

    mode = "LIVE" if args.live else "DRY-RUN"
    dash = dashboard_url or "OFFLINE"
    print(f"╔══════════════════════════════════════════════════╗")
    print(f"║      RansomSentinel VM Guard  [{mode:^8}]      ║")
    print(f"╠══════════════════════════════════════════════════╣")
    print(f"║  Dashboard : {dash:<37}║")
    print(f"║  Watch dir : {env.get('RS_WATCH_DIR', '(config.py default)'):<37}║")
    print(f"║  Host      : {socket.gethostname():<37}║")
    print(f"╚══════════════════════════════════════════════════╝")
    print("Press Ctrl-C to stop.\n")

    # Start child processes
    recovery.start()
    time.sleep(1)        # let recovery agent register backups first
    detector.start()

    hostname = socket.gethostname()
    consecutive_errors = 0

    try:
        while True:
            # --- watchdog: restart crashed children ---
            if not detector.is_alive():
                print("[guard] Detector died — restarting…")
                detector.start()
            if not recovery.is_alive():
                print("[guard] Recovery agent died — restarting…")
                recovery.start()

            # --- dashboard polling ---
            if dashboard_url:
                result = api_get(
                    dashboard_url,
                    "/api/commands/next",
                    guard="true",
                    host=hostname,
                )
                if result is None:
                    consecutive_errors += 1
                    if consecutive_errors % 30 == 1:   # log every ~30s
                        print(f"[guard] Dashboard unreachable ({dashboard_url})"
                              f" — retrying…")
                else:
                    consecutive_errors = 0
                    cmd = result.get("command")
                    if cmd:
                        cid = cmd["id"]
                        action = cmd["action"]
                        print(f"\n[guard] ▶ Command #{cid}: {action}")
                        ok, msg = executor.execute(cmd)
                        status = "done" if ok else "failed"
                        api_post(
                            dashboard_url,
                            f"/api/commands/{cid}/result",
                            {"status": status, "message": msg},
                        )
                        print(f"[guard] ◀ Command #{cid}: {status} — {msg[:120]}\n")

                # Heartbeat (also sent via /api/commands/next poll, but send
                # explicit one so the status shows component details)
                _send_heartbeat(
                    dashboard_url,
                    "online",
                    {
                        "detector_alive": detector.is_alive(),
                        "recovery_alive": recovery.is_alive(),
                    },
                )

            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("\n[guard] Interrupted — shutting down children…")
    finally:
        detector.stop()
        recovery.stop()
        if dashboard_url:
            _send_heartbeat(dashboard_url, "offline", {})
        print("[guard] Goodbye.")


if __name__ == "__main__":
    main()
