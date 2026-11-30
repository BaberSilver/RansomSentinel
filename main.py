"""
RansomSentinel - main loop.

  monitor (polling) --> queue --> [signals -> risk score -> SQLite] --> alert -> suspect -> (response)

Run in the Windows VM, Command Prompt AS ADMINISTRATOR, venv active:
  cd /d C:\\RansomSentinel
  python main.py                 dry run (only prints who it would suspend)
  python main.py --live          really suspends the suspect
  python main.py --run-for 30    stops by itself after 30 s (used by tools\\run_all.py)
Stop with Ctrl+C.
"""
import argparse
import os
import queue
import sys
import time
from collections import deque

import psutil

import config as C
from attribution import WriteSampler
from monitor import start_monitor
from scoring import RiskScore
from signals import (ChangeRate, EntropyBaseline, extension_changed, file_entropy,
                     is_canary, magic_mismatch)
from store import Store
from telemetry import DashboardSender, write_status


def clock(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int(ts % 1 * 1000):03d}"


def disable_quickedit():
    """Windows CMD 'QuickEdit': one click in the window PAUSES the program until Esc is pressed.
    That froze the detector for ~59 s in one test (the attack finished meanwhile). Turn it off."""
    if os.name != "nt":
        return
    import ctypes
    k = ctypes.windll.kernel32
    handle = k.GetStdHandle(-10)                       # standard input
    mode = ctypes.c_uint32()
    if k.GetConsoleMode(handle, ctypes.byref(mode)):
        k.SetConsoleMode(handle, (mode.value & ~0x0040) | 0x0080)   # QUICK_EDIT off, EXTENDED_FLAGS on


class Detector:
    def __init__(self):
        self.store = Store(C.DB_PATH)
        self.baseline = EntropyBaseline()
        self.rate = ChangeRate(C.RATE_WINDOW)
        self.score = RiskScore(C.SCORE_WINDOW, keep=C.SLOW_WINDOW)
        self.sampler = WriteSampler(C.SAMPLE_EVERY, C.HISTORY, C.NEVER_SUSPEND)
        self.damaged = deque()        # (time, size) of files that scored points, for attribution
        self.pending = None           # alert still waiting for a good suspect
        self.last_rate_points = 0.0
        self.last_alert = 0.0
        self.sender = DashboardSender(C.DASHBOARD_URL)

    # ------------------------------------------------------------ one file event
    def handle(self, ev):
        now = ev.ts
        path = ev.dest or ev.path
        before = self.score.score(now)
        entropy = None

        def add(signal, reason_path):
            self.score.add(now, C.WEIGHTS[signal], signal, reason_path)

        if is_canary(ev.path, C.CANARY_NAMES) or is_canary(ev.dest, C.CANARY_NAMES):
            add("canary", path)

        if ev.action == "deleted":
            self.baseline.forget(ev.path, now)
        else:
            self.rate.add(now, path)
            entropy = file_entropy(path, C.ENTROPY_SAMPLE_BYTES)
            random_now = entropy is not None and entropy >= C.HIGH_ENTROPY
            if ev.action == "moved":
                self.baseline.move(ev.path, ev.dest)
                # A new extension only counts if the content is now random-looking:
                # renaming notes.txt -> notes.bak is normal, notes.txt -> notes.txt.locked (encrypted) is not.
                if extension_changed(ev.path, ev.dest) and random_now:
                    add("type_mismatch", path)

            if entropy is not None:
                old = self.baseline.get(path)
                if old is None and ev.action == "created":
                    # report.docx.locked appears: is it a copy/rename of report.docx (maybe just deleted)?
                    # On Windows, polling often reports a rename as deleted + created, not 'moved'.
                    original = os.path.splitext(path)[0]
                    prev = self.baseline.previous(original, now) if os.path.splitext(original)[1] else None
                    if prev is not None:
                        if random_now:
                            add("type_mismatch", path)
                        old = prev
                if old is not None and entropy - old >= C.ENTROPY_JUMP and entropy >= C.HIGH_ENTROPY:
                    add("entropy_jump", path)
                elif old is None and entropy >= C.HIGH_ENTROPY:
                    add("new_high_entropy", path)
                self.baseline.set(path, entropy)

            if magic_mismatch(path):
                add("type_mismatch", path)

        if self.rate.distinct(now) >= C.RATE_THRESHOLD and now - self.last_rate_points >= C.RATE_WINDOW:
            add("rate", path)
            self.last_rate_points = now

        total = self.score.score(now)
        if total > before:
            try:
                self.damaged.append((now, os.path.getsize(path), path))
            except OSError:
                pass
            while self.damaged and now - self.damaged[0][0] > C.HISTORY:
                self.damaged.popleft()
        self.store.log_event(now, ev.action, ev.path, ev.dest, entropy, total - before, total)
        write_status(C.STATUS_PATH, total, self.last_alert or None)
        self.sender.send("/api/event", {
            "ts": now,
            "action": ev.action,
            "path": ev.path,
            "dest": ev.dest,
            "entropy": entropy,
            "points": total - before,
            "score": total,
        })
        ent_txt = f"{entropy:4.2f}" if entropy is not None else "  - "
        print(f"{clock(now)} {ev.action:<8} H={ent_txt} +{total - before:<3} score={total:<4} {path}")

        # Only a suspicious event can trigger an alert (otherwise e.g. make_testdata.py re-creating
        # files right after a run would alert on the old points).
        slow = self.score.count("entropy_jump", now, C.SLOW_WINDOW) >= C.SLOW_JUMPS
        if total > before and (total >= C.ALERT_THRESHOLD or slow) \
                and now - self.last_alert >= C.ALERT_COOLDOWN and self.pending is None:
            self.alert(now, total, slow)

    # ------------------------------------------------------------ alert + response
    def alert(self, now, total, slow):
        self.last_alert = now
        write_status(C.STATUS_PATH, total, self.last_alert)
        reasons = self.score.reasons(now)
        if slow:
            reasons["slow_rule"] = self.score.count("entropy_jump", now, C.SLOW_WINDOW)
        files_involved = self.score.files(now)
        print("\n" + "!" * 70)
        print(f"ALERT {clock(now)}  score={total}  reasons={reasons}")
        print(f"files involved: {len(files_involved)}")
        print("!" * 70)
        # Compare process writes from the FIRST damaged file of this alert (for a slow attack up to
        # ~60 s back). A longer window separates a slow attacker from apps that write in bursts.
        first = self.score.first_time(now, C.SLOW_WINDOW if slow else C.SCORE_WINDOW,
                                      "entropy_jump" if slow else None) or now
        since = max(min(first, now - C.ATTRIB_WINDOW), now - C.HISTORY + 5)
        self.pending = {"ts": now, "score": total, "reasons": reasons, "since": since,
                        "files": files_involved}
        self.sender.send("/api/alert", {
            "ts": now,
            "score": total,
            "reasons": reasons,
            "pid": None,
            "process": None,
            "response": "attributing...",
            "decided_ts": None,
            "files_involved": files_involved,
            "expected_bytes": 0,
            "suspects": [],
        })
        self.try_attribute(now)

    def look(self, a, now):
        """Suspects + expected damage, from the start of the attack (a["since"]) until now."""
        since = a["since"]
        reported = [(size, p) for t, size, p in self.damaged if t >= since]
        # The attacker is always ahead of polling: add files already damaged but not reported yet.
        expected = sum(size for size, _ in reported) + self.unreported_damage(now, {p for _, p in reported})
        # -1 s: polling reports a file up to ~1 s after it was written
        return self.sampler.suspects(since - 1, expected, C.MIN_SUSPECT_BYTES), expected

    @staticmethod
    def winner(suspects, timed_out):
        """Only a CLEAR winner: good match and well ahead of the next process.
        (Once Edge happened to write about as much as the damaged files and got suspended instead.)"""
        if not suspects:
            return None
        best = suspects[0]
        runner_up = suspects[1][4] if len(suspects) > 1 else 0.0
        if best[4] - runner_up < C.MATCH_MARGIN:
            return None
        if best[4] >= C.CONFIDENT_MATCH or (timed_out and best[4] >= C.MIN_MATCH):
            return best
        return None

    def try_attribute(self, now):
        """Pick a suspect; if none is convincing yet, try again on the next tick (up to ATTRIB_RETRY s)."""
        a = self.pending
        timed_out = now - a["ts"] >= C.ATTRIB_RETRY
        # The 1-per-second samples can be up to ~1 s old, and a just-started attacker may not be in them
        # at all (that let TiWorker.exe be blamed once). refresh() re-reads only the recently active and
        # new processes, so it costs milliseconds (a full sample took ~1-1.5 s on the 32-bit VM).
        self.sampler.refresh(a["since"] - 1)
        suspects, expected = self.look(a, now)
        best = self.winner(suspects, timed_out)
        listing = ", ".join(f"{n}({p}) {w // 1024}KB match={m}" for p, _, n, w, m in suspects) or "none"

        if best is not None:
            pid, ctime, name, written, match = best
            print(f"  suspects (expected ~{expected // 1024}KB): {listing}")
            response = self.respond(pid, ctime, name)
        elif not timed_out:
            return                                     # wait for more samples, the picture gets clearer
        else:
            pid = name = None
            response = ("ambiguous - not suspended" if suspects and suspects[0][4] >= C.MIN_MATCH
                        else "no suspect")
            print(f"  {response} after {C.ATTRIB_RETRY}s (expected ~{expected // 1024}KB): {listing}")
        done = time.time()                             # real clock, so slow steps show up in decide_s
        print(f"  decided {done - a['ts']:.2f}s after the alert\n")
        self.store.log_alert(a["ts"], a["score"], a["reasons"], pid, name, response, done)
        self.sender.send("/api/alert", {
            "ts": a["ts"],
            "score": a["score"],
            "reasons": a["reasons"],
            "pid": pid,
            "process": name,
            "response": response,
            "decided_ts": done,
            "files_involved": a.get("files", []),
            "expected_bytes": expected,
            "suspects": [
                {"pid": p, "name": n, "written_bytes": w, "match": m}
                for p, _, n, w, m in suspects
            ],
        })
        self.pending = None

    def unreported_damage(self, now, known):
        """Bytes of files changed in the last poll interval that already look encrypted but were
        not reported yet. Without this, at the first canary the expected size was far too small,
        so the attacker's match looked poor (0.5) and an unrelated app could look better."""
        cutoff = now - C.POLL_INTERVAL - 0.5
        extra = 0
        for dirpath, _, files in os.walk(C.WATCH_DIR):
            for name in files:
                p = os.path.join(dirpath, name)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_mtime >= cutoff and p not in known:
                    e = file_entropy(p, C.ENTROPY_SAMPLE_BYTES)
                    if e is not None and e >= C.HIGH_ENTROPY:
                        extra += st.st_size
        return extra

    def respond(self, pid, ctime, name):
        if C.DRY_RUN:
            print(f"  DRY RUN: would suspend {name}({pid})")
            return "dry-run"
        try:
            t0 = time.perf_counter()
            proc = psutil.Process(pid)
            if abs(proc.create_time() - ctime) > 1:    # PID was re-used by a different process
                print(f"  {name}({pid}) already exited (PID now belongs to another process) - not touched")
                return "exited"
            for child in proc.children(recursive=True):
                child.suspend()
            proc.suspend()
            ms = (time.perf_counter() - t0) * 1000
            print(f"  SUSPENDED {name}({pid}) in {ms:.0f} ms. Undo: python tools\\resume.py {pid}")
            return f"suspended ({ms:.0f} ms)"
        except psutil.NoSuchProcess:
            print(f"  {name}({pid}) already exited")
            return "exited"
        except psutil.Error as e:
            print(f"  Could not suspend {name}({pid}): {e!r}")
            return f"suspend failed: {e.__class__.__name__}"

    # ------------------------------------------------------------ run
    def run(self, run_for=None):
        n = self.baseline.scan(C.WATCH_DIR, C.ENTROPY_SAMPLE_BYTES)
        print(f"Baseline: {n} files measured in {C.WATCH_DIR}")
        write_status(C.STATUS_PATH, 0, None)
        self.sender.send("/api/status", {
            "ts": time.time(),
            "component": "detector",
            "state": "watching",
            "files_watched": n,
            "watch_dir": str(C.WATCH_DIR),
            "poll_interval": C.POLL_INTERVAL,
            "alert_threshold": C.ALERT_THRESHOLD,
            "dry_run": C.DRY_RUN,
        })
        self.sampler.start()
        observer, events = start_monitor(C.WATCH_DIR, C.POLL_INTERVAL)
        print(f"Watching {C.WATCH_DIR} (poll every {C.POLL_INTERVAL}s, alert at {C.ALERT_THRESHOLD}, "
              f"dry run={C.DRY_RUN}). Ctrl+C to stop.\n")
        stop_at = time.time() + run_for if run_for else None
        try:
            while stop_at is None or time.time() < stop_at or self.pending:
                try:
                    self.handle(events.get(timeout=0.5))
                except queue.Empty:
                    pass
                if self.pending:
                    self.try_attribute(time.time())
        except KeyboardInterrupt:
            pass
        finally:
            observer.stop()
            observer.join()
            self.sender.send("/api/status", {
                "ts": time.time(),
                "component": "detector",
                "state": "stopped",
                "files_watched": n,
                "watch_dir": str(C.WATCH_DIR),
                "dry_run": C.DRY_RUN,
            })
            self.sender.close()
            self.store.close()
            print("Stopped. Events saved in", C.DB_PATH)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="really suspend the suspect")
    ap.add_argument("--dry", action="store_true", help="only print who would be suspended")
    ap.add_argument("--run-for", type=float, help="stop by itself after this many seconds")
    ap.add_argument("--dashboard", help="dashboard API base URL (overrides RS_DASHBOARD_URL)")
    ap.add_argument("--no-dashboard", action="store_true", help="disable dashboard telemetry")
    args = ap.parse_args()
    if args.live:
        C.DRY_RUN = False
    if args.dry:
        C.DRY_RUN = True
    if args.no_dashboard:
        C.DASHBOARD_URL = ""
    elif args.dashboard:
        C.DASHBOARD_URL = args.dashboard.strip()
    disable_quickedit()
    sys.stdout.reconfigure(line_buffering=True)        # log lines appear at once, also when saved to a file
    Detector().run(args.run_for)
