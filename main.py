"""
The detector. It watches the folder, scores every change, raises an alert when the score is
high, finds the program responsible and freezes it.

Normally the app's Start button runs this. By hand, in a window opened as Administrator:
  python main.py                 dry run (only says who it would freeze)
  python main.py --live          really freezes the suspect
  python main.py --run-for 30    stops by itself after 30 seconds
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
from store import Store, write_status


def clock(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int(ts % 1 * 1000):03d}"


def disable_quickedit():
    """In a Windows command window, one click pauses the program until Esc is pressed. That once
    froze the detector for almost a minute during a test, so we switch that behaviour off."""
    if os.name != "nt":
        return
    import ctypes
    k = ctypes.windll.kernel32
    handle = k.GetStdHandle(-10)
    mode = ctypes.c_uint32()
    if k.GetConsoleMode(handle, ctypes.byref(mode)):
        k.SetConsoleMode(handle, (mode.value & ~0x0040) | 0x0080)


class Detector:
    def __init__(self):
        self.store = Store(C.DB_PATH)
        self.baseline = EntropyBaseline()
        self.rate = ChangeRate(C.RATE_WINDOW)
        self.score = RiskScore(C.SCORE_WINDOW, keep=C.SLOW_WINDOW)
        self.sampler = WriteSampler(C.SAMPLE_EVERY, C.HISTORY, C.NEVER_SUSPEND)
        self.damaged = deque()        # recently damaged files and their sizes
        self.pending = None           # an alert still looking for its suspect
        self.last_rate_points = 0.0
        self.last_alert = 0.0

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
                # A new ending only counts if the content now looks scrambled:
                # notes.txt -> notes.bak is normal, notes.txt -> notes.txt.locked (scrambled) is not.
                if extension_changed(ev.path, ev.dest) and random_now:
                    add("type_mismatch", path)

            if entropy is not None:
                old = self.baseline.get(path)
                if old is None and ev.action == "created":
                    # report.docx.locked appeared: is it a renamed copy of report.docx (maybe just deleted)?
                    # Windows often reports a rename as "deleted" plus "created".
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
        ent_txt = f"{entropy:4.2f}" if entropy is not None else "  - "
        print(f"{clock(now)} {ev.action:<8} H={ent_txt} +{total - before:<3} score={total:<4} {path}")

        # Only a suspicious event can start an alert, so old points never cause one by themselves.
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
        # Compare what programs wrote since the first damaged file. For a slow attack that is
        # up to a minute back, which tells it apart from apps that write in short bursts.
        first = self.score.first_time(now, C.SLOW_WINDOW if slow else C.SCORE_WINDOW,
                                      "entropy_jump" if slow else None) or now
        since = max(min(first, now - C.ATTRIB_WINDOW), now - C.HISTORY + 5)
        self.pending = {"ts": now, "score": total, "reasons": reasons, "since": since,
                        "files": files_involved}
        self.try_attribute(now)

    def look(self, a, now):
        """The likely suspects, and how many bytes of files were damaged, since the attack began."""
        since = a["since"]
        reported = [(size, p) for t, size, p in self.damaged if t >= since]
        # The attacker is always a step ahead of our checks, so also count files already damaged but not reported yet.
        expected = sum(size for size, _ in reported) + self.unreported_damage(now, {p for _, p in reported})
        # One second earlier, because we notice a change up to a second after it happens.
        return self.sampler.suspects(since - 1, expected, C.MIN_SUSPECT_BYTES), expected

    @staticmethod
    def winner(suspects, timed_out):
        """Only a clear winner is frozen: a good match and well ahead of the next program.
        (Once a browser happened to write about the same amount and was frozen by mistake.)"""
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
        """Pick a suspect. If none is convincing yet, try again shortly (for up to a few seconds)."""
        a = self.pending
        timed_out = now - a["ts"] >= C.ATTRIB_RETRY
        # The regular numbers can be a second old and may miss a brand-new attacker (Windows Update
        # was once blamed because of that), so we take a quick fresh look first.
        self.sampler.refresh(a["since"] - 1)
        suspects, expected = self.look(a, now)
        best = self.winner(suspects, timed_out)
        listing = ", ".join(f"{n}({p}) {w // 1024}KB match={m}" for p, _, n, w, m in suspects) or "none"

        if best is not None:
            pid, ctime, name, written, match = best
            print(f"  suspects (expected ~{expected // 1024}KB): {listing}")
            response = self.respond(pid, ctime, name)
        elif not timed_out:
            return                                     # wait a little, the picture gets clearer
        else:
            pid = name = None
            response = ("ambiguous - not suspended" if suspects and suspects[0][4] >= C.MIN_MATCH
                        else "no suspect")
            print(f"  {response} after {C.ATTRIB_RETRY}s (expected ~{expected // 1024}KB): {listing}")
        done = time.time()
        print(f"  decided {done - a['ts']:.2f}s after the alert\n")
        self.store.log_alert(a["ts"], a["score"], a["reasons"], pid, name, response, done)
        self.pending = None

    def unreported_damage(self, now, known):
        """Size of files that changed a moment ago and already look scrambled but were not reported yet.
        Without this, the damage looked too small at the first alert and an innocent program could look like a better match."""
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
            if abs(proc.create_time() - ctime) > 1:    # the number now belongs to a different program
                print(f"  {name}({pid}) already closed (its number now belongs to another program) - not touched")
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
            self.store.close()
            print("Stopped. Events saved in", C.DB_PATH)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="really suspend the suspect")
    ap.add_argument("--dry", action="store_true", help="only print who would be suspended")
    ap.add_argument("--run-for", type=float, help="stop by itself after this many seconds")
    args = ap.parse_args()
    if args.live:
        C.DRY_RUN = False
    if args.dry:
        C.DRY_RUN = True
    disable_quickedit()
    sys.stdout.reconfigure(line_buffering=True)        # show each line at once, also when the output is saved
    Detector().run(args.run_for)
