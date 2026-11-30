"""
Who is doing the damage? Once a second a background thread notes how much each running
program has written to disk, and keeps the last minute of that.

When an alert fires, the program whose recent writing best MATCHES the size of the damaged
files is the suspect (ransomware writes about as much as the files it scrambles). Simply
blaming the biggest writer was not enough: in one test a browser component wrote far more
than the attacker.

A program is identified by its number plus its start time, because Windows re-uses numbers quickly.
"""
import collections
import os
import threading
import time

import psutil


class WriteSampler:
    def __init__(self, sample_every, history, never_suspend):
        self.sample_every = sample_every
        self.history = history
        self.never_suspend = never_suspend
        self.my_pid = os.getpid()
        self._lock = threading.Lock()
        self._samples = collections.deque()   # (time, how much each program wrote since the last look)
        self.names = {}
        self._last = {}                       # each program's total at the last look
        self._first_round = True

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            t = time.time()
            self.sample()
            time.sleep(max(0.0, self.sample_every - (time.time() - t)))

    @staticmethod
    def _bytes(io):
        # On Linux (only used for testing) the plain counter lags behind, so use the other one there.
        return getattr(io, "write_chars", None) or io.write_bytes

    def sample(self):
        """Look at every program. Done once a second in the background, because it can take
        about a second on the VM, which is too slow to do when an alert fires."""
        t = time.time()
        readings = []
        for p in psutil.process_iter(["pid", "name", "io_counters", "create_time"]):
            io, pid, ctime = p.info.get("io_counters"), p.info["pid"], p.info.get("create_time")
            if io is None or ctime is None or pid == self.my_pid:
                continue
            readings.append(((pid, ctime), p.info["name"] or "?", self._bytes(io)))
        self._store(t, readings, full=True)

    def refresh(self, since):
        """Quick fresh numbers when an alert fires: only programs that wrote recently, plus any
        that just started (the attacker may be brand new). Takes milliseconds."""
        t = time.time()
        with self._lock:
            known = {pid for pid, _ in self._last}
            targets = {pid: ctime for st, deltas in self._samples if st >= since for pid, ctime in deltas}
        for pid in psutil.pids():
            if pid not in known:
                targets[pid] = None
        targets.pop(self.my_pid, None)
        readings = []
        for pid, ctime in targets.items():
            try:
                p = psutil.Process(pid)
                with p.oneshot():
                    ct = p.create_time()
                    if ctime is not None and abs(ct - ctime) > 1:     # the number now belongs to another program
                        continue
                    readings.append(((pid, ctime if ctime is not None else ct), p.name(),
                                     self._bytes(p.io_counters())))
            except (psutil.Error, OSError):
                continue
        if readings:
            self._store(t, readings, full=False)

    def _store(self, t, readings, full):
        with self._lock:
            deltas = {}
            for key, name, wb in readings:
                self.names[key] = name
                prev = self._last.get(key)
                if prev is not None:
                    if wb > prev:
                        deltas[key] = wb - prev
                elif not self._first_round and wb > 0:
                    # A program that just started: everything it wrote counts.
                    deltas[key] = wb
                self._last[key] = max(prev or 0, wb)
            if full:
                seen = {key for key, _, _ in readings}
                for key in list(self._last):       # forget programs that have closed
                    if key not in seen:
                        del self._last[key]
                self._first_round = False
            self._samples.append((t, deltas))
            while self._samples and t - self._samples[0][0] > self.history:
                self._samples.popleft()

    def written(self, since):
        """How much each program wrote since the given time."""
        totals = collections.Counter()
        with self._lock:
            for t, deltas in self._samples:
                if t >= since:
                    totals.update(deltas)
        return totals

    def suspects(self, since, expected_bytes, min_bytes, top_n=3):
        """
        The most likely programs, best first. "match" says how close a program's writing is to
        the size of the damaged files: 1.0 means equal, 0 means nothing alike.
        """
        result = []
        for (pid, ctime), w in self.written(since).items():
            name = self.names.get((pid, ctime), "?")
            if w < min_bytes or name.lower() in self.never_suspend:
                continue
            match = min(w, expected_bytes) / max(w, expected_bytes) if expected_bytes else 0.0
            result.append((pid, ctime, name, w, round(match, 2)))
        result.sort(key=lambda s: (s[4], s[3]), reverse=True)
        return result[:top_n]
