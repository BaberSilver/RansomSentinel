"""
Who is writing? A background thread samples every process's total written bytes
once a second (psutil I/O counters) and keeps HISTORY seconds of deltas.

At alert time we pick the process whose recent write volume best MATCHES the size of
the files that were just damaged (a ransomware process writes roughly as many bytes as
the files it encrypts). Just picking the biggest writer was not enough: in our slow
tests a browser component (msedgewebview2.exe, ~3.7 MB) out-wrote the simulator (~0.2 MB).

Processes are identified by (pid, create_time), because Windows quickly re-uses PIDs.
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
        self._samples = collections.deque()   # (time, {(pid, ctime): bytes written since previous sample})
        self.names = {}                       # (pid, ctime) -> name
        self._sample_lock = threading.Lock()
        self._last = {}                       # (pid, ctime) -> write counter at the previous sample
        self._first_round = True

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            t = time.time()
            self.sample()
            time.sleep(max(0.0, self.sample_every - (time.time() - t)))

    def sample(self):
        """Take one sample now. Called every second by the thread AND right at alert time,
        so an attacker that started less than a second ago is not invisible (that once got
        Edge suspended instead of the simulator)."""
        with self._sample_lock:
            t = time.time()
            deltas = {}
            seen = set()
            for p in psutil.process_iter(["pid", "name", "io_counters", "create_time"]):
                io, pid, ctime = p.info.get("io_counters"), p.info["pid"], p.info.get("create_time")
                if io is None or ctime is None or pid == self.my_pid:
                    continue
                key = (pid, ctime)
                seen.add(key)
                self.names[key] = p.info["name"] or "?"
                # Windows: write_bytes counts at write() time. Linux: write_bytes only counts when the
                # cache is flushed to disk, so use write_chars there (only used for testing on Ubuntu).
                wb = getattr(io, "write_chars", None) or io.write_bytes
                if key in self._last:
                    if wb > self._last[key]:
                        deltas[key] = wb - self._last[key]
                elif not self._first_round and wb > 0:
                    # A process that started since the last sample: everything it wrote is new.
                    deltas[key] = wb
                self._last[key] = wb
            for key in list(self._last):           # forget processes that exited
                if key not in seen:
                    del self._last[key]
            self._first_round = False
            with self._lock:
                self._samples.append((t, deltas))
                while self._samples and t - self._samples[0][0] > self.history:
                    self._samples.popleft()

    def written(self, since):
        """{(pid, ctime): bytes written since time `since`}"""
        totals = collections.Counter()
        with self._lock:
            for t, deltas in self._samples:
                if t >= since:
                    totals.update(deltas)
        return totals

    def suspects(self, since, expected_bytes, min_bytes, top_n=3):
        """
        [(pid, ctime, name, bytes_written, match)] best first.
        match = how close the process's writes are to `expected_bytes` (1.0 = equal, 0 = nothing alike).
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
