"""
Keeps the risk score. Each warning sign adds points, and points older than the window stop counting.
Points are remembered a bit longer so the slow-attack rule can look back over a minute.
"""
from collections import Counter, deque


class RiskScore:
    def __init__(self, window, keep=None):
        self.window = window
        self.keep = max(keep or window, window)
        self.items = deque()          # (time, points, reason, path)

    def add(self, ts, points, reason, path):
        if points > 0:
            self.items.append((ts, points, reason, path))

    def _recent(self, now, window):
        while self.items and now - self.items[0][0] > self.keep:
            self.items.popleft()
        return [it for it in self.items if now - it[0] <= window]

    def score(self, now):
        return sum(p for _, p, _, _ in self._recent(now, self.window))

    def count(self, reason, now, window):
        """How often one warning sign fired in the last `window` seconds."""
        return sum(1 for _, _, r, _ in self._recent(now, window) if r == reason)

    def reasons(self, now):
        """For example {'entropy_jump': 7, 'canary': 1}: how often each sign fired recently."""
        return dict(Counter(r for _, _, r, _ in self._recent(now, self.window)))

    def first_time(self, now, window, reason=None):
        """When the oldest point (optionally of one kind) inside `window` was added."""
        items = [it for it in self._recent(now, window) if reason is None or it[2] == reason]
        return items[0][0] if items else None

    def files(self, now):
        return sorted({path for _, _, _, path in self._recent(now, self.window)})
