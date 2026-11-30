"""
The four warning signs: a decoy file touched, a file turning random-looking,
too many files changing at once, and a file that no longer matches its type.
"""
import math
import os
from collections import Counter, deque
from pathlib import Path

# ---------------------------------------------------------------- 1. canary files
def is_canary(path, canary_names):
    return bool(path) and Path(path).name in canary_names


# ---------------------------------------------------------------- 2. Shannon entropy
def shannon_entropy(data: bytes) -> float:
    """How random the data looks: 0 (all the same) up to 8 (perfectly random). Normal text is about 4-5."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def file_entropy(path, sample_bytes):
    """Randomness of the start of a file, or None if it can't be read."""
    try:
        with open(path, "rb") as f:
            return shannon_entropy(f.read(sample_bytes))
    except OSError:          # gone, locked, or no permission
        return None


class EntropyBaseline:
    """Remembers how random each file looked before, so a sudden jump stands out."""

    def __init__(self):
        self.values = {}
        self.gone = {}       # deleted files, remembered for a short while

    def previous(self, path, now, keep=10):
        """What the file looked like before, even if it was deleted in the last few seconds.
        This catches 'write a scrambled report.docx.locked, then delete report.docx'."""
        if path in self.values:
            return self.values[path]
        v = self.gone.get(path)
        return v[0] if v and now - v[1] <= keep else None

    def scan(self, root, sample_bytes):
        for dirpath, _, files in os.walk(root):
            for name in files:
                p = os.path.join(dirpath, name)
                e = file_entropy(p, sample_bytes)
                if e is not None:
                    self.values[p] = e
        return len(self.values)

    def get(self, path):
        return self.values.get(path)

    def set(self, path, value):
        self.values[path] = value

    def move(self, src, dest):
        if src in self.values:
            self.values[dest] = self.values.pop(src)

    def forget(self, path, now):
        if path in self.values:
            self.gone[path] = (self.values.pop(path), now)
        for p in [p for p, (_, t) in self.gone.items() if now - t > 60]:
            del self.gone[p]


# ---------------------------------------------------------------- 3. change rate
class ChangeRate:
    """Counts how many different files changed in the last few seconds."""

    def __init__(self, window):
        self.window = window
        self.items = deque()          # (time, path)

    def add(self, ts, path):
        self.items.append((ts, path))

    def distinct(self, now):
        while self.items and now - self.items[0][0] > self.window:
            self.items.popleft()
        return len({p for _, p in self.items})


# ---------------------------------------------------------------- 4. file-type mismatch
MAGIC = {
    ".pdf": [b"%PDF"],
    ".docx": [b"PK\x03\x04"], ".xlsx": [b"PK\x03\x04"], ".pptx": [b"PK\x03\x04"], ".zip": [b"PK\x03\x04"],
    ".png": [b"\x89PNG"],
    ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF87a", b"GIF89a"],
}


def magic_mismatch(path):
    """True if the start of the file does not fit its ending (e.g. a .docx that is not a zip). None if we can't tell."""
    expected = MAGIC.get(Path(path).suffix.lower())
    if not expected:
        return None
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return None
    return not any(head.startswith(m) for m in expected)


def extension_changed(src, dest):
    """True for renames like report.docx -> report.docx.locked."""
    return bool(dest) and Path(src).suffix.lower() != Path(dest).suffix.lower()
