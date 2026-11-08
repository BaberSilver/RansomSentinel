"""
Creates the dummy files we test on, plus the hidden canary files.
Every file starts with MARKER, so the simulator can refuse to touch anything else.

Run BEFORE starting main.py (otherwise creating canaries would trigger an alert):
  python tools\\make_testdata.py            -> 60 text files in C:\\TestData\\docs + canaries
  python tools\\make_testdata.py --count 200
Running it again resets the files (and removes *.sim files left by the simulator).
"""
import argparse
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config as C  # noqa: E402

MARKER = b"RANSOMSENTINEL DUMMY FILE - safe to overwrite\r\n"
WORDS = ("invoice report meeting budget project student grade lecture network security "
         "policy access control firewall audit backup server account password update").split()


def dummy_text(size):
    """Readable, low-entropy text (about 4-5 bits/byte), like a normal document."""
    out = bytearray(MARKER)
    while len(out) < size:
        out += (" ".join(random.choices(WORDS, k=12)) + ".\r\n").encode()
    return bytes(out[:size])


def hide(path):
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02)   # FILE_ATTRIBUTE_HIDDEN


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=60)
    args = ap.parse_args()

    docs = C.WATCH_DIR / "docs"
    docs.mkdir(parents=True, exist_ok=True)

    import shutil
    shutil.rmtree(C.WATCH_DIR / "benign_work", ignore_errors=True)   # leftovers from tools/benign.py
    removed = 0
    for p in C.WATCH_DIR.rglob("*.sim"):  # leftovers from tools/simulate.py --rename (incl. canaries)
        p.unlink()
        removed += 1

    for i in range(args.count):
        (docs / f"document_{i:03d}.txt").write_bytes(dummy_text(random.randint(20_000, 60_000)))

    for name in C.CANARY_NAMES:
        p = C.WATCH_DIR / name
        if p.exists() and os.name == "nt":
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x80)  # NORMAL, so we can overwrite it
        p.write_bytes(dummy_text(30_000))
        hide(p)

    print(f"{args.count} dummy files in {docs}, {len(C.CANARY_NAMES)} hidden canaries in {C.WATCH_DIR}, "
          f"{removed} old .sim files removed.")


if __name__ == "__main__":
    main()
