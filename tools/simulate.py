"""
A HARMLESS attack imitator, for testing only.

It behaves like ransomware in the ways our detector looks for: it overwrites files with random
bytes, one after another, and can rename them to *.sim. It does not really encrypt anything and has
no key, no network, no spreading and no way to start itself again.

Safety guards:
  * it only touches files inside the protected folder
  * it only touches files that start with the DUMMY marker written by make_testdata.py
  * it stops after --limit files
Use Reset test files afterwards to get the dummy files back.

  python tools\simulate.py                    50 files, 0.2 s apart, no rename
  python tools\simulate.py --rename --delay 0.5 --limit 30
  python tools\simulate.py --copy             writes a random x.sim, deletes x
The log it writes (when each file was hit) is used to measure how fast the detector reacts.
"""
import argparse
import csv
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config as C  # noqa: E402
from make_testdata import MARKER  # noqa: E402


def is_dummy(path):
    try:
        with open(path, "rb") as f:
            return f.read(len(MARKER)) == MARKER
    except OSError:
        return False


def main():
    sys.stdout.reconfigure(line_buffering=True)   # keep the output even if the program is stopped
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--tag", default="", help="scenario name saved in the log (the full test sets it)")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between files")
    style = ap.add_mutually_exclusive_group()
    style.add_argument("--rename", action="store_true", help="overwrite, then rename each file to *.sim")
    style.add_argument("--copy", action="store_true",
                       help="write a random *.sim copy, then delete the original (another common way)")
    ap.add_argument("--skip-canaries", action="store_true",
                    help="avoid the decoy files (tests the other warning signs on their own)")
    args = ap.parse_args()

    root = C.WATCH_DIR.resolve()
    targets = []
    for dirpath, _, files in os.walk(root):
        for name in sorted(files):
            p = Path(dirpath, name).resolve()
            if args.skip_canaries and p.name in C.CANARY_NAMES:
                continue
            if "benign_work" in p.parts:            # leftovers of the normal-use test
                continue
            if root in p.parents and is_dummy(p):
                targets.append(p)
    targets.sort(key=lambda p: p.name)          # decoy files ("!0000...") come first, like with real ransomware
    targets = targets[:args.limit]
    if not targets:
        sys.exit("No dummy files found. Use Reset test files first.")

    C.DATA_DIR.mkdir(parents=True, exist_ok=True)
    log_path = C.DATA_DIR / f"sim_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    style = "copy+delete" if args.copy else "rename" if args.rename else "in place"
    print(f"Simulator PID {os.getpid()} - {len(targets)} files, delay {args.delay}s, style={style}")
    print(f"Log: {log_path}")

    with open(log_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts", "file", "result", "pid", "scenario"])
        for p in targets:
            ts = time.time()
            result = ""
            try:
                size = p.stat().st_size
                if args.copy:                              # random copy, then delete the original
                    with open(p.with_name(p.name + ".sim"), "wb") as fh:
                        fh.write(os.urandom(size))
                    result = "overwritten"
                    p.unlink()
                    result = "overwritten+copy+delete"
                else:                                      # overwrite in place (this also works on hidden files)
                    with open(p, "r+b") as fh:
                        fh.write(os.urandom(size))
                    result = "overwritten"
                    if args.rename:
                        os.replace(p, p.with_name(p.name + ".sim"))
                        result = "overwritten+renamed"
            except OSError as e:
                result = (result + " (2nd step failed)") if result == "overwritten" else f"error: {e.__class__.__name__}"
            w.writerow([f"{ts:.3f}", str(p), result, os.getpid(), args.tag])
            f.flush()
            print(f"{time.strftime('%H:%M:%S', time.localtime(ts))}.{int(ts % 1 * 1000):03d} {result:<12} {p.name}")
            time.sleep(args.delay)
    print("Done.")


if __name__ == "__main__":
    main()
