"""
Runs the WHOLE test plan by itself - no juggling of windows, no Ctrl+C, no taskkill.

For every scenario it: resets the test files -> starts main.py (logging to a file) ->
runs the simulator (or the benign activity) -> kills the simulator if it was suspended ->
stops main.py. At the end it runs tools\\results.py --all and prints the SUMMARY.

  python tools\\run_all.py              dry run (nothing suspended)   ~6 min
  python tools\\run_all.py --live       really suspends               ~6 min
  python tools\\run_all.py --live --repeat 3     every scenario 3 times (better averages)
  python tools\\run_all.py --only benign         just the false-positive runs

Old results are moved to C:\\RansomSentinel\\old_runs\\<time>\\ first (use --keep to add to them).
Each run's full output is in C:\\RansomSentinel\\logs\\  (open these when something looks wrong).
Don't click inside other console windows while it runs; this one is safe.
"""
import argparse
import csv
import shutil
import subprocess
import sys
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import config as C  # noqa: E402
from main import disable_quickedit  # noqa: E402

PY = sys.executable

#            name                         simulator options                                   seconds it takes
SCENARIOS = [
    ("fast in-place",             [],                                                      11),
    ("fast rename",               ["--rename"],                                            11),
    ("fast copy+delete",          ["--copy"],                                              11),
    ("fast in-place no-canary",   ["--skip-canaries"],                                     11),
    ("fast rename no-canary",     ["--rename", "--skip-canaries"],                         11),
    ("fast copy no-canary",       ["--copy", "--skip-canaries"],                           11),
    ("1s/file",                   ["--delay", "1", "--limit", "20"],                       21),
    ("1s/file no-canary",         ["--delay", "1", "--limit", "20", "--skip-canaries"],    21),
    ("2s/file no-canary",         ["--delay", "2", "--limit", "15", "--skip-canaries"],    31),
    ("benign",                    None,                                                    25),
]


def kill_tree(pid):
    try:
        parent = psutil.Process(pid)
        for p in parent.children(recursive=True) + [parent]:
            try:
                p.kill()                          # works on suspended processes too
            except psutil.Error:
                pass
    except psutil.Error:
        pass


def wait_for_text(path, text, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if path.exists() and text in path.read_text(errors="ignore"):
            return True
        time.sleep(0.3)
    return False


def archive_old():
    names = ["events.db", "results.csv", "scenarios.csv", "summary.txt", "logs"]
    old = [C.DATA_DIR / n for n in names if (C.DATA_DIR / n).exists()]
    old += list(C.DATA_DIR.glob("sim_*.csv")) + list(C.DATA_DIR.glob("benign_*.csv"))
    if old:
        dest = C.DATA_DIR / "old_runs" / time.strftime("%Y%m%d_%H%M%S")
        dest.mkdir(parents=True)
        for p in old:
            shutil.move(str(p), str(dest / p.name))
        print(f"Previous results moved to {dest}")


def one_run(n, name, sim_args, seconds, live, logs):
    tag = f"{n:02d}_{name.replace(' ', '_').replace('/', '')}"
    main_log, sim_log = logs / f"{tag}_main.txt", logs / f"{tag}_sim.txt"
    print(f"[{n:02d}] {name:<26}", end=" ", flush=True)

    subprocess.run([PY, "tools/make_testdata.py"], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    with open(main_log, "w") as ml:
        main = subprocess.Popen([PY, "-u", "main.py", "--live" if live else "--dry",
                                 "--run-for", str(seconds + 12)], cwd=ROOT, stdout=ml, stderr=subprocess.STDOUT)
    if not wait_for_text(main_log, "Watching", 60):
        kill_tree(main.pid)
        print(f"main.py did not start - see {main_log}")
        return
    time.sleep(2.5)                                # let the write sampler take its first samples

    cmd = [PY, "tools/benign.py"] if sim_args is None else [PY, "tools/simulate.py"] + sim_args
    with open(sim_log, "w") as sl:
        sim = subprocess.Popen(cmd, cwd=ROOT, stdout=sl, stderr=subprocess.STDOUT)
    try:
        sim.wait(timeout=seconds + 8)
        ended = "finished"
    except subprocess.TimeoutExpired:
        kill_tree(sim.pid)                         # it was suspended by RansomSentinel (or hung)
        ended = "frozen -> killed"
    try:
        main.wait(timeout=seconds + 30)
    except subprocess.TimeoutExpired:
        kill_tree(main.pid)

    text = sim_log.read_text(errors="ignore")
    log_name = next((line.split("og: ")[-1].strip() for line in text.splitlines() if "og: " in line), "")
    with open(C.DATA_DIR / "scenarios.csv", "a", newline="") as f:
        csv.writer(f).writerow([Path(log_name).name, name, "live" if live else "dry"])
    alerts = open(main_log, errors="ignore").read().count("ALERT ")
    print(f"simulator {ended}, alerts: {alerts}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--only", help="run only scenarios whose name contains this text, e.g. benign or no-canary")
    ap.add_argument("--keep", action="store_true", help="keep previous results instead of archiving them")
    args = ap.parse_args()
    disable_quickedit()

    C.DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not args.keep:
        archive_old()
    logs = C.DATA_DIR / "logs"
    logs.mkdir(exist_ok=True)
    if not (C.DATA_DIR / "scenarios.csv").exists():
        with open(C.DATA_DIR / "scenarios.csv", "w", newline="") as f:
            csv.writer(f).writerow(["log", "scenario", "mode"])

    plan = [s for s in SCENARIOS if not args.only or args.only in s[0]] * args.repeat
    print(f"{len(plan)} runs, mode = {'LIVE (suspends)' if args.live else 'dry run'}\n")
    for n, (name, sim_args, seconds) in enumerate(plan, 1):
        one_run(n, name, sim_args, seconds, args.live, logs)

    subprocess.run([PY, "tools/make_testdata.py"], cwd=ROOT, stdout=subprocess.DEVNULL)
    print()
    out = subprocess.run([PY, "tools/results.py", "--all"], cwd=ROOT, capture_output=True, text=True)
    print(out.stdout + out.stderr)
    (C.DATA_DIR / "summary.txt").write_text(out.stdout + out.stderr)
    print(f"Saved: {C.DATA_DIR / 'results.csv'} and {C.DATA_DIR / 'summary.txt'}")


if __name__ == "__main__":
    main()
