"""
Turns test runs into numbers for the report.

Attack runs (sim_*.csv): finds the alert DURING the run in events.db and works out
  latency_s          = first alert time - first file the simulator touched
  files_before_alert = files damaged before the alert
  files_lost         = all files the simulator damaged (stops growing once it is suspended)
  correct_suspect    = did the alert name the simulator's PID?
Benign runs (benign_*.csv): any alert during the run = a FALSE POSITIVE.

  python tools\\results.py --all     -> results.csv rebuilt from every run + SUMMARY (what run_all.py uses)
  python tools\\results.py           -> newest run only, appended
"""
import csv
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config as C  # noqa: E402

HEADER = ["run", "scenario", "mode", "canaries_hit", "avg_gap_s", "files_lost", "detected", "latency_s",
          "files_before_alert", "score", "reasons", "suspect", "correct_suspect", "decide_s", "response"]


def load_scenarios():
    p = C.DATA_DIR / "scenarios.csv"
    if not p.exists():
        return {}
    with open(p, newline="") as f:
        return {r["log"]: (r["scenario"], r["mode"]) for r in csv.DictReader(f)}


def alerts_between(conn, start, end):
    return conn.execute("SELECT * FROM alerts WHERE ts BETWEEN ? AND ? ORDER BY ts",
                        (start, end)).fetchall()


def analyse(path, conn, scenarios):
    scenario, mode = scenarios.get(path.name, ("", ""))
    with open(path, newline="") as f:
        all_rows = list(csv.DictReader(f))
    if not all_rows:
        return None

    if path.name.startswith("benign_"):
        times = [float(r["ts"]) for r in all_rows]
        alerts = alerts_between(conn, times[0] - 1, times[-1] + 6)
        row = [path.name, scenario or "benign", mode, "", "", "", "FALSE ALARM" if alerts else "no alert (ok)"]
        if alerts:
            a = dict(alerts[0])
            row += [round(a["ts"] - times[0], 2), "", a["score"], a["reasons"], f"{a['process']}({a['pid']})",
                    "", "", a["response"]]
        return row + [""] * (len(HEADER) - len(row))

    rows = [r for r in all_rows if r["result"].startswith("overwritten")]
    if not rows:
        return None
    times = [float(r["ts"]) for r in rows]
    start, end = times[0], times[-1]
    sim_pid = rows[0].get("pid")
    canaries = sum(1 for r in rows if Path(r["file"]).name in C.CANARY_NAMES)
    gap = round((end - start) / (len(times) - 1), 2) if len(times) > 1 else ""
    base = [path.name, scenario, mode, canaries, gap, len(times)]

    alerts = alerts_between(conn, start - 1, end + 5)
    if not alerts:
        return base + ["NO"] + [""] * 8
    a = dict(alerts[0])
    before = sum(1 for t in times if t <= a["ts"])
    correct = "" if not sim_pid else ("yes" if str(a["pid"]) == str(sim_pid) else "NO")
    decide = round(a["decided_ts"] - a["ts"], 2) if a.get("decided_ts") else ""
    return base + ["yes", round(a["ts"] - start, 2), before, a["score"], a["reasons"],
                   f"{a['process']}({a['pid']})", correct, decide, a["response"]]


def main():
    args = sys.argv[1:]
    runs = sorted(list(C.DATA_DIR.glob("sim_*.csv")) + list(C.DATA_DIR.glob("benign_*.csv")),
                  key=lambda p: p.stem.split("_", 1)[1])
    if args and args[0] != "--all":
        runs = [Path(args[0])]
    elif not runs:
        sys.exit("No sim_*.csv or benign_*.csv found - run a test first.")
    elif not args:
        runs = runs[-1:]

    conn = sqlite3.connect(str(C.DB_PATH))
    conn.row_factory = sqlite3.Row
    scenarios = load_scenarios()
    out = C.DATA_DIR / "results.csv"
    rebuild = args[:1] == ["--all"]
    new = rebuild or not out.exists()
    with open(out, "w" if rebuild else "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(HEADER)
        for run in runs:
            row = analyse(run, conn, scenarios)
            if row is None:
                print(f"{run.name}: nothing happened in this run, skipped")
                continue
            w.writerow(row)
            d = dict(zip(HEADER, row))
            label = f"{run.name} [{d['scenario'] or '?'}]"
            if run.name.startswith("benign_"):
                print(f"{label}: {d['detected']}")
            elif d["detected"] == "NO":
                print(f"{label}: lost {d['files_lost']} -> NOT DETECTED")
            else:
                print(f"{label}: latency {d['latency_s']}s, lost {d['files_lost']}, suspect {d['suspect']} "
                      f"(correct: {d['correct_suspect'] or '?'}), {d['response']}")
    conn.close()
    print(f"Saved to {out}")
    if rebuild:
        summary(out)


def summary(path):
    """The headline numbers for the report."""
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    attacks = [r for r in rows if not r["run"].startswith("benign_")]
    benign = [r for r in rows if r["run"].startswith("benign_")]
    print(f"\n==================== SUMMARY ({len(rows)} runs) ====================")
    if attacks:
        det = [r for r in attacks if r["detected"] == "yes"]
        judged = [r for r in det if r["correct_suspect"] in ("yes", "NO")]
        ok = sum(r["correct_suspect"] == "yes" for r in judged)
        print(f"Attacks detected (recall):  {len(det)}/{len(attacks)}")
        if judged:
            print(f"Correct suspect:            {ok}/{len(judged)} ({100 * ok / len(judged):.0f}%)")
    if benign:
        fp = sum(r["detected"] == "FALSE ALARM" for r in benign)
        print(f"False alarms (benign runs): {fp}/{len(benign)}")
    if attacks:
        groups = defaultdict(list)
        for r in attacks:
            groups[(r["scenario"] or ("canaries" if r["canaries_hit"] != "0" else "no canaries"), r["mode"])].append(r)
        print(f"\n{'scenario':<26}{'mode':<6}{'runs':>5}{'detected':>10}{'latency avg':>13}{'files lost avg':>16}"
              f"{'right PID':>11}")
        for (scen, mode), g in groups.items():
            d = [r for r in g if r["detected"] == "yes"]
            lat = [float(r["latency_s"]) for r in d]
            lost = [int(r["files_lost"]) for r in g]
            right = sum(r["correct_suspect"] == "yes" for r in d)
            print(f"{scen:<26}{mode:<6}{len(g):>5}{len(d):>7}/{len(g):<2}"
                  f"{(sum(lat) / len(lat)) if lat else 0:>11.2f}s{sum(lost) / len(lost):>15.1f}"
                  f"{right:>8}/{len(d)}")
        print("(files lost only means something in live mode; in dry mode the simulator always finishes)")


if __name__ == "__main__":
    main()
