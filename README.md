# RansomSentinel: detection core (Windows VM part), v0.9

Behaviour-based early warning for ransomware-like activity in one protected folder (`C:\TestData`).

```
monitor.py  ──events──►  main.py  ──►  signals.py  ──►  scoring.py  ──►  alert
(polling, 0.5 s)          (queue)       (4 signals)     (risk score +       │
                                                       slow-attack rule)  ├─► attribution.py (whose writes match the damaged files?)
                                         store.py (SQLite log) ◄──────────┴─► respond (DRY_RUN prints, else suspend)
```

## Files

| File | What it does |
|---|---|
| `config.py` | Every setting (paths, weights, thresholds, never-suspend list, `DRY_RUN`). |
| `monitor.py` | Watches `C:\TestData` with watchdog's **PollingObserver** (scans every 0.5 s) and puts each file event on a queue. |
| `signals.py` | The 4 signals: canary touched, entropy jump, change rate, file-type mismatch. |
| `scoring.py` | Adds up points from the last 10 s. Also counts entropy jumps over 60 s for the slow-attack rule. |
| `attribution.py` | Background thread: every 1 s, reads each process's total bytes written (psutil) and keeps 30 s of history. |
| `store.py` | SQLite log: `events` table (every file event) and `alerts` table. |
| `main.py` | Wires it all together. Prints one line per event and a block per alert. |
| `tools/make_testdata.py` | Creates marked dummy text files and 2 hidden canary files. Removes old `.sim` files. |
| `tools/simulate.py` | **Harmless** attack simulator: overwrites *only marked dummy files* with random bytes (optional rename to `.sim`). Writes a CSV of timings and its PID. |
| `tools/results.py` | Turns runs into numbers: detection latency, files lost, suspect, and whether the suspect was right. |
| `tools/resume.py` | Resumes a suspended process (undo for a false positive). |
| `tools/benign.py` | Normal user activity (edits, photos, zip/unzip, docx saves, renames, bulk copy). An alert during it = a false positive. |
| `tools/run_all.py` | Runs the whole test plan automatically and prints the SUMMARY. |

## Signals and points (starting values, tune them)

| Signal | Points | Why |
|---|---|---|
| Canary file changed | 50 | No real user or program opens these hidden files. |
| Entropy jump on an existing file (≥ +1.5 and ≥ 7.5 bits/byte) | 10 | Encrypted data looks random (about 8 bits/byte). |
| New high-entropy file | 0 | Copying photos or ZIPs is normal, so it scores nothing. |
| Type mismatch (magic bytes wrong, or extension changed) | 10 | `report.docx` that no longer starts with `PK`, or `x.docx → x.docx.locked`. Also counts when `x.docx.locked` is **created** while `x.docx` exists or was deleted in the last 10 s ("encrypted copy, then delete original"). Windows polling often reports renames this way. |
| Change rate ≥ 20 distinct files in 10 s | 20 | Mass modification. |

There are two alert rules:
- **Fast rule:** a score of **60 or more** within 10 s. One canary plus one more signal is enough. Without canaries, about 6 encrypted files are needed.
- **Slow rule:** **8 or more entropy jumps within 60 s.** This catches attacks that pace themselves, e.g. one file every 2 s, which never reach 60 points in 10 s.

Only an event that added points can trigger an alert. A second alert can't fire for 15 s.

## How the suspect is chosen

Ransomware writes about as many bytes as the files it damages. So at alert time we add up the sizes of the damaged files and compare that total with each process's writes over the same time. The process whose writes **match best** is the suspect. "Match" is the smaller number divided by the bigger one, so 1.0 means they are equal.
- **Why not just "biggest writer":** in our VM tests, Edge's `msedgewebview2.exe` wrote 3.7 MB while the simulator wrote 0.2 MB, so the wrong process was blamed.
- **New processes:** a process that started since the last sample has all of its writes counted. Without this, the attacker's first second of writes was invisible, and VirtualBox services were blamed with "0KB".
- **PID re-use:** each process is tracked as PID + start time, because Windows re-uses PIDs quickly.
- **Only a clear winner is suspended:** the best match must be at least 0.5 and at least 0.3 ahead of the second-best process. Otherwise the detector keeps watching for up to 5 s, because the picture gets clearer as more files are reported. If it is still unclear after that, it alerts but does not suspend. Once, Edge happened to write about as much as the damaged files and was suspended instead of the attacker.
- **Excluded processes:** Windows system processes and VirtualBox Guest Additions are never chosen.

## Run and test

**See `TESTING.md`.** In short, as Administrator with the venv active, in `C:\RansomSentinel`:

```bat
python tools\run_all.py --live        whole test plan (9 attacks + normal use), ~5 min, prints SUMMARY
python main.py                        just the detector, dry run (python main.py --live = really suspend)
```

The tools in `tools\` can still be run by hand:
- `make_testdata.py`
- `simulate.py` with `--delay`, `--rename`, `--copy`, `--skip-canaries` and `--limit`
- `benign.py` (normal-use activity, for false positives)
- `results.py --all`
- `resume.py <PID>`

## Known limits (say these honestly in the report)

- Polling sees changes up to about 1 s late. Native watchdog and ETW were tested and rejected (see the design decisions section).
- Attribution matches write **volume**, not the actual file handles. A process that happens to write the same amount at the same time could be confused with the attacker.
- A very slow attack (fewer than 8 files per minute) without touching canaries stays under both rules.
- Only `C:\TestData` is watched.
