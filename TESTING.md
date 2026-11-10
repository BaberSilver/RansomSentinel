# RansomSentinel: testing guide (v0.9)

## 1. The one command

In CMD **as Administrator**, with the venv active, in `C:\RansomSentinel`:

```bat
python tools\run_all.py --live
```

It runs 9 attack scenarios plus 1 normal-use scenario, one after another, and takes about 5 minutes.
- **You don't have to do anything** while it runs: no second window, no Ctrl+C, no taskkill.
- At the end it prints a **SUMMARY** table and saves:
  - `C:\RansomSentinel\results.csv`: one row per run
  - `C:\RansomSentinel\summary.txt`: the summary table, which goes into the report
  - `C:\RansomSentinel\logs\`: the full output of every run (`NN_name_main.txt` = detector, `NN_name_sim.txt` = simulator)
- Old results are moved to `C:\RansomSentinel\old_runs\<time>\` automatically.

| Command | Use |
|---|---|
| `python tools\run_all.py` | dry run: nothing is suspended (shows detection + who it *would* suspend) |
| `python tools\run_all.py --live` | real suspension, the normal choice |
| `python tools\run_all.py --live --repeat 3` | every scenario 3 times, for averages in the report (~15 min) |
| `python tools\run_all.py --live --only benign --repeat 5 --keep` | 5 extra false-positive runs, added to the current results |
| `python tools\run_all.py --live --only no-canary` | only the no-canary scenarios |

**Before a long run:** take a VM snapshot, and close or minimise other CMD windows. Clicking inside a CMD window pauses the program running in it (see §4).

## 1b. When testing is DONE

Run `python tools\run_all.py --live --repeat 3` and compare the SUMMARY with these targets:

| Measure | Target |
|---|---|
| Attacks detected | all |
| Correct suspect | 90% or more |
| False alarms (benign) | 0 |
| With canaries (fast) | latency < 1.5 s, files lost ≤ 5 |
| Without canaries (fast) | latency < 3 s, files lost ≤ 10 |
| 2s/file no-canary | caught within ~20 s |

If a target is missed, re-run only that scenario (`--only "<name>" --keep`), then check §4. If the target is still missed and the cause is not in §4, send the zip (§6).
If all targets are met: **testing is finished**. Copy `summary.txt` and `results.csv` into the report folder and stop changing `config.py`.

## 2. What the scenarios test

| Scenario | What the simulator does | What should happen |
|---|---|---|
| fast in-place | overwrites files with random bytes, 5 per second, canaries first | alert on the first canary, ~1–4 files lost |
| fast rename | same, then renames each to `.sim` | same |
| fast copy+delete | writes a random `x.sim`, deletes `x` | same |
| … no-canary | the same three, skipping the canaries | alert after ~6 files (entropy jumps), ~5–10 lost |
| 1s/file | 1 file per second | canary alert, 1–2 lost |
| 1s/file no-canary | 1 file per second, no canaries | alert after ~6 files |
| 2s/file no-canary | 1 file per 2 seconds | only the **slow rule** catches it, after ~8 files (~15 s) |
| benign | edits, photos, zip/unzip, docx saves, renames, bulk copy | **no alert** (an alert here is a false positive) |

## 3. How to read the output

### The detector's lines (in `logs\NN_..._main.txt`, or on screen when you run `main.py` yourself)

```
02:28:40.738 modified H=7.99 +10  score=150  C:\TestData\docs\document_002.txt
   time       event   entropy  points added  score in last 10 s   file
```
- `H=7.99` means the content now looks random, i.e. encrypted. Normal text is about 4–5.
- `H= -` means the file was already gone when it was read. It was renamed or deleted, and the next line usually shows the new name.
- `+60` on a canary is 50 for the canary plus 10 for the entropy jump.

### An alert block

```
ALERT 02:31:56.584  score=60  reasons={'canary': 1, 'entropy_jump': 1}
  suspects (expected ~58KB): python.exe(4484) 108KB match=0.54, HxTsr.exe(1524) 844KB match=0.07
  SUSPENDED python.exe(4484) in 12 ms.
  decided 0.12s after the alert
```
- `expected ~58KB` is the total size of the files that were just damaged.
- Each suspect shows how much it wrote in the same time, and its `match`. A match of 1.0 means it wrote exactly that much.
- A process is suspended only when its match is ≥ 0.5 **and** at least 0.3 ahead of the next process. Otherwise the detector waits up to 5 s for a clearer picture.
- If the picture is still unclear, it says `ambiguous - not suspended`. It alerts but freezes nothing.
- `decided … after the alert`:
  - normally 0–1 s
  - **if this is large, e.g. 59 s, the program was paused** (see §4)

### results.csv columns

| Column | Meaning |
|---|---|
| scenario / mode | which test, and `live` or `dry` |
| canaries_hit | how many canaries the simulator touched |
| files_lost | files the simulator damaged in total. In live mode this is the real damage; in dry mode it's always all of them |
| detected | `yes` / `NO` for attacks; `no alert (ok)` / `FALSE ALARM` for benign runs |
| latency_s | seconds from the first damaged file to the alert |
| files_before_alert | files damaged before the alert |
| reasons | which signals added up to the alert |
| suspect / correct_suspect | who was blamed, and whether that was the simulator's PID |
| decide_s | seconds from alert to decision (should be < 1–2 s) |
| response | `suspended (N ms)` = containment time, `dry-run`, `ambiguous - not suspended`, `no suspect` |

## 4. Problems and fixes

| What you see | Why | What to do |
|---|---|---|
| A window stops printing; its title starts with **"Select"** | You clicked inside the CMD window. Windows "QuickEdit" **pauses the program** until you press Esc. This caused the 59 s `decide_s` and the "stuck" detector. | Press **Esc**. v0.6 turns QuickEdit off for `main.py` and `run_all.py`. To turn it off everywhere: right-click the CMD title bar → Properties → Options → untick *QuickEdit Mode*. |
| The simulator window freezes after a few files (live mode) | **That's success**: RansomSentinel suspended it | `run_all.py` handles this itself. By hand: `taskkill /PID <pid> /F` |
| A normal app is frozen (Edge etc.) | It was wrongly suspended | `python tools\resume.py <PID>` (the PID is in the alert block) |
| `results.csv` isn't created or can't be written | It's open in Excel, or no run has finished yet | Close Excel and run `python tools\results.py --all` |
| `No marked dummy files found` | The dummy files were already overwritten | `python tools\make_testdata.py` (run_all does this itself) |
| An alert right after starting, with `canary` in the reasons | `make_testdata.py` ran **while** `main.py` was running, which rewrote the canaries | Always reset first, then start `main.py` |
| `files_lost` = 12 or a different number of files | The previous run already overwrote most files and there was no reset in between | Reset before every run (run_all does this) |
| `decide_s` is large | The program was paused (QuickEdit) or the VM was very busy | Press Esc, re-run |
| `correct_suspect = NO` | Another app wrote about as much as the attack at the same moment | Open that run's `_main.txt`, look at the `match=` numbers, and send me that block |
| `main.py did not start` in run_all | An error at start | Open `logs\NN_..._main.txt`. The last lines show the Python error |
| psutil `AccessDenied` | CMD is not "Run as administrator" | Reopen CMD as administrator |

**Rule of thumb:** results.csv tells you *what* happened, and the run's `_main.txt` log tells you *why*. Check those two before changing anything.

## 5. Where to look things up yourself

| Topic | Where |
|---|---|
| What each signal, weight and threshold means | `README.md` and the comments in `config.py`. All numbers live there; change them only in `config.py` |
| psutil: `io_counters` (write bytes), `suspend()`, `resume()`, `create_time()` | https://psutil.readthedocs.io/en/latest/ (sections "Process class" → io_counters / suspend) |
| watchdog `PollingObserver` (why events come in 1 s batches, why a rename can appear as deleted + created) | https://python-watchdog.readthedocs.io/en/stable/ |
| Looking inside `events.db` (every event, every alert) | DB Browser for SQLite, https://sqlitebrowser.org/ (portable 32-bit version). Open the file → "Browse Data" → table `alerts` or `events` |
| Shannon entropy (for the report) | any infosec text on entropy-based ransomware detection, e.g. search "entropy ransomware detection" on Google Scholar |
| Windows QuickEdit pausing programs | search "cmd QuickEdit mode pauses program" |

## 6. What to send when something is wrong

**One zip** containing `results.csv`, `summary.txt`, and the `logs` folder from `C:\RansomSentinel`. That has everything needed to find a problem in one go, with no back-and-forth.

## 7. Tuning guide: a target is missed, what do I change?

All numbers are in **`config.py`**. Change **one** value, re-run only the affected scenario
(`python tools\run_all.py --live --only "<name>" --repeat 3 --keep`), and compare. Every change has a cost, shown in the last column.

| Missed target | Setting in `config.py` | Change | Cost |
|---|---|---|---|
| Too many files lost (fast attacks) | `POLL_INTERVAL` | 0.5 → 0.3 | more CPU (check Task Manager: stay under ~5%) |
| No-canary attacks caught too late | `ALERT_THRESHOLD` | 60 → 50 (5 files instead of 6) | higher false-alarm risk: re-run `--only benign --repeat 5` |
| Slow attacks caught too late | `SLOW_JUMPS` | 8 → 6 | same as above |
| Wrong process suspended | `MATCH_MARGIN` | 0.3 → 0.4 | more "ambiguous - not suspended" (alert, but no freeze) |
| A Windows/system process suspended | `NEVER_SUSPEND` | add its name (lower case, e.g. `"tiworker.exe"`) | none |
| "ambiguous - not suspended" too often | `MATCH_MARGIN` | 0.3 → 0.25 | higher wrong-suspension risk |
| False alarm in benign runs | `ALERT_THRESHOLD` up (60 → 70), or the weight of the signal in `reasons` down (`WEIGHTS`) | | slower detection |

Never change two things at once, or you can't tell which one helped.

## 8. Limits we accept (they go in the report, not into more tuning)

These come from the design, not from a bug. More tuning won't remove them.

1. **A few files are always lost before detection** (2–4 with canaries, 5–10 without). Polling has to *see* a change first.
   *Answer in our design:* the **recovery store** (next step) restores them.
2. **Slow attacks take longer to catch** (~6 s at 1 file/s, ~10–20 s at 1 file/2 s). The slow rule needs 8 encrypted files.
3. **A slow attacker can't always be told apart from a normal app.** When something (e.g. Edge's `msedgewebview2.exe`) writes about as much as the attacker at the same time, write volume alone can't decide.
   - RansomSentinel then **alerts but does not suspend** ("ambiguous - not suspended"). This is on purpose: freezing the wrong program is worse.
   - The real fix is kernel-level file-to-process tracking (ETW or a minifilter driver). We tested ETW, and it lagged 45–84 s on the 32-bit VM.
4. **Only `C:\TestData` is watched**, and only in user mode. Ransomware with admin rights could kill the detector.

**When to move on:** the summary meets the targets in §1b, *or* every remaining miss is one of the 4 limits above. Then testing is finished.
