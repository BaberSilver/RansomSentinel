# RansomSentinel — Team Handbook

Nov 30, 2026 · updated for submission day

## 1. The project in one page

RansomSentinel is a ransomware early-warning tool. It watches a folder, notices when files start getting encrypted, finds the program doing it, and freezes that program within about a second. It is our CS3002 Information Security term project (FAST Lahore, BCS 7K, Ms. Nosheen Manzoor), by Ahmed Nasir, Abdur Rehman and Baber Ali, due **29 Nov 2026**.

**Why it matters:** antivirus mostly looks for *known* malware. Ransomware changes constantly, but its *behaviour* is always the same: it rewrites many files quickly, and the new content looks random. RansomSentinel watches for that behaviour instead of signatures.

**How it works, in five steps:**

1. **Watch.** Every 0.5 s it checks the protected folder (`C:\TestData`) for files that were created, changed, renamed or deleted.
2. **Score.** Each change is checked against four warning signs:
   - **Canary touched:** we hide two decoy files that no person ever opens. Anything touching them is suspicious (50 points).
   - **Entropy jump:** a normal document suddenly looks like random bytes, i.e. it was encrypted (10 points).
   - **Type mismatch:** the file no longer matches its type, or `report.docx` became `report.docx.locked` (10 points).
   - **Change rate:** 20 or more different files changed within 10 seconds (20 points).
3. **Alert.** If the points from the last 10 seconds reach 60, it raises an alert. A second rule catches slow attacks: 8 encrypted files within 60 seconds.
4. **Find the culprit.** It compares how many bytes each running program wrote with how many bytes of files were damaged. Ransomware writes about as much as it destroys, so the best match is the suspect.
5. **Contain.** It suspends (freezes) that program. Freezing, not killing, means a mistake can be undone with one command.

**Everything is now built** and runs from one app: a web page with buttons (section 7) that starts the detector, the backups, the attack imitator and the restore, and shows live numbers.

## 2. Where we are

Everything in the proposal is built, and it all runs from **one app** (section 7): a web page with buttons that starts the detector, the backups, the attack imitator and the restore, and shows live numbers. The detector caught **27/27 attacks** on the last logged full run (v0.8), named the right program in **25/27 (93%)**, and raised **0 false alarms in 5** normal-use runs. What is left is final testing numbers, the report, and the demo.

**Done**

| When | What | Result |
| --- | --- | --- |
| Oct | Proposal | Submitted |
| early Nov | Test VM: 32-bit Windows 10 in VirtualBox, Python 3.12 (32-bit), venv, Git | Working |
| 7 Nov | Feasibility tests: ETW, process attribution, folder-watching speed | ETW too slow on our VM → replaced by psutil write counters; polling chosen over native watching |
| 7–9 Nov | Detector built and improved through 9 versions (v0.1 → v0.9) | Watches, scores, alerts, finds and freezes the attacker in ~0.3–1.5 s |
| 8–9 Nov | Automatic test runner (`run_all.py`), harmless attack imitator, normal-use workload, results summary | One command runs 9 attack scenarios + 1 normal-use test |
| 11–12 Nov | Recovery store: backup agent, restore tool, SHA-256 check, secure user and locked folder | Backups only while calm; every restored file is verified |
| late Nov | **One app:** buttons for every step, a Walkthrough with one button per file and "Run everything", live numbers, settings, a creator for the secure backup folder; packaged as an exe | Replaces the separate dashboard and the four command windows |
| 30 Nov | Cleanup: old dashboard and unused files removed, comments rewritten in plain language, a small bug fixed (the backup agent now reads the time of the last alert correctly), a dark gold look for the page, and a README | Smaller, easier to explain |

**Left (check each before submitting)**

| Task | What to do |
| --- | --- |
| Final test run with the latest code | In the app: Walkthrough → step 8. Save `summary.txt` and `results.csv` from `C:\RansomSentinel` (also run 5 extra normal-use runs) |
| Overhead measurement | Task Manager: CPU % and memory of the app's Python processes, idle for 1 minute and during an attack |
| Recovery tests | After each attack scenario, restore and note the recovery success (target 100%) |
| Report | Architecture, results, security analysis, limitations (sections 6 and 9 hold most of the material) |
| Demo rehearsal and a backup recording | Use the demo script in section 7 |
| Submission package | Code, the exe folder, this handbook, results, the report |

The optional ML model from the proposal is dropped: the rule-based score already meets its targets, and the proposal itself named ML as the first thing to cut. Say this in the report.

## 3. Division of work

Each person owns one part end to end: building it, testing it, writing its report section and explaining it at the evaluation.

| Member | Owns | Delivers | Report sections | Explains at evaluation |
| --- | --- | --- | --- | --- |
| **Baber Ali** | Detector + testing | The detector (`main.py` and its helpers), the final test run, overhead numbers, the status file the backups read | Design of detection and attribution, test method, results, design decisions | How files are scored, how the attacker is found, the test results |
| **Ahmed Nasir** | Recovery store | `recovery_agent.py`, `tools/restore.py`, the secure user and locked folder (the creator on the Setup tab), recovery tests | Recovery design, access control, hashing | Why the attacker can't delete the backups, how a restore is verified |
| **Abdur Rehman** | The app | The page and its server (`console/`), the Walkthrough and Live views, the exe, run instructions | System architecture, setup and run instructions | What each button runs and what the numbers on the page mean |

**Shared by all three:**

- **Security analysis and limitations** (report): written together in one sitting, with Baber assembling the final report.
- **Demo:** every member can run the full demo alone (section 7), so one absence doesn't break it.

**How the parts connect:** the page starts the other programs as separate processes and reads their results. The detector writes every event and alert to `events.db` and keeps a small `status.json` up to date. The backup agent reads `status.json` to know when things are calm. The restore tool reads the newest alert from `events.db` to know which backups are safe to use. The page reads `events.db`, the backup list and the restore reports to show its numbers.

## 4. Tools and setup

Everything that touches files runs inside a Windows VM, so tests can never harm a real computer.

| Tool | Where | What it does for us | Why this one |
| --- | --- | --- | --- |
| VirtualBox | Host laptop | Runs the Windows test machine | Free; **snapshots** undo any test in seconds |
| Windows 10 (32-bit) | VM | The system we protect | Ransomware mostly targets Windows. 32-bit is what the VM runs, and it limits some tools (below) |
| Python 3.12 (32-bit) + venv | VM, `C:\RansomSentinel\venv` | Runs all the code | Fast to write and easy to explain |
| watchdog (`PollingObserver`) | VM | Notices file changes every 0.5 s | The only mode that was fast and complete on our VM |
| psutil 5.9.8 | VM | Reads how many bytes each program wrote; freezes and unfreezes programs | Works in user mode, no driver needed. Newer versions have no 32-bit build |
| SQLite (`events.db`) | VM, `C:\RansomSentinel` | Logs every file event and alert | Built into Python. Must sit on the VM's own disk, not a shared folder |
| Local web page (`console/`) | VM | The one app: buttons, live numbers, settings | Python's built-in web server plus one HTML file: nothing extra to install, easy to explain |
| PyInstaller | VM | Packs the app into `RansomSentinel.exe` | Lets anyone run it without installing Python. A 64-bit build does not run on 32-bit Windows, so build it in the VM |
| Windows user + `icacls` | VM | The secure user owns the backup folder, so normal programs can't touch backups | Built into Windows; this is access control from the course |
| `hashlib` SHA-256 | VM | Proves a restored file is identical to its backup | Built into Python |
| DB Browser for SQLite | VM | Opens `events.db` to inspect events by hand | Free, no setup |

**Tried and rejected:**

- **ETW** (Event Tracing for Windows, via pywintrace): it gives the exact process for each file, but fell 45–84 s behind on the 32-bit VM.
- **watchdog native mode:** events arrived 10–22 s late, and it dropped 19 of 100.
- **scikit-learn ML:** dropped; the rules already meet the targets.
- **A separate FastAPI + React dashboard:** built, then replaced by the single app so there is nothing extra to install or start.

**Rules that avoid most problems:**

- Always run the app **as Administrator**. psutil needs it to read and freeze other programs, and creating the secure user needs it too.
- **Take a VM snapshot** before testing.
- **Don't click inside a running command window:** Windows "QuickEdit" pauses the program. The detector turns it off for itself, but other windows still have it (press Esc to continue).

## 5. The code explained

The detector is about 700 lines of Python in 7 small files. The recovery part is 3 more files, the tests are 6 small tools, and the app is one server file and one page. Each file does one job, so each can be explained on its own.

**Detector (the product)**

| File | What it does, in plain words |
| --- | --- |
| `config.py` | Every number and setting in one place: folder paths, points per warning sign, thresholds, the never-freeze list. The Setup tab can change the main ones (saved in `settings.json`). |
| `monitor.py` | Re-scans `C:\TestData` every 0.5 s and puts each change (created, modified, deleted, moved) in a queue. It does no thinking itself. |
| `signals.py` | The four warning signs. **Entropy** ("how random the data looks") is measured on the first 64 KB of a file: normal text is ~4.5 on a 0–8 scale, encrypted data ~8. It remembers each file's normal value, even for 10 s after a delete, so "write `x.locked`, then delete `x`" is still caught. |
| `scoring.py` | Adds up the points from the last 10 s; older points drop out. It also counts scrambled files over 60 s for the slow-attack rule. |
| `attribution.py` | A background thread that, once a second, records how many bytes every program wrote. At alert time it quickly re-reads only the recently active and new programs and ranks them by how closely their writes **match** the size of the damaged files. Programs are tracked by number + start time, because Windows re-uses numbers. |
| `store.py` | Writes every event and alert to SQLite (`events.db`) and keeps `status.json` (score and time of the last alert) up to date for the backup agent. |
| `main.py` | Connects everything. For each change: score it, log it, alert if needed. On an alert it freezes the suspect only if it is a **clear winner**: match ≥ 0.5 and at least 0.3 ahead of the next program. Otherwise it keeps watching for up to 5 s, then alerts without freezing ("ambiguous"). |

**Recovery**

| File | What it does |
| --- | --- |
| `recovery_common.py` | The backup rules, the list of saved versions (name, fingerprint, size, time) and the "is it calm?" check shared by the agent and the restore tool. |
| `recovery_agent.py` | Copies every protected file into the backup folder, only while calm, never a scrambled file or a ransomware-style ending, each version under its own SHA-256, last 3 versions kept. |
| `tools/restore.py` | Uses only backups from before the newest alert, checks the saved copy, puts the file back, checks it again, moves leftovers (`x.txt.sim`) to quarantine, writes a report. |

**The app**

| File | What it does |
| --- | --- |
| `console/server.py` | A small local web server. Serves the page, starts and stops the programs above, reads the numbers from the logs, and creates the secure user and folder. It only listens on this machine and only accepts commands from its own page. |
| `console/index.html` | The page: **Home** (three big buttons and the numbers), **Walkthrough** (one button per file, plus "Run everything"), **Live** (big output), **Setup** (settings, secure folder creator, extra tools). |
| `console/build_exe.py` | Builds `RansomSentinel.exe`. The exe can also run any of the scripts, which is how it starts the detector. |
| `RansomSentinel.bat` | Starts the app from the code (asks for Administrator). |
| `README.md` | One page for newcomers: what it is, the quick start, the layout. This handbook has everything else. |

**Test tools (`tools\` folder)**

| File | What it does |
| --- | --- |
| `make_testdata.py` | Creates 60 dummy documents and 2 hidden decoy files, each marked with a "DUMMY FILE" header. |
| `simulate.py` | The **harmless attack imitator**. It overwrites only files that carry our marker, inside the protected folder, with random bytes. Styles: in place, rename to `.sim`, copy and delete; speeds from fast to very slow; with or without touching the decoys. It has no key, network, spreading or start-up code. |
| `benign.py` | Normal use: edits, photos, zip and unzip, Word saves, renames, bulk copy. Any alert during it is a false alarm. |
| `run_all.py` | Runs the whole test plan by itself (9 attacks + 1 normal-use run) and prints the summary. |
| `results.py` | Turns runs into report numbers: detection rate, latency, files lost, correct suspect, false alarms. |
| `resume.py` | Unfreezes a program that was frozen by mistake. |

**Settings worth knowing** (all in `config.py`)

| Setting | Value | Meaning |
| --- | --- | --- |
| `POLL_INTERVAL` | 0.5 s | How often the folder is checked |
| `WEIGHTS` | decoy 50, scrambled file 10, type mismatch 10, rate 20, new random-looking file 0 | Points per warning sign. New random files score 0, so copying photos or ZIPs never alarms. |
| `ALERT_THRESHOLD` | 60 points in 10 s | One decoy + one more sign, or ~6 scrambled files |
| `SLOW_JUMPS` | 8 in 60 s | The slow-attack rule |
| `MATCH_MARGIN` | 0.3 | How far ahead the suspect must be before it is frozen |
| `NEVER_SUSPEND` | Windows system processes, Windows Update, VirtualBox services | Never frozen, whatever the score (fail-safe) |

**Earlier experiment scripts** (`etw_check*.py`, `attribution_check*.py`, `writer_test*.py`, `latency_check.py`) are not part of the product and are not in this folder. Keep them somewhere: they are the evidence for the design decisions in section 6.

## 6. Testing, results and design decisions

Every result comes from automatic test runs inside the VM, using our harmless simulator, never real ransomware. On the last full run (v0.8, every scenario 3 times) all 27 attacks were caught, the program was frozen 4–27 ms after the decision, and 5 normal-use runs raised no alarm.

**How a test works:** `run_all.py` resets the dummy files, starts the detector, runs one attack style, ends the frozen simulator, then stops the detector. `results.py` compares the simulator's log (when each file was damaged) with the detector's alerts.

**Results, v0.8 run** (3 runs per scenario; v0.9 re-run pending)

| Scenario | Time to alert (avg) | Files lost (avg) | Right program frozen |
| --- | --- | --- | --- |
| Fast (5 files/s), overwrite | 0.28 s | 2.3 | 3/3 |
| Fast, overwrite + rename | 0.44 s | 4.7 | 3/3 |
| Fast, new copy + delete original | 0.42 s | 4.0 | 3/3 |
| Fast, overwrite, avoids canaries | 1.31 s | 7.7 | 3/3 |
| Fast, rename, avoids canaries | 0.80 s | 6.3 | 3/3 |
| Fast, copy, avoids canaries | 0.77 s | 7.0 | 3/3 |
| 1 file/s | 0.24 s | 6.0 | 2/3 (Windows Update blamed once; fixed in v0.9) |
| 1 file/s, avoids canaries | 5.31 s | 6.0 | 3/3 |
| 1 file/2 s, avoids canaries | 12.16 s | 9.3 | 2/3 ("ambiguous": Edge wrote as much as the attacker) |
| Normal use (5 runs) | no alert | — | — |

**Early feasibility tests (7 Nov), which decided the design:**

| Test | Result | Decision |
| --- | --- | --- |
| ETW file events with process IDs | Correct PIDs, but 45–84 s behind on the 32-bit VM | Not used for live detection |
| psutil write counters (100 files written by a test program) | The writer was top suspect for all 100 (3.7 MB vs 1 MB next) | Used for attribution |
| watchdog native mode | 10–22 s late on average; dropped 19 of 100 events | Rejected |
| watchdog polling (1 s) | 0.51 s average delay, 1.10 s worst, all 100 events | Used (now 0.5 s) |

**What each version fixed** (newest first; good material for the report's "lessons learned")

| Version | Problem found in testing | Fix |
| --- | --- | --- |
| v0.9 | Windows Update blamed: the attacker was under 1 s old and not yet sampled. A full sample at alert time cost \~1.5 s | Re-read only active and new programs (milliseconds); compare slow attacks over the whole attack; Windows Update added to never-suspend |
| v0.8 | One run lost 17 files: the freeze happened \~3 s after the alert | Take the slow full sample only when unsure; time decisions on the real clock |
| v0.7 | Fast canary runs lost 6–9 files; Edge blamed once | Poll every 0.5 s instead of 1 s; also count damaged files not yet reported |
| v0.6 | Detector froze for 59 s: a click in CMD paused it (QuickEdit). Manual testing with 3 windows was error-prone | QuickEdit turned off; one-command test runner |
| v0.5 | Edge suspended instead of the attacker; renames on Windows seen as delete + create, scoring 0 | Freeze only a clear winner; "`x.sim` appears after `x`" counts as encryption |
| v0.4 | VirtualBox service blamed with 0 KB written; Windows re-used a PID | Match writes to damaged size; count new programs' writes; track PID + start time; slow-attack rule |
| v0.1–0.3 | Detection worked (\~1 s), but the wrong program was blamed | First version |

## 7. How to run everything, and the demo script

### Start the app

Use the VM, as **Administrator**, with a snapshot taken first.

1. (The `README.md` has the same quick start on one page.) Double-click `dist\RansomSentinel\RansomSentinel.exe` and accept the Administrator prompt, **or** double-click `RansomSentinel.bat` (needs Python with `pip install -r requirements.txt` done once).
2. A black window stays open (that is the app) and the browser opens **http://127.0.0.1:8800**. To stop the app, close the black window.
3. An orange banner "Not running as Administrator" means close it and start it again as Administrator.

### The four tabs

| Tab | What it is for |
| --- | --- |
| **Home** | One status line ("Protected", "Attack stopped", "Files restored") and three big buttons: **Start protection**, **Simulate attack**, **Restore my files**. Below: risk score, alerts, files backed up, last restore, a chart of the last minute. "Test mode" reports the attacker without freezing it. |
| **Walkthrough** | One button per file, in the order they are used, each with a one-line explanation, plus **Run everything**. Best for explaining the project. |
| **Live** | A large view of what each program prints, the latest file changes with their points, and the alerts. |
| **Setup** | Settings, the secure backup folder creator, and extra tools (preview restore, run backups or restore as the secure user). |

### The Walkthrough, step by step

| Step | File it runs | What it does |
| --- | --- | --- |
| 1 Reset the test files | `tools/make_testdata.py` | Stops everything, then creates 60 dummy documents and 2 hidden decoys |
| 2 Start the backups | `recovery_agent.py` | Copies every file into the locked backup folder (only while calm) |
| 3 Start the detector | `main.py` | Watches, scores, alerts and freezes the attacker |
| 4 Run the attack | `tools/simulate.py` | Choose fast, avoids decoys, slow or very slow. Harmless: only dummy files |
| 5 Restore the files | `tools/restore.py` | Stops the attacker, puts every damaged file back, verifies each one |
| 6 Unfreeze a program | `tools/resume.py` | Only if a normal program was frozen by mistake (type its number) |
| 7 Normal-use test | `tools/benign.py` | Everyday work. There must be **no alert** |
| 8 Full test plan | `tools/run_all.py` | 9 attacks + normal use, about 5 minutes, then the summary. Start with protection off |

**Run everything** does steps 1 to 5 by itself, in order, then switches protection back on. It prints what it is doing on the Live tab ("Step 3 of 6: start the detector", and so on). Use it when you want to show the whole story in about half a minute.

### The demo script (about 5 minutes)

1. **Show the folder.** Open `C:\TestData`, then turn on hidden files to show the two decoys.
2. **Home → Start protection.** Wait for "Protected" and about 62 files backed up. Say: the backups are copied into a folder the attacker can't open.
3. **Simulate attack** (Fast). The risk line jumps past the alert line, an alert appears with the program's name and "suspended", and the attacker stops printing because it is frozen. Say how few files were damaged.
4. **Restore my files.** "Files restored" appears, with 100% and the number of files verified.
5. **Setup → Create a secure backup folder** (optional live): enter a user and folder, show the one-time password, then from a normal command window run `dir` and `del` on that folder: **Access is denied**.
6. **Walkthrough → step 7 (Normal-use test).** Everyday work, no alert.
7. **Record the whole demo once** as a backup video, in case something fails on the day.

### If something looks wrong

| What you see | What to do |
| --- | --- |
| "Not running as Administrator" banner | Close the app and start it again, accepting the Administrator prompt |
| "Lost contact with RansomSentinel" | The black window was closed. Start the app again |
| "Another action is still running" | Wait a few seconds; progress is on the Live tab |
| "Stop protection first" | Reset, restore and the full test must not run while the detector is on (they rewrite the decoys and would raise an alert) |
| Alert says *ambiguous - not suspended* | Another busy program wrote about as much as the attacker, so nothing was frozen on purpose. Press Restore |
| "There are no test files yet" | Do step 1 (or press Start protection, which prepares them) |
| "Files backed up" shows *locked* | The backup folder belongs to the secure user. Use the "as secure user" buttons on the Setup tab |
| A normal program was frozen | Walkthrough step 6: type its number |
| Nothing prints in the black window | Press Esc (you clicked inside it) |
| Address already in use | Another copy is running. Close it, or set the environment variable `RS_CONSOLE_PORT` to another number |

### Running by hand (optional)

The page just starts these for you. In a command window opened as Administrator, in the project folder:

```bat
python tools\make_testdata.py        reset the test files (detector NOT running)
python recovery_agent.py             backups
python main.py --live                detector (python main.py = dry run)
python tools\simulate.py --rename    attack
python tools\restore.py              restore (detector NOT running)
python tools\run_all.py --live       full test plan
python tools\resume.py <PID>         unfreeze
```

### Targets for the final test run

| Measure | Target |
| --- | --- |
| Attacks detected | all |
| Right program frozen | 90% or more |
| False alarms (normal use) | 0 |
| With decoys | detected in under 1.5 s, at most 5 files lost |
| Without decoys | detected in under 3 s, at most 10 files lost |
| 1 file per 2 s, no decoys | caught within about 20 s |

If a target is missed and the cause is one of the accepted limits in section 9, put it in the report instead of tuning more. If you must tune, change **one** number on the Setup tab, re-run only that scenario, and compare (a lower alert threshold catches no-decoy attacks sooner but raises the false-alarm risk).

## 8. Feasibility and course concepts

The riskiest part (can a user-mode tool find and freeze the right program fast enough?) was built and measured first, and works. The rest uses well-known techniques: copying and hashing files, a separate Windows account, and a small local web page.

| Part | Owner | Course concepts it shows |
| --- | --- | --- |
| Detection + attribution + response | Baber | Malware behaviour and dynamic analysis, anomaly detection, entropy, fail-safe defaults |
| Recovery store | Ahmed | Access control (separate account, ACLs), hashing (SHA-256), integrity, defense in depth |
| The app | Abdur | Security monitoring and logging, client–server design, least privilege (only listens on this machine) |
| Report + demo | All | Security analysis, threat model, honest evaluation |

The testing is more than most term projects do: 10 scenarios, each repeated 3 times, with measured detection time, files lost, attribution accuracy and false alarms.

**Remaining risks and fallbacks**

| Risk | Fallback |
| --- | --- |
| The secure user or the folder permissions are hard to get working | Run the backups as Administrator with the folder locked to SYSTEM + Administrators; explain the weaker protection in the report |
| The exe does not start on the 32-bit VM | Use `RansomSentinel.bat`, or build the exe inside the VM |
| Time runs short | Restore, the final test numbers and the report come first |
| A team member is unavailable | Every part is explained in this handbook, and **Run everything** shows the whole story alone |

## 9. Limitations and likely evaluator questions

State the limits openly. Evaluators trust a project more when it knows where it stops.

**Limits we accept** (they come from the design, not from bugs)

1. **A few files are lost before detection:** 2–5 with canaries, 6–10 without. The folder has to change before polling can see it. The recovery store restores them.
2. **Slow attacks take longer to catch:** \~5 s at 1 file/s, 10–20 s at 1 file per 2 s. The slow rule needs 8 encrypted files.
3. **A slow attacker can look like a busy normal app.** Write volume alone then can't decide, so RansomSentinel alerts but does not freeze anything. That is deliberate: freezing the wrong program is worse. Exact file-to-program tracking needs kernel-level tools (ETW or a driver), and ETW lagged 45–84 s on our VM.
4. **User mode, one folder.** Ransomware running as administrator could kill the detector or take ownership of the backup folder. A real product would run as a protected service with a kernel driver.
5. **Simulator, not real ransomware.** It copies the behaviour (fast, slow, rename, copy-and-delete) but not every trick; for example, encrypting only part of each file.

**Likely questions, short answers**

| Question | Answer |
| --- | --- |
| Why not just use antivirus? | Antivirus matches known samples. New ransomware is missed until a signature exists; its *behaviour* is always the same, so we watch behaviour. |
| Why do photos and ZIPs not trigger alarms? | A *new* random-looking file scores 0. Only an *existing* normal file turning random scores, plus renames to random content, canaries and mass changes. |
| What is entropy? | How unpredictable the bytes are, from 0 to 8 bits per byte. Text is \~4.5; encrypted or compressed data is \~8. |
| How do you know which program did it? | Every second we record how many bytes each program wrote. The program whose writes match the size of the damaged files is the suspect, and only a clear winner is frozen. |
| Why suspend and not kill? | A mistake can be undone (`resume.py`). Killing could lose data. This is a fail-safe default. |
| Why didn't you use ETW? | We tested it: correct process IDs, but 45–84 s behind on our VM, far too slow to stop an attack. |
| Can't the ransomware just delete the backups? | The store belongs to a separate account with its own permissions, so programs of the normal user get "Access is denied". An administrator could still take ownership, which is limit 4. |
| How do you know a restore is correct? | Each file's SHA-256 is recorded at backup time and checked again after restoring. |
| Was it safe to test? | Only inside a VM with snapshots, on dummy files the simulator itself marks. It has no key, network or spreading code. |
| What would you do with more time? | A kernel-level file monitor for exact attribution, protecting more folders, and running as a Windows service. |
