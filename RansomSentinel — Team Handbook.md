# RansomSentinel — Team Handbook

Nov 10, 2026 · @Abdur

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

**Still to build:** a **recovery store** (protected backup copies, so the few files lost before detection can be restored) and a **dashboard** (a web page showing alerts live). Section 7 explains both.

## 2. Where we are

The hardest part, detection plus finding and freezing the attacker, is built and tested (Baber's work so far). On the v0.8 test run it caught **27/27 attacks**, named the right program in **25/27 (93%)**, and raised **0 false alarms in 5** normal-use runs. Recovery, the dashboard and the report are left, with 19 days to go.

**Done**

| When | What | Result |
| --- | --- | --- |
| 7–9 Nov | Detector built and improved through 9 versions (v0.1 → v0.9) | Watches, scores, alerts, finds and suspends the attacker in \~0.3–1.5 s |
| 8–9 Nov | Automatic test runner (`run_all.py`), harmless attack simulator, normal-use workload, results summary | One command runs 9 attack scenarios + 1 normal-use test |
| 7 Nov | Feasibility tests: ETW, process attribution, folder-watching speed | ETW too slow on our VM → replaced by psutil write counters; polling chosen over native watching |
| early Nov | Test VM: 32-bit Windows 10 in VirtualBox, Python 3.12 (32-bit), venv, Git | Working |
| Oct | Proposal | Submitted |

**Left**

| Task | Status | Finish by |
| --- | --- | --- |
| Final detector test run with v0.9 (3 repeats + 5 normal-use runs) | In progress | Nov 12, 2026 |
| Recovery store: protected backups + restore tool + SHA-256 check | Not started | Nov 16, 2026 |
| Overhead measurement (CPU and RAM, idle and under attack) | Not started | Nov 17, 2026 |
| Recovery tests (restore after each attack scenario) | Not started | Nov 22, 2026 |
| Dashboard: FastAPI backend + React page on Ubuntu | Not started | Nov 22, 2026 |
| Report: architecture, results, security analysis, limitations | Not started | Nov 26, 2026 |
| Demo script + recorded backup video, full rehearsal | Not started | Nov 27, 2026 |
| Submission | Not started | Nov 29, 2026 |

The optional ML model from the proposal is dropped: the rule-based score already meets its targets, and the proposal itself named ML as the first thing to cut. Say this in the report.

## 3. Division of work

Each person owns one part end to end: building it, testing it, writing its report section and explaining it at the evaluation. This split is a proposal; swap names if someone's skills fit another part better.

| Member | Owns | Delivers | Report sections | Explains at evaluation |
| --- | --- | --- | --- | --- |
| **Baber Ali** | Detector + testing (built by Baber so far) | Final v0.9 test run, overhead numbers, the two hooks that connect the detector to the recovery store and dashboard | Design of detection and attribution, test method, results, design decisions | How files are scored, how the attacker is found, the test results |
| **Ahmed Nasir** | Recovery store | `recovery_agent.py`, `tools/restore.py`, the `sentinel-svc` account setup, recovery tests | Recovery design, access control, hashing | Why the attacker can't delete the backups, how a restore is verified |
| **Abdur Rehman** | Dashboard | FastAPI backend + React page on Ubuntu, the live demo screen | Dashboard, system architecture, setup and run instructions | What the dashboard shows and how the data gets there |

C

FastAPI backend + React page on Ubuntu, the live demo screen,&#32;

Final v0.9 test run, overhead numbers

**Shared by all three:**

- **Security analysis and limitations** (report): written together in one sitting, with Baber assembling the final report.
- **Demo:** every member can run the full demo alone, so one absence doesn't break it.
- **Code review:** before merging, each person runs `python tools\run_all.py --live --only fast` to check that nothing broke.

**How the parts connect:** Ahmed and Abdur only need the detector's *outputs* (an alert happened, which files were involved). They don't need to change detection logic. Baber adds two small hooks in `main.py`: one calls the recovery store, one sends events to the dashboard. Section 7 gives the details.

## 4. Tools and setup

Everything that touches files runs inside a Windows VM, so tests can never harm a real computer. Code is edited on Ubuntu, and the dashboard will run there too.

&#91;embedded content: RansomSentinel architecture · built and planned parts\]

A file change flows left to right through the top row; an alert ends in the highlighted response box. The dashed parts are next: Ahmed's recovery store and Abdur's dashboard.

| Tool | Where | What it does for us | Why this one |
| --- | --- | --- | --- |
| VirtualBox | Ubuntu laptop | Runs the Windows test machine | Free; **snapshots** undo any test in seconds |
| Windows 10 (32-bit) | VM | The system we protect | Ransomware mostly targets Windows. 32-bit is what the VM runs, and it limits some tools (below) |
| Python 3.12 (32-bit) + venv | VM, `C:\RansomSentinel\venv` | Runs all detector code | Fast to write and easy to explain |
| watchdog (`PollingObserver`) | VM | Notices file changes every 0.5 s | The only mode that was fast and complete on our VM |
| psutil 5.9.8 | VM | Reads how many bytes each program wrote; suspends and resumes programs | Works in user mode, no driver needed. Newer versions have no 32-bit build |
| SQLite (`events.db`) | VM, `C:\RansomSentinel` | Logs every file event and alert | Built into Python. Must sit on the VM's own disk, not the shared folder |
| Shared folder `~/Desktop/is_pro` | Ubuntu ↔ VM | Code is edited on Ubuntu and seen from the VM | VS Code does not run on 32-bit Windows |
| MinGit (32-bit) | VM | Version control | The only Git build for 32-bit Windows |
| DB Browser for SQLite | VM or Ubuntu | Opens `events.db` to inspect events by hand | Free, no setup |
| FastAPI + uvicorn | Ubuntu, `~/venvs/ransomsentinel` | Dashboard backend (to build) | Simple Python web API |
| React (Vite) + Node | Ubuntu | Dashboard page (to build) | Named in the proposal |
| Windows local account `sentinel-svc` + `icacls` | VM | Owns the recovery store, so normal programs can't touch backups (to build) | Built into Windows; this is access control from the course |
| `hashlib` SHA-256 | VM | Proves a restored file is identical to its backup (to build) | Built into Python |

**Tried and rejected:**

- **ETW** (Event Tracing for Windows, via pywintrace): it gives the exact process for each file, but fell 45–84 s behind on the 32-bit VM.
- **watchdog native mode:** events arrived 10–22 s late, and it dropped 19 of 100.
- **scikit-learn ML:** dropped; the rules already meet the targets.

**Rules that avoid most problems:**

- Always run CMD **as Administrator**. psutil needs it to read and suspend other programs.
- **Take a VM snapshot** before testing.
- **Don't click inside a running CMD window:** Windows "QuickEdit" pauses the program. Our code now turns it off, but other windows still have it.
- A **private GitHub repo** shared by all three is the easiest way to swap code. If we don't have one yet, Baber creates it and adds the others.

## 5. The code explained

The detector is about 730 lines of Python in 7 small files, plus 6 test tools (about 580 lines). Each file does one job, so each can be explained on its own. The current version is **v0.9**; `README.md` and `TESTING.md` in the folder hold the run instructions.

**Detector (the product)**

| File | What it does, in plain words |
| --- | --- |
| `config.py` | Every number and setting in one place: folder paths, points per signal, thresholds, the never-suspend list, dry run on or off. Change behaviour here, never inside the other files. |
| `monitor.py` | Re-scans `C:\TestData` every 0.5 s and puts each change (created, modified, deleted, moved) in a queue. It does no thinking itself. |
| `signals.py` | The four checks. **Entropy** is measured on the first 64 KB of a file: normal text is \~4.5 bits per byte, encrypted data \~8. It remembers each file's normal entropy, even for 10 s after a delete, so "write `x.locked`, then delete `x`" is still caught. |
| `scoring.py` | Adds up the points from the last 10 s; older points drop out. It also counts encrypted files over 60 s for the slow-attack rule. |
| `attribution.py` | A background thread that, once a second, records how many bytes every program wrote. At alert time it re-reads only the recently active and new programs (takes milliseconds) and ranks them by how closely their writes **match** the size of the damaged files. Programs are tracked by PID + start time, because Windows re-uses PIDs. |
| `store.py` | Writes every event and alert to SQLite (`events.db`). |
| `main.py` | Connects everything. For each change: score it, log it, alert if needed. On an alert it suspends the suspect only if it is a **clear winner**: match ≥ 0.5 and at least 0.3 ahead of the next program. Otherwise it keeps watching for up to 5 s, then alerts without suspending ("ambiguous"). It also turns off CMD QuickEdit. |

**Test tools (`tools\` folder)**

| File | What it does |
| --- | --- |
| `make_testdata.py` | Creates 60 dummy documents and 2 hidden canary files, each marked with a "DUMMY FILE" header. |
| `simulate.py` | The **harmless attack simulator**. It overwrites only files that carry our marker, inside `C:\TestData`, with random bytes. Options: speed (`--delay`), `--rename`, `--copy` (new copy + delete original), `--skip-canaries`. It has no encryption key, network, spreading or start-up code. |
| `benign.py` | Normal use: edits, photos, zip and unzip, Word saves, renames, bulk copy. Any alert during it is a false alarm. |
| `run_all.py` | Runs the whole test plan by itself (9 attacks + 1 normal-use run) and prints the summary. |
| `results.py` | Turns runs into report numbers: detection rate, latency, files lost, correct suspect, false alarms. |
| `resume.py` | Un-freezes a program that was suspended by mistake. |

**Settings worth knowing** (all in `config.py`)

| Setting | Value | Meaning |
| --- | --- | --- |
| `POLL_INTERVAL` | 0.5 s | How often the folder is checked |
| `WEIGHTS` | canary 50, entropy jump 10, type mismatch 10, rate 20, new random-looking file 0 | Points per warning sign. New random files score 0, so copying photos or ZIPs never alarms. |
| `ALERT_THRESHOLD` | 60 points in 10 s | One canary + one more sign, or \~6 encrypted files |
| `SLOW_JUMPS` | 8 in 60 s | The slow-attack rule |
| `MATCH_MARGIN` | 0.3 | How far ahead the suspect must be before it is frozen |
| `NEVER_SUSPEND` | Windows system processes, Windows Update, VirtualBox services | Never frozen, whatever the score (fail-safe) |

**Earlier experiment scripts** (`etw_check*.py`, `attribution_check*.py`, `writer_test*.py`, `latency_check.py`) are not part of the product. Keep them: they are the evidence for the design decisions in section 6.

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

## 7. Next phases, step by step

Five phases are left. Phases A, B and C run in parallel this week and next, one per person, so nobody waits for anyone. Phases D and E are done together in the last week.

### Phase A: finish detector testing (Baber, by 12 Nov)

1. Copy v0.9 into `C:\RansomSentinel`. In `config.py`, check `DRY_RUN = True`; the command line decides live or dry.
2. Take a VM snapshot. Run `python tools\run_all.py --live --repeat 3`, then `python tools\run_all.py --live --only benign --repeat 2 --keep`.
3. Compare the summary with the targets in `TESTING.md` §1b. A miss that is one of the 4 accepted limits (§8 of `TESTING.md`) goes into the report, not into more tuning.
4. **Overhead:** open Task Manager, note CPU % and memory of `python.exe` (main.py) while idle for 1 minute and during a run.
5. Save `summary.txt`, `results.csv` and the `logs` folder in a `report_data` folder. **Detector code is then frozen**, except for the two hooks below.
6. **Hooks for the others** (small, in `main.py`):
   - **Status file for recovery:** after every event, write `C:\RansomSentinel\status.json` with the current score and the time of the last alert.
   - **Dashboard sender:** a background thread posts each event and alert as JSON to Abdur's API. If the dashboard is down, the detector carries on and drops the message. Detection must never wait for the network.

### Phase B: recovery store (Ahmed, by 16 Nov; tests by 22 Nov)

The idea: keep a known-good copy of every protected file where the attacker can't reach it, and only update the copy while things are calm. Then, after an attack, put the damaged files back and prove they are identical.

1. **Account and folder** (CMD as Administrator):
   - `net user sentinel-svc <password> /add` creates the separate account.
   - `mkdir C:\RecoveryStore`, then `icacls C:\RecoveryStore /inheritance:r /grant sentinel-svc:(OI)(CI)F /grant SYSTEM:(OI)(CI)F`. Now only `sentinel-svc` and Windows itself can open it.
   - `icacls C:\TestData /grant sentinel-svc:(OI)(CI)M`, so the account can read files to back up and write them back on restore.
   - Check: from a normal CMD, `dir C:\RecoveryStore` must say **Access is denied**. Screenshot this for the report.
2. **`recovery_agent.py`**, run as that account with `runas /user:sentinel-svc "python recovery_agent.py"`:
   - At start, copy every file in `C:\TestData` into the store and record path, size, time and **SHA-256** in a small SQLite manifest inside the store.
   - Every 2 s, read `status.json`. Only when calm (no alert in the last 30 s, score under 30), back up new or changed files as a new version. Keep the last 3 versions; never overwrite an old one.
   - Never back up a file that now looks encrypted (entropy ≥ 7.5 where it was low). Reuse `file_entropy` from `signals.py`.
3. **`tools\restore.py`**, also run as `sentinel-svc`:
   - Take the time of the last alert from `events.db`. For every file whose current SHA-256 differs from its last good version from before that alert, or which is missing, copy the good version back.
   - Handle renames: if `x.txt` is gone and `x.txt.sim` exists, restore `x.txt` and move `x.txt.sim` into a `quarantine` folder as evidence.
   - Hash every restored file again and compare with the manifest. Print and save a report: files restored, files verified, any failures.
4. **Test:** after each live attack scenario, run the restore. The metric is **recovery success** = restored files with a matching hash ÷ damaged files. Target: 100%. Baber adds a "restored" column to `results.py`.

### Phase C: dashboard (Abdur, by 22 Nov)

The idea: a web page on Ubuntu that shows, live, what the detector sees. It is mainly for the demo and for evaluators.

1. **Network:** in VirtualBox, give the VM a second adapter of type *Host-only*. On Ubuntu, `ip a` shows the host address on `vboxnet0` (usually `192.168.56.1`). Allow the port with `sudo ufw allow 8000` if the firewall is on.
2. **Backend** in `~/venvs/ransomsentinel`: `pip install fastapi uvicorn`, then a `dashboard/api.py` with:
   - `POST /api/event` and `POST /api/alert`, which the detector calls; store them in the dashboard's own SQLite.
   - `GET /api/alerts`, `GET /api/events?since=<time>` and `GET /api/stats`, which the page reads.
   - Run with `uvicorn api:app --host 0.0.0.0 --port 8000`. From the VM, check with `curl http://192.168.56.1:8000/api/stats`; `curl` is built into Windows 10.
3. **Start with fake data.** Write a small script that posts made-up events, so the page can be built before Baber's sender is ready.
4. **Page** (React with Vite, `npm create vite@latest`), refreshing every second:
   - The risk score over the last 60 s as a line, with the 60-point alert line marked.
   - Alert cards: time, reasons, suspect, match, and what was done (suspended or ambiguous).
   - The latest 50 file events, coloured by points.
   - Counters: files watched, alerts, programs suspended, files restored.
5. **Stretch, only if time allows:** a "Resume" button. It needs a small command channel back to the VM, so first show the `tools\resume.py <PID>` command on the alert card instead.

### Phase D: report (all three, 23–26 Nov; Baber assembles)

Follow the proposal's structure and deliverables: source code, setup and run instructions, architecture, and a security analysis with results, limitations and lessons learned.

1. Introduction and problem (reuse the proposal).
2. System design: the architecture drawing, the four signals and the score, attribution, recovery (Baber + Ahmed).
3. Implementation: what each file does (section 5 of this handbook) and the tools used (section 4) (Abdur).
4. Testing method and results: the simulator, scenarios, the metrics from the proposal and the tables from `report_data` (Baber).
5. Design decisions and lessons learned: the version table from section 6 and the rejected tools (Baber).
6. Security analysis: what an attacker could still do, the 4 accepted limits, and the course concepts used (all three).
7. Setup and run instructions: from `README.md` and `TESTING.md` (Abdur).

### Phase E: demo (all three, rehearse by 27 Nov)

1. Show `C:\TestData`, then show the hidden canaries (enable hidden files in Explorer).
2. Start the dashboard, the recovery agent and the detector (`python main.py --live`).
3. Run `python tools\simulate.py --rename`. The dashboard shows the alert, the suspect and "suspended" within about a second; the simulator window freezes.
4. Show that only a few files were damaged, then run the restore. All files come back and the hashes match.
5. Try `del C:\RecoveryStore\*` from a normal CMD: **Access is denied**.
6. Run `python tools\benign.py`: normal work, no alert.
7. **Record the whole demo once** as a backup video (OBS Studio on Ubuntu), in case something fails on the day.

## 8. Feasibility: is it realistic, and is it enough for three?

**Yes on both.** The riskiest part (can a user-mode tool find and freeze the right program fast enough?) is already built and measured. What remains are well-known techniques: copying and hashing files, a separate Windows account, and a small web page.

**Is it enough work for three?** The proposal promised six parts: monitor, detection, response, recovery, event log and dashboard. Each person ends up owning a part of similar size, and each part maps to course topics evaluators can ask about:

| Part | Owner | Rough effort left (estimate) | Course concepts it shows |
| --- | --- | --- | --- |
| Detection + attribution + response | Baber | \~5 h (final tests, hooks) on top of what's built | Malware behaviour and dynamic analysis, anomaly detection, entropy, fail-safe defaults |
| Recovery store | Ahmed | \~15–20 h | Access control (separate account, ACLs), hashing (SHA-256), integrity, defense in depth |
| Dashboard | Abdur | \~15–20 h | Security monitoring and logging, client–server design |
| Report + demo | All | \~10 h each | Security analysis, threat model, honest evaluation |

The testing is also more than most term projects do: 10 scenarios, each repeated 3 times, with measured detection time, files lost, attribution accuracy and false alarms.

**Remaining risks and fallbacks:**

| Risk | Fallback |
| --- | --- |
| `runas` or the ACLs for `sentinel-svc` are hard to get working | Run the agent as Administrator with the store locked to `SYSTEM` + Administrators; explain the weaker protection in the report |
| The VM can't reach Ubuntu over the host-only network | The detector writes a copy of new events to the shared folder every second, and the dashboard reads that file |
| Time runs short | Drop the Resume button and keep the page simple; the restore and the report come first |
| A team member is unavailable | Every part has written steps in this handbook, and the detector already works on its own |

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
