# RansomSentinel: complete run guide (in the Windows VM)

You need **4 CMD windows**. Never click inside a running window: Windows pauses it (if the title starts with "Select", press Esc).

| Window | Runs as | Used for |
|---|---|---|
| **A** | `sentinel-svc` (via `runas`) | recovery agent (backups) |
| **B** | Administrator | the detector (`main.py --live`) |
| **C** | Administrator | test data, attacks, tools |
| **D** | `sentinel-svc` (via `runas`) | restore |

Windows B and C: open CMD **as Administrator**, then
```bat
cd /d C:\RansomSentinel
venv\Scripts\activate
```

## 0. Once only (already done on this VM)
- Code is in `C:\RansomSentinel` (venv created, `pip install -r requirements.txt` done).
- `sentinel-svc` account exists; `C:\RecoveryStore` is readable only by it and SYSTEM; it has Modify on `C:\TestData`; it can run the venv's Python (`icacls "<python folder>" /grant sentinel-svc:(OI)(CI)RX`).
- New code copied from the shared folder (`copy /Y "\\vmware-host\Shared Folders\RansomSentinel\<file>" C:\RansomSentinel\`).

## 1. Reset the test files (window C)
Detector **not running** (resetting rewrites the canaries and would alert):
```bat
python tools\make_testdata.py
```

## 2. Start the recovery agent (window A)
Start CMD normally (no admin needed) and run:
```bat
runas /user:sentinel-svc "cmd /k cd /d C:\RansomSentinel && venv\Scripts\python.exe recovery_agent.py"
```
Enter the `sentinel-svc` password in the prompt. A new window opens (title ends "running as ...\sentinel-svc"). Wait for:
```
pass done: 62 backed up, 0 unchanged, 0 refused     (or: unchanged, if the store already had them)
```
Leave it open. The store survives closing the agent; you can restart it any time.

## 3. Start the detector (window B)
```bat
python main.py --live
```
Wait for `Watching C:\TestData (poll every 0.5s ... dry run=False)`.
(`python main.py` without `--live` is a dry run: it names the suspect but suspends nothing.)

## 4. Attack (window C)
Pick one:
```bat
python tools\simulate.py --rename                      canaries first, then files renamed to .sim
python tools\simulate.py --rename --skip-canaries      no canaries: damages ~4-7 real documents
python tools\simulate.py --copy                        writes x.sim, deletes x
python tools\simulate.py                               overwrites in place
python tools\simulate.py --delay 1 --limit 20          slow attack (1 file/s)
```
What you should see:
- **B:** `ALERT ...`, `suspects ... match=1.0`, `SUSPENDED python.exe(<PID>) in N ms`.
- **C:** the simulator stops printing (it is frozen, which is the success).
- **A:** `PAUSED - not calm (alert Ns ago)`; later `RESUMED - calm again`, and `NOT backed up: ... .sim - ransomware-style extension` (encrypted files never reach the store).

## 5. Stop everything attack-related
1. Window C: press **Ctrl+C**, or `taskkill /PID <PID> /F` (the PID is in the SUSPENDED line).
2. Window B: press **Ctrl+C** to stop the detector. **Do this before restoring**: restoring rewrites the canaries and would raise a new alert.

## 6. Restore (window D)
```bat
runas /user:sentinel-svc "cmd /k cd /d C:\RansomSentinel && venv\Scripts\python.exe tools\restore.py"
```
Optional first: add `--dry-run` at the end of the command inside the quotes to only list what would be restored.

Expected report:
```
damaged (missing/changed): N
restored:             N
verified (SHA-256):   N
failures:             0
recovery success:     100.0%
quarantined leftovers: N
```
It uses backups from before the **newest alert in `events.db`**, so run it right after the attack you want to undo. Reports are saved as `restore_<time>.json` in `C:\RecoveryStore\reports` and `C:\RansomSentinel`.

Check: `dir C:\TestData\docs` shows the `.txt` files and no `.sim` files.

## 7. Prove the backups are protected
In a **normal, non-admin** CMD:
```bat
dir C:\RecoveryStore
del C:\RecoveryStore\*
```
Both must say **Access is denied**. (Don't test by double-clicking the folder in Explorer: "Continue" adds your account to the permissions.)

## 8. Other checks
**No false alarms** (detector running in B, files reset, agent optional):
```bat
python tools\benign.py
```
Normal use (edits, photos, zip/unzip, renames, bulk copy): there must be **no ALERT** in window B.

**The whole detector test plan** (stop B first; it starts its own detector, and archives old results):
```bat
python tools\run_all.py --live
python tools\run_all.py --live --repeat 3
```
Prints a SUMMARY and writes `results.csv`, `summary.txt` and `logs\`. Tools: `python tools\resume.py <PID>` un-freezes a process by mistake.

## 9. Full cycle in one glance
```
C: make_testdata  ->  A: agent (wait: 62 backed up)  ->  B: main.py --live  ->  C: simulate
   ->  Ctrl+C attacker  ->  Ctrl+C detector  ->  D: restore.py  ->  100%  ->  reset and repeat
```

## Problems
| What you see | Fix |
|---|---|
| `did not find executable ...python.exe: Access is denied` (runas) | `icacls "C:\Users\<you>\AppData\Local\Python" /grant sentinel-svc:(OI)(CI)RX`, or reinstall Python for all users and rebuild the venv |
| `can't open file '...recovery_agent.py'` | The new files are not in `C:\RansomSentinel` yet: copy them from the shared folder |
| `Cannot open the recovery store ... Access denied` | The command was not run as `sentinel-svc` (check the window title) |
| Agent stays `PAUSED` | An alert in the last 30 s, or risk score 30+. Wait 30 s. The detector must have gone quiet |
| `No alert found ... nothing to restore` | Restore uses the newest alert in `events.db`: run it after an attack, or add `--before <unix time>` |
| `FAILED ... backup copy is corrupted` | That stored copy no longer matches its hash: it is refused on purpose (the other files are still restored) |
| An alert appears during restore | The detector was still running: stop it (step 5) and restore again |
| Window stopped printing, title starts with "Select" | You clicked inside it: press Esc |
| `psutil AccessDenied` | Windows B/C were not opened as Administrator |
