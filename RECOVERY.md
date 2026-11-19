# RansomSentinel: recovery store (Ahmed's part)

Keeps a known-good copy of every protected file where the attacker cannot reach it, and puts the damaged files back after an attack, with proof.

| File | Job |
|---|---|
| `recovery_common.py` | Settings, SQLite manifest (path, SHA-256, size, entropy, time), "is it calm?" check |
| `recovery_agent.py` | Backs up `C:\TestData` into `C:\RecoveryStore` (runs as `sentinel-svc`) |
| `tools\restore.py` | Restores damaged files, re-hashes them, writes a report (runs as `sentinel-svc`) |
| `tools\fake_status.py` | Fakes `status.json` to test the agent without the detector |

## One-time setup (VM, CMD as Administrator)
Account and folder: `sentinel-svc` exists, `C:\RecoveryStore` is readable only by `sentinel-svc` and SYSTEM, and `sentinel-svc` has Modify on `C:\TestData` (see the handbook, Phase B, step 1). Check: a normal CMD gets **Access is denied** on `dir C:\RecoveryStore`.

`sentinel-svc` must be able to run Python from `C:\RansomSentinel\venv`. Check `venv\pyvenv.cfg`: the `home =` folder must be readable by every user (`C:\Program Files\Python312` is; a folder inside your own user profile is not).

## Run
```bat
runas /user:sentinel-svc "cmd /k cd /d C:\RansomSentinel && venv\Scripts\python.exe recovery_agent.py"
```
Leave that window open. It prints one line per file backed up, and `PAUSED` / `RESUMED` when the detector says things are not calm.

After an attack, **stop the detector first** (restoring rewrites the canaries and would raise a new alert), then:
```bat
runas /user:sentinel-svc "cmd /k cd /d C:\RansomSentinel && venv\Scripts\python.exe tools\restore.py"
```
`--dry-run` lists what would be restored. The report is printed and saved as `restore_<time>.json` in the store and in `C:\RansomSentinel` (for `results.py`).

## The rules that keep backups clean
1. Back up **only when calm**: no alert in the last 30 s and risk score under 30.
2. Never back up a file that **looks encrypted**: entropy ≥ 7.5 and a jump of ≥ 1.5 over its previous backup.
3. Never back up `.sim .locked .encrypted .enc .crypt .crypted` files.
4. Versions are stored under their own SHA-256 and never overwritten; the last 3 per file are kept; deleted files stay in the store.

## How restore proves it worked
- Cutoff = time of the newest alert in `events.db`; only backups from before it are used.
- Damaged = file missing, or its SHA-256 differs from its last good version.
- The stored copy is re-hashed **before** use (a corrupted backup is reported, not restored), and the restored file is re-hashed **after**.
- Leftovers such as `x.txt.sim` move to `quarantine\<time>\` as evidence.
- **Recovery success = verified ÷ damaged** (target 100%).

## Connection to the detector (`status.json`)
The agent reads `C:\RansomSentinel\status.json`. If that file does not exist it falls back to the detector's `events.db` (read-only), so it works even before Baber's hook is added. The hook should rewrite this file after every event:
```json
{"ts": 1762950000.5, "score": 0, "last_alert_ts": null}
```
`ts` = time of the write, `score` = risk score now, `last_alert_ts` = unix time of the last alert (or `null`). A score older than 10 s counts as 0, because the detector only keeps 10 s of points.

## Test it by hand
```bat
python tools\make_testdata.py
python recovery_agent.py --once --force        (everything backed up)
python tools\simulate.py --rename              (damage, without the detector)
python tools\fake_status.py alert              (agent now says PAUSED)
python recovery_agent.py --once --force        (encrypted files refused)
```
Then add an alert to `events.db` (run `main.py --live` for a real one), and run `tools\restore.py`.
