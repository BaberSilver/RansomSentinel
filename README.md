# RansomSentinel

A behaviour-based ransomware early-warning tool for Windows. It watches a protected folder, notices when files start getting scrambled, finds the program doing it, freezes that program, and restores the damaged files from protected backups, with proof.

Antivirus looks for known malware. RansomSentinel looks at **behaviour**: ransomware rewrites many files quickly, and the new content looks random.

CS3002 Information Security term project, FAST Lahore (Ahmed Nasir, Abdur Rehman, Baber Ali).
Everything is tested inside a Windows VM, on dummy files, with a harmless attack imitator. No real ransomware is used.

## Quick start

You need Windows (the test VM) and Administrator rights.

1. Double-click **`dist\RansomSentinel\RansomSentinel.exe`** and accept the Administrator prompt.
   Or, from the code: install Python 3.12, run `pip install -r requirements.txt` once, then double-click **`RansomSentinel.bat`**.
2. A black window stays open (that is the app) and your browser opens **http://127.0.0.1:8800**.
3. On the **Home** tab press **Start protection**, then **Simulate attack**, then **Restore my files**.

To stop the app, close the black window. Take a VM snapshot before testing.

> The exe is built for 64-bit Windows. On a 32-bit VM, use the `.bat`, or build the exe inside the VM:
> `pip install pyinstaller psutil watchdog`, then `python console\build_exe.py`.

## What is in the app

| Tab | What it does |
| --- | --- |
| **Home** | Status line, three big buttons (protect, attack, restore), and the key numbers |
| **Walkthrough** | One button per file in the order they are used, plus **Run everything** |
| **Live** | Large view of what each program prints, the latest file changes and alerts |
| **Setup** | Settings, a creator for the secure backup user and folder, extra tools |

## How it works

1. **Watch:** the protected folder is checked every 0.5 s.
2. **Score:** four warning signs add points: a hidden decoy file touched, an existing file turning random-looking, a file no longer matching its type, and many files changing at once.
3. **Alert:** 60 points within 10 seconds, or 8 scrambled files within a minute.
4. **Find the culprit:** the program whose writing best matches the size of the damaged files. Only a clear winner is frozen.
5. **Recover:** backups were made only while things were calm and sit in a folder only a secure user can open. Restore puts files back and checks each one with its SHA-256 fingerprint.

## Project layout

| Path | What it is |
| --- | --- |
| `console/` | The app: `server.py` (local web server), `index.html` (the page), `build_exe.py` |
| `main.py` + `monitor.py`, `signals.py`, `scoring.py`, `attribution.py`, `store.py` | The detector |
| `recovery_agent.py`, `recovery_common.py`, `tools/restore.py` | Backups and restore |
| `tools/` | `make_testdata`, `simulate` (the harmless attack imitator), `benign`, `run_all`, `results`, `resume` |
| `config.py` | Every setting in one place |
| `RansomSentinel — Team Handbook.md` | The full guide: what is what, how to run it, the demo script, test results, design decisions, limits, likely questions |

## Safety

- Run attacks only in the test VM. The imitator only touches files that start with a "DUMMY FILE" marker, inside the protected folder, and has no key, network or spreading code.
- The page listens only on your own machine (`127.0.0.1`) and only accepts commands from itself.

For everything else, read the handbook.
