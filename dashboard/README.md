# RansomSentinel Dashboard

Web dashboard for live **intrusion/ransomware detection**, **process attribution**, **clean-backup guardrails**, and **SHA-256 verified recovery**.

## What it shows

1. **Detection & Containment**
   - **60s Risk Score Timeline**: live risk score against the **60-point alert threshold** and **30-point recovery pause line**, with alert markers.
   - **Intrusion Alerts & Attribution Cards**: score, fast/slow trigger rule, signal breakdown (`canary`, `entropy_jump`, `type_mismatch`, `rate`, `slow_rule`), suspect PID/process, write-volume match %, containment status (`suspended (N ms)` / `ambiguous` / `dry-run`), and copyable `python tools\resume.py <PID>` undo command.
   - **Live File Event Stream**: latest 50 file events color-coded by risk points, with Shannon entropy bars (0–8 bits/byte).

2. **Recovery Made & Guardrails**
   - **Restore Reports (`tools/restore.py`)**: overall **Recovery Success %** (`verified / damaged`), cutoff timestamp before the alert, counts of checked/intact/damaged/restored/verified/failures/quarantined files.
   - **Per-File SHA-256 Proof Table**: expected backup SHA-256 vs pre-restore state, verification badge, and quarantined `.sim` / `.locked` evidence paths.
   - **Recovery Store & Guardrails (`recovery_agent.py`)**: `calm` vs `paused` status, protected file count, stored versions, and refused encrypted/suspicious files.

## Quick start (Ubuntu host)

### Option A — Single-command server (serves API + built React UI on port 8000)

```bash
cd dashboard
.venv/bin/uvicorn api:app --host 0.0.0.0 --port 8000
```

Open **http://127.0.0.1:8000** in your browser.
Click **Run Demo Attack + Recovery** in the top bar to watch a full simulated attack, suspension, backup refusal, and 100% SHA-256 verified restore without needing the VM running.

### Option B — Development mode (API + Vite hot reload)

Terminal 1 (FastAPI backend):
```bash
cd dashboard
.venv/bin/uvicorn api:app --host 0.0.0.0 --port 8000 --reload
```

Terminal 2 (React + Vite frontend):
```bash
cd dashboard/frontend
npm run dev
```

Open **http://127.0.0.1:5173** (proxies `/api` to `127.0.0.1:8000`).

## Connecting the Windows VM

By default (`config.py`), `main.py`, `recovery_agent.py`, and `tools/restore.py` send non-blocking JSON telemetry to `http://192.168.56.1:8000` (VirtualBox Host-only adapter) and write `status.json` for the recovery agent.

Override or disable the dashboard URL on any run:
```bat
python main.py --live --dashboard http://192.168.56.1:8000
python main.py --live --no-dashboard
```

If the dashboard is unreachable, `telemetry.py` drops messages quietly so detection and recovery never wait on the network. You can also import offline `events.db` and `restore_*.json` files via **Sync Local** (`POST /api/sync-local`).

## Verify end-to-end

```bash
dashboard/.venv/bin/python dashboard/test_dashboard.py
```
