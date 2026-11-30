"""
End-to-end verification of RansomSentinel hooks + Dashboard API + Recovery integration.

Run with:
  dashboard/.venv/bin/python dashboard/test_dashboard.py
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def req_json(url: str, method: str = "GET", payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=3) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def wait_ready(base_url: str, timeout: float = 8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            code, _ = req_json(f"{base_url}/api/stats")
            if code == 200:
                return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError("Dashboard API did not become ready in time")


def main():
    tmp = Path(tempfile.mkdtemp(prefix="rs_dash_test_"))
    watch_dir = tmp / "TestData"
    data_dir = tmp / "RansomSentinel"
    store_dir = tmp / "RecoveryStore"
    dash_db = tmp / "dashboard.db"

    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    # Ensure subprocesses can import from ROOT (recovery_agent, main, telemetry, etc.)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + existing_pp if existing_pp else "")
    env.update({
        "RS_WATCH_DIR": str(watch_dir),
        "RS_DATA_DIR": str(data_dir),
        "RS_STORE_DIR": str(store_dir),
        "RS_DASHBOARD_DB": str(dash_db),
        "RS_DASHBOARD_URL": base_url,
    })

    py = sys.executable
    api_proc = subprocess.Popen(
        [py, "-m", "uvicorn", "api:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT / "dashboard"),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_ready(base_url)
        print("1. API server started:", base_url)

        # 1. Create test data (wait > SETTLE_SECONDS=1.0 so recovery_agent --once backs them up)
        subprocess.run([py, "tools/make_testdata.py", "--count", "8"], cwd=ROOT, env=env, check=True)
        time.sleep(1.2)

        # 2. Run recovery_agent --once --force to back up baseline
        subprocess.run(
            [py, "recovery_agent.py", "--once", "--force", "--dashboard", base_url],
            cwd=ROOT,
            env=env,
            check=True,
        )
        time.sleep(0.4)
        _, backups = req_json(f"{base_url}/api/backups")
        assert backups["agent"]["files_protected"] == 10, f"Expected 10 protected files, got {backups}"
        print("2. Baseline backup verified via API:", backups["agent"]["files_protected"], "files protected")

        # 3. Verify telemetry.write_status + offline non-blocking DashboardSender
        from telemetry import DashboardSender, write_status
        write_status(data_dir / "status.json", 42, None)
        st_json = json.loads((data_dir / "status.json").read_text())
        assert st_json["score"] == 42

        dead_sender = DashboardSender("http://127.0.0.1:1", timeout=0.1, retry_backoff=5.0)
        t0 = time.perf_counter()
        for i in range(20):
            dead_sender.send("/api/event", {"ts": time.time(), "action": "modified", "path": f"f{i}"})
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"Sender blocked: {elapsed}s"
        dead_sender.close(wait=0.2)
        print("3. Non-blocking telemetry verified (offline enqueue took", round(elapsed * 1000, 2), "ms)")

        # 4. Exercise Detector + simulate.py + telemetry -> live events + alert -> restore
        # Stub watchdog only if not installed in this Linux venv (monitor.py imports watchdog)
        try:
            import watchdog  # noqa: F401
            import psutil  # noqa: F401
            has_det_deps = True
        except ImportError:
            has_det_deps = False

        if has_det_deps:
            det_proc = subprocess.Popen(
                [py, "-u", "main.py", "--dry", "--run-for", "6", "--dashboard", base_url],
                cwd=ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            time.sleep(2.5)
            subprocess.run(
                [py, "tools/simulate.py", "--rename", "--limit", "4", "--delay", "0.15"],
                cwd=ROOT,
                env=env,
                check=True,
            )
            det_proc.wait(timeout=15)
        else:
            # Test main.Detector directly with lightweight stubs for monitor/psutil
            import importlib
            import types
            from types import SimpleNamespace

            if "psutil" not in sys.modules:
                ps_stub = types.ModuleType("psutil")
                ps_stub.Error = Exception
                ps_stub.NoSuchProcess = Exception
                ps_stub.process_iter = lambda attrs=None: []
                ps_stub.pids = lambda: []
                sys.modules["psutil"] = ps_stub
            if "monitor" not in sys.modules:
                mon_stub = types.ModuleType("monitor")
                mon_stub.start_monitor = lambda *a, **kw: (None, None)
                sys.modules["monitor"] = mon_stub

            os.environ["RS_WATCH_DIR"] = str(watch_dir)
            os.environ["RS_DATA_DIR"] = str(data_dir)
            os.environ["RS_DASHBOARD_URL"] = base_url
            import config as C
            importlib.reload(C)
            import main as det_main
            importlib.reload(det_main)

            det = det_main.Detector()
            n_base = det.baseline.scan(watch_dir, C.ENTROPY_SAMPLE_BYTES)
            det.sender.send("/api/status", {
                "ts": time.time(), "component": "detector", "state": "watching",
                "files_watched": n_base, "watch_dir": str(watch_dir),
                "poll_interval": C.POLL_INTERVAL, "alert_threshold": C.ALERT_THRESHOLD, "dry_run": True,
            })
            subprocess.run(
                [py, "tools/simulate.py", "--rename", "--limit", "4", "--delay", "0.05"],
                cwd=ROOT,
                env=env,
                check=True,
            )
            sim_targets = [
                ("!0000_accounts_backup.txt", "!0000_accounts_backup.txt.sim"),
                ("!0000_passwords_old.txt", "!0000_passwords_old.txt.sim"),
                ("docs/document_000.txt", "docs/document_000.txt.sim"),
                ("docs/document_001.txt", "docs/document_001.txt.sim"),
            ]
            for orig_rel, sim_rel in sim_targets:
                det.handle(SimpleNamespace(
                    ts=time.time(),
                    action="moved",
                    path=str(watch_dir / orig_rel),
                    dest=str(watch_dir / sim_rel),
                ))
            if det.pending:
                det.try_attribute(det.pending["ts"] + C.ATTRIB_RETRY + 0.1)
            det.sender.close(wait=1.5)
            det.store.close()
        time.sleep(0.5)

        _, stats = req_json(f"{base_url}/api/stats")
        _, alerts = req_json(f"{base_url}/api/alerts")
        _, events = req_json(f"{base_url}/api/events")
        _, history = req_json(f"{base_url}/api/score-history?window=60")
        assert stats["total_events"] > 0, "Expected events in dashboard"
        assert len(alerts["alerts"]) >= 1, f"Expected at least 1 alert, got {alerts}"
        assert len(history["points"]) > 0, "Expected score history points"
        print("4. Live detector telemetry verified:", stats["total_events"], "events,", len(alerts["alerts"]), "alert(s)")

        # 5. Run tools/restore.py and verify recovery report arrives at /api/recoveries
        subprocess.run(
            [py, "tools/restore.py", "--dashboard", base_url],
            cwd=ROOT,
            env=env,
            check=True,
        )
        _, recs = req_json(f"{base_url}/api/recoveries")
        assert len(recs["recoveries"]) == 1, f"Expected 1 recovery report, got {recs}"
        rep = recs["recoveries"][0]
        assert rep["damaged"] == 4 and rep["verified"] == 4 and rep["recovery_success_pct"] == 100.0, rep
        assert len(rep["quarantined"]) == 4, rep
        print("5. Recovery verification report confirmed via API:", f"{rep['verified']}/{rep['damaged']} ({rep['recovery_success_pct']}%)")

        # 6. Test built-in demo pipeline & sync-local
        _, demo_res = req_json(f"{base_url}/api/demo/run", method="POST")
        assert demo_res["ok"]
        for _ in range(40):
            _, ds = req_json(f"{base_url}/api/demo/status")
            if not ds["running"] and ds["phase"] == "complete":
                break
            time.sleep(0.25)
        assert ds["phase"] == "complete", f"Demo did not finish: {ds}"
        _, demo_stats = req_json(f"{base_url}/api/stats")
        assert demo_stats["total_alerts"] >= 1 and demo_stats["total_verified"] == 4
        print("6. Built-in demo pipeline verified:", ds["message"])

        # 7. Verify built React SPA is served at /
        with urllib.request.urlopen(f"{base_url}/", timeout=3) as resp:
            html = resp.read().decode("utf-8")
            assert resp.status == 200 and "RansomSentinel" in html, "Built SPA not served at /"
        print("7. Built React SPA verified at /")

        # 8. Command queue — enqueue, heartbeat, pick up, mark done
        _, post_res = req_json(f"{base_url}/api/commands", method="POST",
                               payload={"action": "restore", "params": None})
        assert post_res.get("command", {}).get("id"), f"Expected command id, got {post_res}"
        cmd_id = post_res["command"]["id"]

        # Simulate vm_guard heartbeat + poll
        _, next_res = req_json(f"{base_url}/api/commands/next?guard=true&host=test-host")
        assert next_res.get("command"), f"Expected pending command, got {next_res}"
        assert next_res["command"]["action"] == "restore"
        assert next_res["command"]["status"] == "running"

        # Mark done
        _, done_res = req_json(f"{base_url}/api/commands/{cmd_id}/result", method="POST",
                               payload={"status": "done", "message": "4/4 restored OK"})
        assert done_res.get("ok"), f"Expected ok, got {done_res}"

        # Verify in list
        _, cmds = req_json(f"{base_url}/api/commands?limit=5")
        assert any(c["id"] == cmd_id and c["status"] == "done" for c in cmds["commands"]), cmds

        # Verify vm_guard shows in stats
        _, stats_after = req_json(f"{base_url}/api/stats")
        assert stats_after.get("vm_guard") is not None, f"vm_guard missing in stats: {stats_after}"
        print("8. Command queue + vm_guard heartbeat verified")

        print("\nALL DASHBOARD E2E TESTS PASSED!")
    finally:
        api_proc.terminate()
        api_proc.wait(timeout=5)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
