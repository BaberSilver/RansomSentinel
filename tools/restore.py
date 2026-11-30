"""
Restore the files an attack damaged, from the recovery store, and PROVE the result.

Run it as the sentinel-svc account, with the detector stopped (restoring rewrites the canaries, which
would trigger a new alert):
  runas /user:sentinel-svc "cmd /k cd /d C:\\RansomSentinel && venv\\Scripts\\python.exe tools\\restore.py"

  python tools\\restore.py                 restore everything damaged by the last alert
  python tools\\restore.py --dry-run       only list what would be restored
  python tools\\restore.py --before <unix time>   use backups from before this time instead of the last alert

How it works:
  1. cutoff = time of the newest alert in events.db (versions backed up after it are never used)
  2. for every file that has a good version from before the cutoff:
       missing, or its SHA-256 differs from that version  ->  damaged  ->  copy the version back
  3. a stored copy is re-hashed BEFORE it is used (a corrupted backup is reported, never restored)
  4. every restored file is hashed again and compared with the manifest  ->  "verified"
  5. leftovers like x.txt.sim are moved to quarantine\\ (evidence), not deleted
  6. report: files restored, files verified, failures. Recovery success = verified / damaged.
"""
import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config as C  # noqa: E402
import recovery_common as R  # noqa: E402
from telemetry import post_once  # noqa: E402


def quarantine_leftovers(rel, run_dir):
    """x.txt was restored: move x.txt.sim / x.txt.locked ... (the encrypted copy) out of the way."""
    moved = []
    original = C.WATCH_DIR / rel
    for ext in sorted(R.SUSPICIOUS_EXT):
        leftover = original.with_name(original.name + ext)
        if leftover.exists():
            dest = run_dir / (rel + ext)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(leftover), str(dest))
            moved.append(rel + ext)
    return moved


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="only show what would be restored")
    ap.add_argument("--before", type=float, help="use backups made before this unix time (default: last alert)")
    ap.add_argument("--dashboard", help="dashboard API base URL (overrides RS_DASHBOARD_URL)")
    ap.add_argument("--no-dashboard", action="store_true", help="disable dashboard telemetry")
    args = ap.parse_args()
    if args.no_dashboard:
        C.DASHBOARD_URL = ""
    elif args.dashboard:
        C.DASHBOARD_URL = args.dashboard.strip()

    cutoff = args.before or R.last_alert_ts()
    if cutoff is None:
        sys.exit(f"No alert found in {C.DB_PATH} - nothing to restore. (Use --before <unix time> to force.)")
    try:
        manifest = R.Manifest(R.STORE_DIR)
    except OSError as e:
        sys.exit(f"Cannot open the recovery store {R.STORE_DIR}: {e}\nRun this as the sentinel-svc account.")

    run_id = time.strftime("%Y%m%d_%H%M%S")
    run_dir = R.STORE_DIR / "quarantine" / run_id
    print(f"Restore {'(DRY RUN) ' if args.dry_run else ''}using backups from before {R.clock(cutoff)} "
          f"(last alert)")

    files, ok_already = [], 0
    for rel in manifest.paths_before(cutoff):
        version = manifest.version_before(rel, cutoff)
        dest = C.WATCH_DIR / rel
        current = R.sha256_file(dest) if dest.exists() else None
        if current == version["sha256"]:
            ok_already += 1
            continue
        entry = {"file": rel, "problem": "missing" if current is None else "modified",
                 "sha256_expected": version["sha256"], "sha256_found_before": current,
                 "restored": False, "verified": False, "error": "", "quarantined": []}
        files.append(entry)
        if args.dry_run:
            print(f"  would restore {rel} ({entry['problem']})")
            continue

        source = R.object_path(R.STORE_DIR, version["sha256"])
        try:
            if R.sha256_file(source) != version["sha256"]:         # integrity check of the BACKUP itself
                entry["error"] = "backup copy is corrupted (hash mismatch) - not restored"
                print(f"  FAILED  {rel}: {entry['error']}")
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            hidden = dest.name in C.CANARY_NAMES
            if hidden and dest.exists():
                R.set_hidden(dest, False)                          # a hidden file cannot be overwritten
            shutil.copyfile(source, dest)
            entry["restored"] = True
            if hidden:
                R.set_hidden(dest, True)
            entry["verified"] = R.sha256_file(dest) == version["sha256"]
            if not entry["verified"]:
                entry["error"] = "hash after restore does not match the manifest"
            entry["quarantined"] = quarantine_leftovers(rel, run_dir)
        except OSError as e:
            entry["error"] = f"{e.__class__.__name__}: {e}"
        mark = "restored+verified" if entry["verified"] else "FAILED"
        print(f"  {mark:<17} {rel} ({entry['problem']})" + (f" - {entry['error']}" if entry["error"] else ""))

    # files in the folder that have no good backup from before the cutoff (cannot be restored)
    known = set(manifest.paths_before(cutoff))
    unprotected = []
    for dirpath, _, names in os.walk(C.WATCH_DIR):
        for name in names:
            rel = str(Path(dirpath, name).relative_to(C.WATCH_DIR))
            if rel not in known and Path(name).suffix.lower() not in R.SUSPICIOUS_EXT \
                    and "benign_work" not in Path(rel).parts:
                unprotected.append(rel)

    damaged = len(files)
    restored = sum(f["restored"] for f in files)
    verified = sum(f["verified"] for f in files)
    quarantined = [q for f in files for q in f["quarantined"]]
    failures = [f for f in files if not f["verified"]] if not args.dry_run else []
    success = 100.0 * verified / damaged if damaged else 100.0
    report = {"time": time.time(), "cutoff": cutoff, "dry_run": args.dry_run, "files_checked": ok_already + damaged,
              "already_ok": ok_already, "damaged": damaged, "restored": restored, "verified": verified,
              "recovery_success_pct": round(success, 1), "quarantined": quarantined,
              "no_backup_files": unprotected, "failures": failures, "files": files}

    print(f"\n=========== RESTORE REPORT ===========")
    print(f"files checked:        {report['files_checked']}  ({ok_already} already identical to their backup)")
    print(f"damaged (missing/changed): {damaged}")
    if not args.dry_run:
        print(f"restored:             {restored}")
        print(f"verified (SHA-256):   {verified}")
        print(f"failures:             {len(failures)}")
        print(f"recovery success:     {success:.1f}%   (verified / damaged)")
        print(f"quarantined leftovers: {len(quarantined)}")
    if unprotected:
        print(f"no backup before the alert (cannot restore): {len(unprotected)} file(s)")

    if not args.dry_run:
        text = json.dumps(report, indent=2)
        for folder in (R.STORE_DIR / "reports", C.DATA_DIR):       # the 2nd copy is for results.py / the report
            try:
                folder.mkdir(parents=True, exist_ok=True)
                (folder / f"restore_{run_id}.json").write_text(text)
                print(f"report saved: {folder / f'restore_{run_id}.json'}")
            except OSError as e:
                print(f"(could not save a report in {folder}: {e.__class__.__name__})")
        if post_once(C.DASHBOARD_URL, "/api/recovery", report):
            print(f"report sent to dashboard ({C.DASHBOARD_URL})")
    manifest.close()
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
