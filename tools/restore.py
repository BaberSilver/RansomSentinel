"""
Puts back the files an attack damaged, from the backup folder, and PROVES the result.

Run it with the detector stopped (restoring rewrites the decoy files, which would raise a new alert),
as the secure backup user if the backup folder is locked to that user (the app has a button).

  python tools\restore.py                  restore everything damaged by the last alert
  python tools\restore.py --dry-run        only list what would be restored
  python tools\restore.py --before <unix time>   use backups from before this time instead

How it works:
  1. It finds the time of the newest alert. Backups made after that are never used.
  2. Every file with a good earlier backup is checked. If it is missing or its fingerprint
     (SHA-256) differs, it counts as damaged and the good copy is put back.
  3. The saved copy is checked BEFORE use. A corrupted backup is reported, never restored.
  4. Every restored file is checked again afterwards and compared with the saved fingerprint.
  5. Scrambled leftovers like x.txt.sim are moved to a quarantine folder as evidence, not deleted.
  6. The report shows what was restored and verified. Success = verified files / damaged files.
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


def quarantine_leftovers(rel, run_dir):
    """x.txt was restored, so move x.txt.sim / x.txt.locked (the scrambled copy) out of the way."""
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
    ap.add_argument("--before", type=float, help="use backups made before this time (default: the last alert)")
    args = ap.parse_args()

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
            if R.sha256_file(source) != version["sha256"]:         # is the backup copy itself still intact?
                entry["error"] = "backup copy is corrupted (hash mismatch) - not restored"
                print(f"  FAILED  {rel}: {entry['error']}")
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            hidden = dest.name in C.CANARY_NAMES
            if hidden and dest.exists():
                R.set_hidden(dest, False)                          # Windows will not overwrite a hidden file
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

    # files that have no good earlier backup (these cannot be restored)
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
        for folder in (R.STORE_DIR / "reports", C.DATA_DIR):       # the second copy is for the app and the report
            try:
                folder.mkdir(parents=True, exist_ok=True)
                (folder / f"restore_{run_id}.json").write_text(text)
                print(f"report saved: {folder / f'restore_{run_id}.json'}")
            except OSError as e:
                print(f"(could not save a report in {folder}: {e.__class__.__name__})")
    manifest.close()
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
