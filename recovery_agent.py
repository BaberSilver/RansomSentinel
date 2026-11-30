"""
The backup agent. It keeps a good copy of every protected file in the backup folder.

Best run as the secure backup user (the app has a button for that), since only that user can open the folder:
  python recovery_agent.py              run until Ctrl+C
  python recovery_agent.py --once       one round of backups, then stop
  python recovery_agent.py --force      back up even when not calm (testing only)

Rules that keep the backups clean, so an attack can never overwrite the good copies:
  1. Back up ONLY while things are calm: no alert in the last 30 seconds and a low risk score.
  2. Never back up a file that suddenly looks scrambled.
  3. Never back up files with ransomware-style endings (.sim, .locked, ...).
  4. Every version is saved under its own fingerprint, so an old version is never overwritten.
     The last 3 versions of each file are kept, and deleted files stay in the backup.
"""
import argparse
import hashlib
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import config as C
import recovery_common as R
from signals import file_entropy


class Agent:
    def __init__(self, store_dir, force=False):
        self.manifest = R.Manifest(store_dir)
        self.store = Path(store_dir)
        self.force = force
        self.skipped = {}            # files we refused, so we only say so once
        self.paused_reason = None

    def log(self, msg):
        print(f"{R.clock(time.time())} {msg}", flush=True)

    # ------------------------------------------------------------ one round of backups
    def backup_pass(self):
        """Go through the protected folder and back up new and changed files.
        Returns how many were backed up, unchanged, and refused."""
        backed = unchanged = refused = 0
        now = time.time()
        for dirpath, _, files in os.walk(C.WATCH_DIR):
            for name in files:
                path = Path(dirpath, name)
                rel = str(path.relative_to(C.WATCH_DIR))
                try:
                    st = path.stat()
                except OSError:
                    continue
                latest = self.manifest.latest(rel)
                if latest is not None and latest["size"] == st.st_size and latest["mtime_ns"] == st.st_mtime_ns:
                    unchanged += 1
                    continue
                if now - st.st_mtime < R.SETTLE_SECONDS:
                    continue                                     # may still be being written: next round
                key = (st.st_size, st.st_mtime_ns)
                if self.skipped.get(rel) == key:
                    refused += 1
                    continue

                if path.suffix.lower() in R.SUSPICIOUS_EXT:
                    self.refuse(rel, key, "ransomware-style extension")
                    refused += 1
                    continue
                entropy = file_entropy(path, C.ENTROPY_SAMPLE_BYTES)
                if entropy is None:
                    continue                                     # locked or gone: next round
                prior = latest["entropy"] if latest is not None else None
                if entropy >= C.HIGH_ENTROPY and prior is not None and entropy - prior >= C.ENTROPY_JUMP:
                    self.refuse(rel, key, f"looks encrypted (entropy {prior:.2f} -> {entropy:.2f})")
                    refused += 1
                    continue

                result = self.copy_in(path, rel, st, entropy, latest)
                backed += result == "new"
                unchanged += result == "same"
        return backed, unchanged, refused

    def refuse(self, rel, key, why):
        self.skipped[rel] = key
        self.log(f"NOT backed up: {rel} - {why}")

    def copy_in(self, path, rel, st, entropy, latest):
        """Copy the file into the backup folder, fingerprinting it on the way. Returns 'new', 'same' or None."""
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=self.store / "objects", prefix="incoming_")
            h = hashlib.sha256()
            with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
                while True:
                    block = src.read(1024 * 1024)
                    if not block:
                        break
                    h.update(block)
                    out.write(block)
            after = path.stat()
        except OSError:
            self.drop(tmp)
            return None
        if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
            self.drop(tmp)                                       # it changed while we copied: next round
            return None
        sha = h.hexdigest()
        if latest is not None and latest["sha256"] == sha:       # same content, only the date changed
            self.drop(tmp)
            self.manifest.touch(latest["id"], st.st_size, st.st_mtime_ns)
            return "same"
        dest = R.object_path(self.store, sha)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            self.drop(tmp)                                       # this exact content is already saved
        else:
            shutil.move(tmp, dest)
        self.manifest.add(rel, sha, st.st_size, st.st_mtime_ns, entropy, time.time())
        self.log(f"backed up {rel}  ({st.st_size // 1024} KB, sha256 {sha[:12]}..., H={entropy:.2f})")
        return "new"

    @staticmethod
    def drop(tmp):
        try:
            if tmp:
                os.unlink(tmp)
        except OSError:
            pass

    # ------------------------------------------------------------ main loop
    def step(self):
        calm, why = (True, "forced") if self.force else R.is_calm()
        now = time.time()
        if not calm:
            if self.paused_reason is None:
                self.log(f"PAUSED - not calm ({why}). No backups until things settle.")
            self.paused_reason = why
            return
        resumed = self.paused_reason is not None
        if resumed:
            self.log(f"RESUMED - calm again ({why}).")
            self.paused_reason = None
        backed, unchanged, refused = self.backup_pass()
        if backed or refused:
            self.log(f"pass done: {backed} backed up, {unchanged} unchanged, {refused} refused")

    def run(self, once=False):
        who = os.environ.get("USERNAME", "?")
        self.log(f"Recovery agent as '{who}'. Protecting {C.WATCH_DIR} -> store {self.store}")
        if self.force:
            self.log("FORCE mode: calm check is OFF (testing only)")
        try:
            while True:
                self.step()
                if once:
                    break
                time.sleep(R.AGENT_POLL)
        except KeyboardInterrupt:
            pass
        finally:
            n = self.manifest.conn.execute("SELECT COUNT(DISTINCT relpath) FROM versions").fetchone()[0]
            v = self.manifest.conn.execute("SELECT COUNT(*) FROM versions").fetchone()[0]
            self.manifest.close()
            self.log(f"Stopped. Store holds {v} versions of {n} files.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="one backup pass, then stop")
    ap.add_argument("--force", action="store_true", help="ignore the calm check (testing only)")
    args = ap.parse_args()
    try:
        agent = Agent(R.STORE_DIR, force=args.force)
    except OSError as e:
        sys.exit(f"Cannot open the recovery store {R.STORE_DIR}: {e}\n"
                 "Run this as the secure backup user.")
    agent.run(once=args.once)
