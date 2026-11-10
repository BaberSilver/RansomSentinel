"""
NORMAL user activity, to measure FALSE POSITIVES. Any alert while this runs is a false alarm.
Everything happens inside C:\\TestData (its own 'benign_work' folder + appending a line to some dummy docs).

  1. edit and save 10 documents (append a line)
  2. save 10 photos (JPEG header + random-looking data, like real photos)
  3. zip 20 documents into an archive
  4. unzip that archive (20 new files at once)
  5. save a .docx 5 times (docx files are zip = high entropy before AND after)
  6. rename 5 files .txt -> .bak
  7. copy 30 documents into a backup folder (bulk copy), then delete the backup

Writes C:\\RansomSentinel\\benign_<time>.csv so tools\\results.py can count false alarms.
"""
import csv
import os
import shutil
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config as C  # noqa: E402


def main():
    sys.stdout.reconfigure(line_buffering=True)   # keep the log even if the process is killed
    tag = sys.argv[sys.argv.index("--tag") + 1] if "--tag" in sys.argv else "benign"
    work = C.WATCH_DIR / "benign_work"
    if work.exists():
        shutil.rmtree(work)
    (work / "photos").mkdir(parents=True)
    docs = sorted((C.WATCH_DIR / "docs").glob("document_*.txt"))
    if len(docs) < 30:
        sys.exit("Need the dummy docs - run tools\\make_testdata.py first.")

    C.DATA_DIR.mkdir(parents=True, exist_ok=True)
    log_path = C.DATA_DIR / f"benign_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    print(f"Benign activity PID {os.getpid()}  log: {log_path}")
    with open(log_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts", "file", "result", "pid", "scenario"])

        def step(name, action):
            ts = time.time()
            action()
            w.writerow([f"{ts:.3f}", name, "benign", os.getpid(), tag])
            f.flush()
            print(time.strftime("%H:%M:%S"), name)
            time.sleep(1.5)

        def edit_docs():
            for p in docs[:10]:
                with open(p, "ab") as fh:
                    fh.write(b"\r\nEdited by the user: meeting moved to Friday.\r\n")

        def photos():
            for i in range(10):
                (work / "photos" / f"IMG_{i:04d}.jpg").write_bytes(b"\xff\xd8\xff\xe0" + os.urandom(300_000))

        def zip_docs():
            with zipfile.ZipFile(work / "archive.zip", "w", zipfile.ZIP_DEFLATED) as z:
                for p in docs[10:30]:
                    z.write(p, p.name)

        def unzip():
            with zipfile.ZipFile(work / "archive.zip") as z:
                z.extractall(work / "unzipped")

        def save_docx():
            for i in range(5):
                with zipfile.ZipFile(work / "report.docx", "w", zipfile.ZIP_DEFLATED) as z:
                    z.writestr("word/document.xml", docs[i].read_bytes() * (i + 1))
                time.sleep(1)

        def rename_bak():
            for p in sorted((work / "unzipped").glob("*.txt"))[:5]:
                p.rename(p.with_suffix(".bak"))

        def bulk_copy():
            (work / "backup").mkdir()
            for p in docs[:30]:
                shutil.copy2(p, work / "backup" / p.name)

        def delete_backup():
            shutil.rmtree(work / "backup")

        for name, action in [("edit 10 documents", edit_docs), ("save 10 photos", photos),
                             ("zip 20 documents", zip_docs), ("unzip archive", unzip),
                             ("save a .docx 5 times", save_docx), ("rename 5 files to .bak", rename_bak),
                             ("copy 30 documents", bulk_copy), ("delete the backup copy", delete_backup)]:
            step(name, action)
    shutil.rmtree(work, ignore_errors=True)        # tidy up so later tests don't see these files
    print("Done.")


if __name__ == "__main__":
    main()
