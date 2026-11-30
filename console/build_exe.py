"""
Builds the one-folder app: dist\\RansomSentinel\\RansomSentinel.exe

Run it once on the machine that will use the exe (a 64-bit build will not run on 32-bit Windows,
so build inside the VM if the VM is 32-bit):
    pip install pyinstaller psutil watchdog
    python console\\build_exe.py

Give people the whole dist\\RansomSentinel folder. Double-click RansomSentinel.exe, accept the
Administrator prompt, and the page opens by itself.
"""
import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = sorted(ROOT.glob("*.py")) + sorted((ROOT / "tools").glob("*.py"))


def needed_modules():
    """Every module the scripts import. They are loaded as plain files at run time, so the
    packager cannot see these imports on its own."""
    ours = {p.stem for p in SCRIPTS}
    found = set()
    for path in SCRIPTS + [ROOT / "console" / "server.py"]:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                found.add(node.module)
    return sorted(n for n in found if n.split(".")[0] not in ours)


def main():
    test_build = "--no-admin" in sys.argv          # only for trying the exe without the Administrator prompt
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--console",
           *([] if test_build else ["--uac-admin"]), "--name", "RansomSentinel", "--paths", str(ROOT),
           "--collect-submodules", "watchdog",
           "--add-data", f"{ROOT / 'console' / 'index.html'};console"]
    for script in SCRIPTS:
        cmd += ["--add-data", f"{script};{'tools' if script.parent.name == 'tools' else '.'}"]
    for name in needed_modules():
        cmd += ["--hidden-import", name]
    cmd.append(str(ROOT / "console" / "server.py"))
    print("Building, this takes a minute or two...")
    code = subprocess.call(cmd, cwd=ROOT)
    if code == 0:
        print(f"\nDone: {ROOT / 'dist' / 'RansomSentinel' / 'RansomSentinel.exe'}")
    sys.exit(code)


if __name__ == "__main__":
    main()
