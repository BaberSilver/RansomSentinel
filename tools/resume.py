"""
Resume a process that RansomSentinel suspended (false positive), with its children.
  python tools\\resume.py 4592
"""
import sys

import psutil

if len(sys.argv) != 2:
    sys.exit("usage: python tools\\resume.py <PID>")
p = psutil.Process(int(sys.argv[1]))
for child in p.children(recursive=True):
    child.resume()
p.resume()
print(f"Resumed {p.name()}({p.pid})")
