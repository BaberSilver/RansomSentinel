"""
Unfreeze a program that RansomSentinel froze by mistake (and its helper programs).
  python tools\resume.py 4592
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
