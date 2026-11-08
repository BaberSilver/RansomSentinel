"""
Change detection. A watchdog PollingObserver re-scans WATCH_DIR every POLL_INTERVAL
seconds (native mode was 10-22 s late and dropped events on our VM).
The handler does no work itself: it just puts a FileEvent on a queue for main.py.
"""
import queue
import time
from dataclasses import dataclass

from watchdog.events import FileSystemEventHandler
from watchdog.observers.polling import PollingObserver


@dataclass
class FileEvent:
    ts: float          # when we received it
    action: str        # created / modified / deleted / moved
    path: str
    dest: str = ""     # only for moved


class _Handler(FileSystemEventHandler):
    def __init__(self, out_queue):
        self.out = out_queue

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in ("created", "modified", "deleted", "moved"):
            return
        self.out.put(FileEvent(time.time(), event.event_type, event.src_path,
                               getattr(event, "dest_path", "") or ""))


def start_monitor(watch_dir, poll_interval):
    """Start watching; returns (observer, queue_of_FileEvents)."""
    events = queue.Queue()
    observer = PollingObserver(timeout=poll_interval)
    observer.schedule(_Handler(events), str(watch_dir), recursive=True)
    observer.start()
    return observer, events
