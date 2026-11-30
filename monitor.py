"""
Watches the protected folder. It re-checks the whole folder every POLL_INTERVAL seconds,
because the built-in "instant" watching was 10-22 seconds late and missed events on our VM.
It only reports what changed; main.py does the thinking.
"""
import queue
import time
from dataclasses import dataclass

from watchdog.events import FileSystemEventHandler
from watchdog.observers.polling import PollingObserver


@dataclass
class FileEvent:
    ts: float          # when we noticed it
    action: str        # created / modified / deleted / moved
    path: str
    dest: str = ""     # new name, only for moved


class _Handler(FileSystemEventHandler):
    def __init__(self, out_queue):
        self.out = out_queue

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in ("created", "modified", "deleted", "moved"):
            return
        self.out.put(FileEvent(time.time(), event.event_type, event.src_path,
                               getattr(event, "dest_path", "") or ""))


def start_monitor(watch_dir, poll_interval):
    """Start watching. Returns the watcher and the queue the events arrive in."""
    events = queue.Queue()
    observer = PollingObserver(timeout=poll_interval)
    observer.schedule(_Handler(events), str(watch_dir), recursive=True)
    observer.start()
    return observer, events
