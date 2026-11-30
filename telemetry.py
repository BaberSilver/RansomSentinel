"""
telemetry.py — Non-blocking dashboard telemetry for RansomSentinel
===================================================================
Stdlib-only (no extra pip install needed in Windows venv).

Usage
-----
  from telemetry import DashboardSender, write_status, post_once

  sender = DashboardSender("http://10.0.2.2:8000")
  sender.send("/api/event", {"ts": time.time(), "action": "modified", "path": "..."})
  sender.close()

  write_status(Path("status.json"), score=42, last_alert=None)

  post_once("http://10.0.2.2:8000/api/recovery", payload)
"""

import json
import queue
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# DashboardSender — background thread, never blocks the caller
# ---------------------------------------------------------------------------

class DashboardSender:
    """
    Thread-safe, non-blocking HTTP poster.

    send() enqueues a payload immediately (< 1 µs) and returns.
    A background daemon thread drains the queue and POSTs to the API.
    If the API is unreachable, messages are dropped after one retry
    so the detector/recovery agent is never stalled.
    """

    def __init__(
        self,
        base_url: str,
        timeout: float = 2.0,
        retry_backoff: float = 5.0,
        maxsize: int = 256,
    ):
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._retry_backoff = retry_backoff
        self._q: queue.Queue[tuple[str, dict] | None] = queue.Queue(maxsize=maxsize)
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    # ------------------------------------------------------------------
    def send(self, path: str, payload: dict[str, Any]) -> None:
        """Enqueue a payload for async delivery.  Returns immediately."""
        if not self._base:
            return
        try:
            self._q.put_nowait((path, payload))
        except queue.Full:
            pass  # drop silently — never block the detector

    def close(self, wait: float = 2.0) -> None:
        """Signal the worker to stop and optionally wait for it to drain."""
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(timeout=wait)

    # ------------------------------------------------------------------
    def _worker(self) -> None:
        last_error_time = 0.0
        while True:
            item = self._q.get()
            if item is None:
                break
            path, payload = item
            if not self._base:
                continue
            # Back-off: skip posting if we failed recently
            if time.time() - last_error_time < self._retry_backoff:
                continue
            try:
                self._post(path, payload)
            except Exception:
                last_error_time = time.time()

    def _post(self, path: str, payload: dict[str, Any]) -> None:
        url = self._base + path
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout):
            pass


# ---------------------------------------------------------------------------
# write_status — write a small JSON state file (read by recovery_agent)
# ---------------------------------------------------------------------------

def write_status(
    path: Path,
    score: float,
    last_alert: dict | None,
) -> None:
    """
    Atomically write a JSON status file for inter-process signalling.
    recovery_agent.py reads this to decide if it's safe to continue.

    Example content:
      {"ts": 1700000000.0, "score": 72, "last_alert": {"pid": 1234, ...}}
    """
    payload = {
        "ts": time.time(),
        "score": score,
        "last_alert": last_alert,
    }
    tmp = path.with_suffix(".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass  # never crash the detector over a status file


# ---------------------------------------------------------------------------
# post_once — fire-and-forget single blocking POST (for tools/restore.py etc.)
# ---------------------------------------------------------------------------

def post_once(
    base_url: str,
    path_or_payload: str | dict[str, Any],
    payload_or_timeout: dict[str, Any] | float | None = None,
    timeout: float = 5.0,
) -> bool:
    """
    Blocking single POST.  Returns True on HTTP 2xx, False otherwise.
    Used by tools/restore.py to send the recovery report at the end.

    Two call signatures are accepted:
      post_once(base_url, path, payload)         # restore.py style
      post_once(full_url, payload)               # direct style
    """
    if not base_url:
        return False

    if isinstance(path_or_payload, str):
        # Called as: post_once(base_url, "/api/recovery", report_dict)
        url = base_url.rstrip("/") + path_or_payload
        payload: dict[str, Any] = payload_or_timeout  # type: ignore[assignment]
    else:
        # Called as: post_once(full_url, report_dict)
        url = base_url
        payload = path_or_payload
        if isinstance(payload_or_timeout, (int, float)):
            timeout = float(payload_or_timeout)

    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError):
        return False
