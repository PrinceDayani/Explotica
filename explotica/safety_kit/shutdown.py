"""Graceful shutdown handling — Phase 62.

Ctrl+C in the middle of a scan should:
  1. Stop sending new probes
  2. Wait for in-flight probes to finish (with a timeout)
  3. Write whatever data we have to the configured --json path
  4. Exit cleanly with code 130

This module exposes a singleton ShutdownToken that scanner workers consult.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

log = logging.getLogger(__name__)


class ShutdownToken:
    """Thread-safe shutdown flag.

    Workers call `is_set()` periodically — if True, finish current work
    and return. `request()` triggers an orderly shutdown.
    """

    def __init__(self):
        self._event = threading.Event()
        self._requested_at: Optional[float] = None
        self._on_shutdown: list[Callable[[], None]] = []
        self._lock = threading.Lock()

    def is_set(self) -> bool:
        return self._event.is_set()

    def request(self, reason: str = "user-requested") -> None:
        """Trigger shutdown. Idempotent."""
        with self._lock:
            if self._event.is_set():
                return
            self._event.set()
            self._requested_at = time.monotonic()
        log.warning("shutdown requested: %s — finishing in-flight work…",
                    reason)
        for cb in list(self._on_shutdown):
            try:
                cb()
            except Exception as e:
                log.error("shutdown callback raised: %s", e)

    def on_shutdown(self, callback: Callable[[], None]) -> None:
        """Register a function to run when shutdown is requested.

        Use this to flush in-memory scan data to disk before exit.
        """
        with self._lock:
            self._on_shutdown.append(callback)

    def remove_callback(self, callback: Callable[[], None]) -> None:
        with self._lock:
            try:
                self._on_shutdown.remove(callback)
            except ValueError:
                pass

    def time_since_request(self) -> float:
        """Seconds since shutdown was requested (or 0 if not yet)."""
        if self._requested_at is None:
            return 0.0
        return time.monotonic() - self._requested_at

    def wait(self, timeout: Optional[float] = None) -> bool:
        return self._event.wait(timeout)


# Module-singleton
_token = ShutdownToken()


def get_token() -> ShutdownToken:
    return _token


def reset() -> None:
    """For tests — reset the singleton."""
    global _token
    _token = ShutdownToken()


# ── Signal installation ─────────────────────────────────────────────────
def _handled_signals() -> list[int]:
    sigs = [signal.SIGINT]
    for name in ("SIGTERM", "SIGBREAK"):   # SIGBREAK = Windows Ctrl+Break,
        sig = getattr(signal, name, None)  # sent by childproc.terminate_scan
        if sig is not None:
            sigs.append(sig)
    return sigs


@contextlib.contextmanager
def scan_session(on_force_exit: Optional[Callable[[], None]] = None, *,
                 hard_exit: bool = True):
    """Install graceful-shutdown handlers for ONE scan, then restore.

    - Resets the shutdown token, so a Ctrl+C from a previous scan in the same
      process (the REPL shell runs scans in-process) doesn't leak into this
      one or permanently disable retries.
    - First signal: request a graceful stop — the scanner cancels queued
      hosts, skips remaining phases and returns a partial result that the
      CLI saves as usual.
    - Second signal: run `on_force_exit` (best-effort flush) and exit the
      process immediately with 130 — `sys.exit` would wait for worker
      threads, which is exactly what a forced exit must not do.
      With hard_exit=False (scan embedded in a long-lived process such as
      the REPL shell) it raises KeyboardInterrupt instead, so the host
      process survives.
    - Restores the previous handlers on exit, so the shell's own Ctrl+C
      handling works again after the scan.
    Off the main thread (signals can't be installed) it only resets the token.
    """
    reset()
    installed: list[tuple[int, Any]] = []

    def handler(signum: int, frame: Any) -> None:
        token = get_token()
        try:
            signame = signal.Signals(signum).name
        except ValueError:
            signame = str(signum)
        if token.is_set():
            sys.stderr.write("\nexplotica: second " + signame
                             + " - forced exit\n")
            sys.stderr.flush()
            if on_force_exit is not None:
                try:
                    on_force_exit()
                except Exception:  # noqa: BLE001
                    pass
            if not hard_exit:
                raise KeyboardInterrupt
            os._exit(130)
        sys.stderr.write("\nexplotica: " + signame + " received - stopping "
                         "(finishing in-flight probes, saving partial results; "
                         "press Ctrl+C again to force)\n")
        sys.stderr.flush()
        token.request(reason=signame)

    if threading.current_thread() is threading.main_thread():
        for sig in _handled_signals():
            try:
                installed.append((sig, signal.signal(sig, handler)))
            except (ValueError, OSError):
                pass
    try:
        yield get_token()
    finally:
        for sig, previous in installed:
            try:
                signal.signal(sig, previous)
            except (ValueError, OSError, TypeError):
                pass


def install_signal_handlers(emergency_dump_path: Optional[str] = None,
                              data_provider: Optional[Callable[[], dict]] = None
                              ) -> None:
    """Deprecated: kept for API compatibility. Use `scan_session()`.

    Installs process-lifetime handlers (never restored). If both arguments
    are given, the first signal also dumps `data_provider()` to the path.
    """
    def dump() -> None:
        if not emergency_dump_path or not data_provider:
            return
        try:
            data = data_provider()
            if data:
                _atomic_json(Path(emergency_dump_path), data)
        except Exception as e:  # noqa: BLE001
            log.error("emergency dump failed: %s", e)

    get_token().on_shutdown(dump)
    cm = scan_session(on_force_exit=dump)
    cm.__enter__()   # intentionally never exited: process-lifetime install


def _atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".partial")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)
