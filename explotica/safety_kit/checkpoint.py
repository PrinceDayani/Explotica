"""Scan checkpointing — flush partial results so crashes don't lose work.

Phase 63 — production hardening.

Long scans (e.g. /16 with --ports all) take hours. A power blip, OOM-killer,
or accidental kill -9 mid-scan currently wipes everything. This module
provides:

  - Checkpoint.update(scan_data) — writes scan to disk atomically
    (tmp file + rename) every N hosts or every M seconds
  - Checkpoint.load(path) — resume from a prior checkpoint
  - Automatic registration with the ShutdownToken — graceful Ctrl+C
    triggers a final flush

Usage in scanner.run_scan:
    chk = Checkpoint(out_path)
    for host in hosts:
        scan_one(host)
        chk.update(scan_data)   # cheap; only writes if N or M crossed
    chk.finalize(scan_data)     # always writes
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger(__name__)


class Checkpoint:
    """Atomic checkpoint writer for in-progress scan data.

    `update()` accepts either a dict or a zero-arg callable returning one.
    Pass a callable from hot loops: it's only invoked when a write is
    actually due, so per-host progress stays O(1) instead of serializing
    every host on every completion.
    """

    def __init__(self, path: "str | os.PathLike | None", *,
                  every_n_hosts: int = 10,
                  every_secs: float = 30.0,
                  enabled: bool = True,
                  preserve_existing: bool = False):
        self.path = Path(path) if path else None
        self.every_n = max(1, every_n_hosts)
        self.every_secs = max(1.0, every_secs)
        self.enabled = enabled and self.path is not None
        self._lock = threading.Lock()
        self._last_write = 0.0
        self._update_count = 0
        self._last_data: "dict | Callable[[], dict] | None" = None
        self._token = None
        if not self.enabled:
            return
        # A previous, unfinished checkpoint at this path is someone's partial
        # scan — keep a copy instead of overwriting it on the first write.
        if preserve_existing:
            self._backup_unfinished()
        try:
            from .shutdown import get_token
            self._token = get_token()
            self._token.on_shutdown(self._on_shutdown_flush)
        except ImportError:
            self._token = None

    def _backup_unfinished(self) -> None:
        data = self.load(self.path) if self.path and self.path.exists() else None
        if isinstance(data, dict) and data.get("in_progress"):
            backup = self.path.with_name(self.path.name + ".prev")
            try:
                self.path.replace(backup)
                log.warning("kept previous unfinished checkpoint as %s", backup)
            except OSError as e:
                log.warning("could not back up previous checkpoint: %s", e)

    @staticmethod
    def _resolve(data) -> Optional[dict]:
        return data() if callable(data) else data

    def _atomic_write(self, data) -> None:
        """Write to a unique temp file, fsync, then rename over the target."""
        if not self.path:
            return
        try:
            payload = self._resolve(data)
            if payload is None:
                return
            text = json.dumps(payload, indent=2, default=str)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(
                f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.partial")
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            tmp.replace(self.path)
            self._last_write = time.monotonic()
        except (OSError, TypeError, ValueError) as e:
            log.warning("checkpoint write failed: %s", e)

    def update(self, scan_data) -> None:
        """Maybe flush — only if the cooldown or every-N threshold is crossed."""
        if not self.enabled:
            return
        with self._lock:
            self._update_count += 1
            self._last_data = scan_data
            elapsed = time.monotonic() - self._last_write
            if (self._update_count % self.every_n == 0
                    or elapsed >= self.every_secs):
                self._atomic_write(scan_data)

    def finalize(self, scan_data) -> None:
        """Force a final write — used at end of scan."""
        if not self.enabled:
            return
        with self._lock:
            self._last_data = scan_data
            self._atomic_write(scan_data)

    def close(self, *, delete: bool = False) -> None:
        """Stop listening for shutdown; optionally remove the checkpoint file
        (a scan that completed and saved its result doesn't need it)."""
        if self._token is not None:
            self._token.remove_callback(self._on_shutdown_flush)
            self._token = None
        if delete and self.path is not None:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass

    def _on_shutdown_flush(self) -> None:
        """Called by ShutdownToken on Ctrl+C — writes whatever we have."""
        if self._last_data is None:
            return
        log.warning("shutdown — flushing checkpoint to %s", self.path)
        self._atomic_write(self._last_data)

    @staticmethod
    def load(path: "str | os.PathLike") -> Optional[dict]:
        """Load a previous checkpoint. Returns None if missing or invalid."""
        try:
            p = Path(path)
            if not p.exists():
                return None
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
            log.warning("checkpoint load %s failed: %s", path, e)
            return None
