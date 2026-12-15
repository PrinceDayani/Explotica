"""Operator-facing notices: "this result is incomplete, and here's why".

A vulnerability scanner's worst failure mode is a failure that looks like a
clean result: an NVD rate-limit returning "no CVEs", a crashed probe logged
at DEBUG and reported as "not vulnerable", a module skipped by scope or
safe-mode while the summary prints "0 findings". Deep modules call
add_notice() instead of (or as well as) logging; run_scan() drains the
collector into ScanResult.notices so every front-end can show it.

Levels:
  error    — a requested check did not run / failed; results are incomplete
  warning  — ran degraded (partial data, fallback path, rate-limited)
  info     — deliberately skipped (safe-mode, scope, missing prerequisite)
"""

from __future__ import annotations

import threading
from typing import Optional

_lock = threading.Lock()
_notices: list[dict] = []
_seen: set[tuple[str, str, str]] = set()

LEVELS = ("error", "warning", "info")


def add_notice(source: str, message: str, level: str = "warning",
               *, target: Optional[str] = None) -> None:
    """Record a notice. Identical (level, source, message) entries collapse."""
    if level not in LEVELS:
        level = "warning"
    key = (level, source, message)
    with _lock:
        if key in _seen:
            for n in _notices:
                if (n["level"], n["source"], n["message"]) == key:
                    n["count"] = n.get("count", 1) + 1
                    if target and target not in n.setdefault("targets", []):
                        if len(n["targets"]) < 20:
                            n["targets"].append(target)
                    break
            return
        _seen.add(key)
        entry: dict = {"level": level, "source": source, "message": message,
                       "count": 1}
        if target:
            entry["targets"] = [target]
        _notices.append(entry)


def drain() -> list[dict]:
    """Return and clear all notices collected so far."""
    with _lock:
        out = list(_notices)
        _notices.clear()
        _seen.clear()
    return out


def peek() -> list[dict]:
    with _lock:
        return list(_notices)


def reset() -> None:
    drain()
