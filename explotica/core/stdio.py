"""Process-level I/O helpers shared by every entry point.

Why this exists: on Windows, Python writes to an *interactive console* in
UTF-8 (PEP 528) but falls back to the ANSI code page (cp1252) whenever
stdout/stderr is a pipe or a file. Explotica's output contains Rich spinner
glyphs, box-drawing characters and arrows, so any non-console consumer —
`explotica ... > out.txt`, CI logs, and every place we spawn a child scan
(web dashboard, TUI, daemon) — used to crash with UnicodeEncodeError, often
*after* a long scan had finished and before its JSON was written.

Fix it once, at the process boundary, instead of per string:
  * ensure_utf8_stdio()  — call first thing in every entry point
  * child_env()          — pass as env= to every child `python -m explotica`
"""

from __future__ import annotations

import os
import sys
from typing import Optional

_UTF8_ENV = {"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}


def ensure_utf8_stdio() -> None:
    """Re-encode stdout/stderr as UTF-8, replacing anything unencodable.

    Safe to call repeatedly and on streams that don't support reconfigure()
    (e.g. pytest capture objects) — those are left alone.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # detached / closed stream
            pass


def child_env(extra: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Environment for a child `python -m explotica` process.

    Forces UTF-8 output so the child can't crash on a pipe, without mutating
    os.environ for the parent.
    """
    env = dict(os.environ)
    env.update(_UTF8_ENV)
    if extra:
        env.update(extra)
    return env
