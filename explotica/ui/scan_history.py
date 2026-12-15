"""Shared scan-history index — powers both the shell `scans` command and the
TUI history modal from one data layer.

Both front-ends persist results as ``scans/*.json`` (ScanResult.to_dict). This
module globs those, pulls a lightweight summary out of each (without fully
rehydrating ScanResult objects), and ranks them. The shell renders the result
as a Rich table; the TUI renders it as a selectable DataTable — same data,
two views.

Parsing is defensive: a corrupt, half-written or non-object JSON (e.g. a list)
becomes a ``ScanMeta`` with ``ok=False`` rather than raising, so one bad file
never breaks the listing.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


@dataclass
class ScanMeta:
    """One past scan's summary, cheap to compute from its JSON."""
    path: Path
    name: str
    target: str
    started_at: Optional[str]
    duration_s: float
    host_count: int
    up_count: int
    open_ports: int
    cve_count: int
    kev_count: int
    scanner_version: str
    mtime: float
    size_kb: float
    ok: bool = True
    error: Optional[str] = None

    @property
    def age(self) -> str:
        return _fmt_age(self.mtime)

    @property
    def duration(self) -> str:
        return _fmt_duration(self.duration_s)

    def row(self) -> tuple[str, ...]:
        """Columns for a (target, hosts, ports, cves, age, file) table."""
        if not self.ok:
            return (f"[corrupt] {self.name}", "-", "-", "-",
                    _fmt_age(self.mtime), self.name)
        cve = str(self.cve_count) + (f" ({self.kev_count} KEV)"
                                     if self.kev_count else "")
        return (self.target or "?",
                f"{self.up_count}/{self.host_count}",
                str(self.open_ports),
                cve,
                self.age,
                self.name)


# ── Formatting helpers ────────────────────────────────────────────────────────
def _fmt_age(mtime: float) -> str:
    secs = max(0, time.time() - mtime)
    if secs < 60:
        return f"{int(secs)}s ago"
    if secs < 3600:
        return f"{int(secs // 60)}m ago"
    if secs < 86400:
        return f"{int(secs // 3600)}h ago"
    return f"{int(secs // 86400)}d ago"


def _fmt_duration(secs: float) -> str:
    secs = float(secs or 0)
    if secs < 60:
        return f"{secs:.0f}s"
    if secs < 3600:
        return f"{secs / 60:.0f}m"
    return f"{secs / 3600:.1f}h"


# ── Core ──────────────────────────────────────────────────────────────────────
def _summarize(path: Path) -> ScanMeta:
    st = path.stat()
    base = dict(path=path, name=path.name, mtime=st.st_mtime,
                size_kb=round(st.st_size / 1024, 1))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"not a scan object (top-level {type(data).__name__})")
        return _meta_from_doc(data, base)
    except Exception as e:  # noqa: BLE001 — a bad file is a row, not a crash
        return ScanMeta(target="", started_at=None, duration_s=0.0,
                        host_count=0, up_count=0, open_ports=0, cve_count=0,
                        kev_count=0, scanner_version="", ok=False,
                        error=str(e) or type(e).__name__, **base)


def _as_list(v) -> list:
    return v if isinstance(v, list) else []


def _meta_from_doc(data: dict, base: dict) -> ScanMeta:
    hosts = [h for h in _as_list(data.get("hosts")) if isinstance(h, dict)]
    up = sum(1 for h in hosts if h.get("is_up", True) is not False)
    open_ports = cve = kev = 0
    for h in hosts:
        for p in _as_list(h.get("ports")):
            if not isinstance(p, dict):
                continue
            if (p.get("state") or "open") == "open":
                open_ports += 1
            for c in _as_list(p.get("cves")):
                if not isinstance(c, dict):
                    continue
                cve += 1
                if c.get("in_kev"):
                    kev += 1
    try:
        duration = float(data.get("duration_s") or 0)
    except (TypeError, ValueError):
        duration = 0.0
    target = data.get("target")
    version = data.get("scanner_version")
    return ScanMeta(
        target=str(target) if target is not None else "",
        started_at=data.get("started_at") if isinstance(data.get("started_at"), str) else None,
        duration_s=duration,
        host_count=len(hosts), up_count=up, open_ports=open_ports,
        cve_count=cve, kev_count=kev,
        scanner_version=str(version) if version is not None else "",
        **base,
    )


# ════════════════════════════════════════════════════════════════════════════
#  RANKING — what makes a past scan worth surfacing first?
# ════════════════════════════════════════════════════════════════════════════
# Default is recency (most recent first) — that's what people usually want when
# resuming work. But "most relevant" is a real product decision: you could rank
# by risk (most KEV CVEs), by blast radius (most live hosts), or recency. The
# sort modes below are the knob; tweak the keys or add your own.
_SORT_KEYS = {
    "recent": lambda m: -m.mtime,
    "risk": lambda m: (-m.kev_count, -m.cve_count, -m.mtime),
    "size": lambda m: (-m.host_count, -m.mtime),
}


def list_scans(scans_dir: str | Path = "scans", *, sort: str = "recent",
               limit: Optional[int] = None) -> list[ScanMeta]:
    """Return summaries of every scans/*.json, ranked.

    sort: 'recent' (default), 'risk' (most KEV/CVEs first), or 'size'
          (most hosts first). Unknown values fall back to 'recent'.
    """
    d = Path(scans_dir)
    if not d.exists():
        return []
    metas = []
    for p in d.glob("*.json"):
        try:
            metas.append(_summarize(p))
        except OSError:
            continue
    key = _SORT_KEYS.get(sort, _SORT_KEYS["recent"])
    metas.sort(key=key)
    return metas[:limit] if limit else metas


def resolve_scan(ref: str, scans_dir: str | Path = "scans", *,
                 sort: str = "recent",
                 listing: Optional[list[Path]] = None) -> Optional[Path]:
    """Resolve a scan reference to a path: a 1-based index, a bare filename
    in scans/, or a direct path. None if not found.

    A number indexes into `listing` (the exact order the user was last shown,
    e.g. after `scans --risk`) when given, else into list_scans(sort=sort) —
    so `load 2` always means "row 2 of the table I just looked at".
    """
    ref = ref.strip().strip('"').strip("'")
    if not ref:
        return None
    # 1-based index into the listing the user saw
    if ref.isdigit():
        paths = (list(listing) if listing is not None
                 else [m.path for m in list_scans(scans_dir, sort=sort)])
        i = int(ref) - 1
        if 0 <= i < len(paths):
            return Path(paths[i])
        if Path(ref).exists():       # a file literally named "3"
            return Path(ref)
        return None
    # Direct path / relative path that exists
    p = Path(ref)
    if p.exists():
        return p
    # Bare name inside scans/
    candidate = Path(scans_dir) / ref
    if candidate.exists():
        return candidate
    if not ref.endswith(".json"):
        candidate = Path(scans_dir) / f"{ref}.json"
        if candidate.exists():
            return candidate
    return None


def iso_to_local(iso: Optional[str]) -> str:
    if not iso or not isinstance(iso, str):
        return "?"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError):
        return iso[:16]
