"""Textual TUI — browse Explotica scan results and launch scans.

Launch:
  explotica-tui                     # empty state → Scan Setup (S) / History (L)
  explotica-tui scans/full.json
  python -m explotica.ui.tui scans/full.json
  explotica> tui                    # from the shell

Layout: Hosts / CVEs / Ports / Exploits / Compliance / Extra tabs, a host
detail pane, and a live tracker of the child scans started from the TUI.

How it is built
  * Everything that does not need Textual — the child-scan worker pool, argv
    builders, secret redaction, scan load/merge, text sanitizing — lives at
    module level and is unit-tested without Textual installed.
  * The Textual screens and the App are defined on first access (PEP 562
    module ``__getattr__``), so ``import explotica`` doesn't pay Textual's
    import cost, while ``from explotica.ui.tui import ExploticaTUI`` works.
  * Child scans go through ``core.childproc`` (UTF-8, stdin closed, own
    process group, stoppable). Active/intrusive checks are listed in a
    confirmation modal first; only after the operator confirms is ``--yes``
    passed to the child.
  * Scan data is untrusted (banners, hostnames, titles come from the
    network). It is never parsed as markup: it is sanitized (control
    characters removed) and wrapped in ``rich.text.Text``.
"""

from __future__ import annotations

import contextlib
import copy
import io
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from rich.text import Text

from ..core.childproc import scan_command, spawn_scan, terminate_scan
from ..core.hostkey import host_sort_key, ip_sort_key
from .tui_config import config_path, load_actions_checked, split_flags

log = logging.getLogger(__name__)


def textual_available() -> bool:
    try:
        import textual  # noqa: F401
        return True
    except ImportError:
        return False


# ════════════════════════════════════════════════════════════════════════
#  Untrusted text → safe display text
# ════════════════════════════════════════════════════════════════════════
def sanitize(value: Any, *, max_len: Optional[int] = None,
             single_line: bool = False) -> str:
    """Make untrusted scan text safe to put on screen.

    Control characters (ANSI escapes, bells, carriage returns, bidi
    overrides) are replaced so a hostile banner can't drive the terminal.
    Callers still wrap the result in Text() so it is never parsed as markup.
    """
    s = "" if value is None else str(value)
    if single_line:
        s = s.replace("\r\n", " ").replace("\n", " ")
    out = []
    for ch in s:
        if ch.isprintable():
            out.append(ch)
        elif ch == "\n" and not single_line:
            out.append(ch)
        elif ch == "\t":
            out.append(" ")
        else:
            out.append("\N{REPLACEMENT CHARACTER}")
    s = "".join(out)
    if max_len is not None and len(s) > max_len:
        s = s[:max(0, max_len - 1)] + "…"
    return s


def _txt(value: Any, style: str = "", **kw) -> Text:
    """Untrusted value → styled Text (no markup parsing, sanitized)."""
    return Text(sanitize(value, **kw), style=style)


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# ════════════════════════════════════════════════════════════════════════
#  Secrets — never shown verbatim in commands, errors or toasts
# ════════════════════════════════════════════════════════════════════════
SECRET_FLAGS = frozenset({
    "--ssh-creds", "--winrm-creds", "--ad-creds", "--db-creds",
    "--kube-token", "--snmp-community", "--web-login-creds",
})
_USERPASS_FLAGS = frozenset({"--ssh-creds", "--winrm-creds", "--ad-creds",
                             "--web-login-creds"})
MASK = "***"
SECRET_ENV_PREFIX = "EXPLOTICA_SECRET_"


def _is_env_ref(value: str) -> bool:
    return str(value).startswith("env:")


def _mask_value(flag: str, value: str) -> str:
    if _is_env_ref(value):
        return value             # `env:NAME` is a reference, not the secret
    if flag in _USERPASS_FLAGS:
        user, sep, _pw = value.partition(":")
        return f"{user}:{MASK}" if sep else value   # bare user (key auth)
    if flag == "--db-creds":
        items = []
        for item in value.split(","):
            parts = item.split(":")
            items.append(":".join(parts[:2] + [MASK]) if len(parts) >= 3
                         else MASK)
        return ",".join(items)
    return MASK


def _iter_secret_values(argv: Sequence[str]) -> Iterable[tuple[str, str]]:
    toks = [str(t) for t in argv]
    for i, tok in enumerate(toks):
        if tok in SECRET_FLAGS and i + 1 < len(toks):
            yield tok, toks[i + 1]
        else:
            flag, eq, val = tok.partition("=")
            if eq and flag in SECRET_FLAGS:
                yield flag, val


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Copy of argv with every credential value masked."""
    out: list[str] = []
    mask_next: Optional[str] = None
    for tok in (str(t) for t in argv):
        if mask_next:
            out.append(_mask_value(mask_next, tok))
            mask_next = None
            continue
        if tok in SECRET_FLAGS:
            out.append(tok)
            mask_next = tok
            continue
        flag, eq, val = tok.partition("=")
        if eq and flag in SECRET_FLAGS:
            out.append(f"{flag}={_mask_value(flag, val)}")
            continue
        out.append(tok)
    return out


def secret_fragments(argv: Sequence[str]) -> set[str]:
    """Secret substrings in argv that must be scrubbed from any text shown."""
    frags: set[str] = set()
    for flag, val in _iter_secret_values(argv):
        if _is_env_ref(val):
            continue
        if flag in _USERPASS_FLAGS:
            _user, sep, pw = val.partition(":")
            if sep:
                frags.update((pw, val))
        elif flag == "--db-creds":
            for item in val.split(","):
                parts = item.split(":")
                if len(parts) >= 3:
                    frags.add(":".join(parts[2:]))
        else:
            frags.add(val)
    return {f for f in frags if len(f) >= 3 and f.lower() != "public"}


def externalize_secrets(argv: Sequence[str]) -> tuple[list[str], dict[str, str]]:
    """Move credential values off the command line.

    argv is readable by every local user (process list), so each secret
    becomes `--flag env:EXPLOTICA_SECRET_…` and the value travels in the
    child's environment instead (the CLI resolves `env:NAME`). Returns
    (new argv, env vars to pass to spawn_scan(env_extra=…)).
    """
    out: list[str] = []
    env: dict[str, str] = {}

    def ref(flag: str, value: str) -> str:
        base = SECRET_ENV_PREFIX + flag.lstrip("-").upper().replace("-", "_")
        name, n = base, 2
        while name in env:
            name, n = f"{base}_{n}", n + 1
        env[name] = value
        return f"env:{name}"

    toks = [str(t) for t in argv]
    i = 0
    while i < len(toks):
        tok = toks[i]
        if tok in SECRET_FLAGS and i + 1 < len(toks):
            val = toks[i + 1]
            out += [tok, val if _is_env_ref(val) else ref(tok, val)]
            i += 2
            continue
        flag, eq, val = tok.partition("=")
        if eq and flag in SECRET_FLAGS and not _is_env_ref(val):
            out.append(f"{flag}={ref(flag, val)}")
        else:
            out.append(tok)
        i += 1
    return out, env


def redact_text(text: Any, secrets: Iterable[str]) -> str:
    s = "" if text is None else str(text)
    for sec in sorted(set(secrets), key=len, reverse=True):
        if sec:
            s = s.replace(sec, MASK)
    return s


def display_command(argv: Sequence[str]) -> str:
    """The child command line with secrets masked, quoted for this OS."""
    cmd = scan_command(redact_argv(argv))
    if os.name == "nt":
        return subprocess.list2cmdline(cmd)
    import shlex
    return shlex.join(cmd)


# ════════════════════════════════════════════════════════════════════════
#  Scan data helpers (dict-based: the TUI works on the JSON form)
# ════════════════════════════════════════════════════════════════════════
SEV_STYLES = {
    "critical": "bold red",
    "high": "orange1",
    "medium": "yellow",
    "low": "green",
    "none": "dim",
}
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}


def port_is_open(port: Any) -> bool:
    """Same rule as models.Host.open_ports(): state == 'open' (default open)."""
    return isinstance(port, dict) and (port.get("state") or "open") == "open"


def open_ports(host: dict) -> list[dict]:
    return [p for p in (host.get("ports") or []) if port_is_open(p)]


def port_key(port: dict) -> tuple[int, str]:
    """TCP/53 and UDP/53 are different ports."""
    return (_int(port.get("number")),
            str(port.get("protocol") or "tcp").lower())


def port_label(port: dict) -> str:
    num, proto = port_key(port)
    return f"{num}/{proto}"


def host_cves(host: dict) -> Iterable[tuple[dict, dict]]:
    for p in open_ports(host):
        for c in p.get("cves") or []:
            if isinstance(c, dict):
                yield p, c


def severity_of_host(host: dict) -> str:
    worst = "none"
    for _p, c in host_cves(host):
        s = str(c.get("severity") or "none").lower()
        if _SEV_ORDER.get(s, 0) > _SEV_ORDER[worst]:
            worst = s
    return worst


def host_matches(host: dict, query: str) -> bool:
    """The host-table filter. Select-all uses the same rule."""
    q = (query or "").strip().lower()
    if not q:
        return True
    hay = f"{host.get('ip', '')} {host.get('hostname') or ''}".lower()
    if q in hay:
        return True
    return any(q in str(c.get("id", "")).lower() for _p, c in host_cves(host))


def scan_counts(data: dict) -> dict:
    counts = {"hosts": 0, "open_ports": 0, "critical": 0, "high": 0, "kev": 0}
    for h in data.get("hosts") or []:
        counts["hosts"] += 1
        counts["open_ports"] += len(open_ports(h))
        for _p, c in host_cves(h):
            s = str(c.get("severity") or "").lower()
            if s in ("critical", "high"):
                counts[s] += 1
            if c.get("in_kev"):
                counts["kev"] += 1
    return counts


class ScanLoadError(Exception):
    """A scan file can't be opened; the message is shown to the user."""


def normalize_scan(data: Any) -> dict:
    """Validate a scan dict (in place) so the UI can't crash on odd JSON."""
    if not isinstance(data, dict):
        raise ScanLoadError("not an Explotica scan (the top level is not an "
                            "object)")
    if "hosts" not in data:
        raise ScanLoadError("not an Explotica scan (no 'hosts' list)")
    hosts = data.get("hosts") or []
    if not isinstance(hosts, list):
        raise ScanLoadError("'hosts' is not a list")
    clean: list[dict] = []
    seen: set[str] = set()
    for i, h in enumerate(hosts, 1):
        if not isinstance(h, dict) or not h.get("ip"):
            raise ScanLoadError(f"host #{i} has no 'ip'")
        h["ip"] = str(h["ip"])
        if h["ip"] in seen:
            continue
        seen.add(h["ip"])
        ports = h.get("ports") or []
        if not isinstance(ports, list):
            raise ScanLoadError(f"host {h['ip']}: 'ports' is not a list")
        h["ports"] = [p for p in ports if isinstance(p, dict)]
        clean.append(h)
    data["hosts"] = clean
    if not data.get("target"):
        data["target"] = "?"
    if not isinstance(data.get("extra_findings"), (dict, type(None))):
        data["extra_findings"] = {}
    notices = data.get("notices")
    data["notices"] = [n for n in notices if isinstance(n, dict)] \
        if isinstance(notices, list) else []
    return data


def load_scan_file(path: str | Path) -> dict:
    """Read + validate a scan JSON. Raises ScanLoadError with a clear reason."""
    p = Path(path)
    if not p.exists():
        raise ScanLoadError(f"file not found: {p}")
    if p.is_dir():
        raise ScanLoadError(f"{p} is a directory, not a scan JSON file")
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ScanLoadError(f"cannot read {p}: {e}") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ScanLoadError(f"{p.name} is not valid JSON ({e.msg}, line "
                            f"{e.lineno}) — the file may be truncated") from None
    return normalize_scan(data)


def write_json_atomic(path: str | Path, data: Any) -> Path:
    """Write JSON via a temp file + rename so a crash never leaves half a file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp",
                               dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        for attempt in range(6):
            try:
                os.replace(tmp, p)
                break
            except PermissionError:
                # Windows: AV/indexer briefly holds a fresh file open.
                if attempt == 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return p


def _merge_host(current: dict, new: dict) -> dict:
    """New host fields win; ports merge by (number, protocol) so a narrower
    re-scan doesn't erase ports it didn't look at."""
    merged = {**current, **new}
    ports: dict[tuple[int, str], dict] = {}
    for p in current.get("ports") or []:
        if isinstance(p, dict):
            ports[port_key(p)] = p
    for p in new.get("ports") or []:
        if isinstance(p, dict):
            ports[port_key(p)] = p
    merged["ports"] = [ports[k] for k in sorted(ports)]
    return merged


def merge_scan(current: dict, new: dict, base: Optional[dict] = None) -> dict:
    """Merge a child scan's JSON into `current` (in place).

    Merges hosts, extra_findings, notices and dns/osint/netfabric info — not
    just hosts. When `base` (the snapshot the child was given) is passed, the
    merge is three-way: a host or finding the child returned unchanged is
    skipped, so it can't overwrite a newer result merged meanwhile by another
    job. Returns a summary dict for the toast.
    """
    summary: dict = {"hosts_updated": 0, "hosts_added": 0, "findings": [],
                     "notices": []}
    base_hosts = {str(h.get("ip")): h for h in (base or {}).get("hosts") or []
                  if isinstance(h, dict)}
    hosts = current.setdefault("hosts", [])
    index = {h["ip"]: i for i, h in enumerate(hosts)}
    for h in new.get("hosts") or []:
        if not isinstance(h, dict) or not h.get("ip"):
            continue
        ip = str(h["ip"])
        if base is not None and base_hosts.get(ip) == h:
            continue
        if ip in index:
            hosts[index[ip]] = _merge_host(hosts[index[ip]], h)
            summary["hosts_updated"] += 1
        else:
            index[ip] = len(hosts)
            hosts.append(h)
            summary["hosts_added"] += 1

    new_ef = new.get("extra_findings")
    if isinstance(new_ef, dict) and new_ef:
        cur_ef = current.get("extra_findings")
        if not isinstance(cur_ef, dict):
            cur_ef = current["extra_findings"] = {}
        base_ef = (base or {}).get("extra_findings") or {}
        for k, v in new_ef.items():
            if base is not None and k in base_ef and base_ef[k] == v:
                continue
            cur_ef[k] = v
            summary["findings"].append(k)

    for key in ("dns_info", "osint_info", "netfabric_info"):
        v = new.get(key)
        if v and not (base is not None and (base or {}).get(key) == v):
            current[key] = v

    cur_n = current.get("notices")
    if not isinstance(cur_n, list):
        cur_n = current["notices"] = []
    seen = {(n.get("level"), n.get("source"), n.get("message")): n
            for n in cur_n if isinstance(n, dict)}
    for n in new.get("notices") or []:
        if not isinstance(n, dict):
            continue
        k = (n.get("level"), n.get("source"), n.get("message"))
        if k in seen:
            seen[k]["count"] = max(_int(seen[k].get("count"), 1),
                                   _int(n.get("count"), 1))
        else:
            cur_n.append(n)
            seen[k] = n
            summary["notices"].append(n)
    return summary


# ════════════════════════════════════════════════════════════════════════
#  Text builders for the panes (pure functions → testable)
# ════════════════════════════════════════════════════════════════════════
def _cve_rank(c: dict) -> tuple:
    return (not c.get("in_kev"), -(_float(c.get("epss_score")) or 0.0),
            -(_float(c.get("cvss")) or 0.0))


def _product(p: dict) -> str:
    name, ver = p.get("product_name"), p.get("product_version")
    if name and ver:
        return f"{name} {ver}"
    return str(name or "")


def host_detail_text(h: dict) -> Text:
    t = Text()
    t.append(sanitize(h.get("ip"), single_line=True), "bold cyan")
    if h.get("hostname"):
        t.append("\nhostname: ")
        t.append(sanitize(h["hostname"], single_line=True, max_len=120), "cyan")
    if h.get("mac") or h.get("vendor"):
        t.append("\nMAC: ")
        t.append(sanitize(h.get("mac") or "-", single_line=True, max_len=40))
        t.append("  vendor: ")
        t.append(sanitize(h.get("vendor") or "-", single_line=True, max_len=60))
    oh = h.get("os_hint")
    if isinstance(oh, dict) and oh.get("os_family"):
        t.append("\nOS: ")
        t.append(sanitize(oh.get("os_family"), single_line=True, max_len=80))
        if h.get("ttl") is not None:
            t.append(f" (TTL={sanitize(h.get('ttl'), max_len=8)})", "dim")
    opened = open_ports(h)
    others = len(h.get("ports") or []) - len(opened)
    t.append(f"\n\n{len(opened)} open port(s)", "bold")
    if others > 0:
        t.append(f"  ({others} closed/filtered not shown)", "dim")
    for p in sorted(opened, key=lambda p: (port_key(p)[1], port_key(p)[0])):
        t.append("\n\n")
        t.append(port_label(p), "bold green")
        if p.get("service"):
            t.append(" " + sanitize(p["service"], single_line=True, max_len=40))
            if p.get("iana_guess"):
                t.append(" (port-number guess)", "dim")
        prod = _product(p)
        if prod:
            t.append("\n  ")
            t.append(sanitize(prod, single_line=True, max_len=80), "yellow")
        if p.get("banner"):
            t.append("\n  ")
            t.append(sanitize(p["banner"], single_line=True, max_len=160), "dim")
        cves = sorted((c for c in p.get("cves") or [] if isinstance(c, dict)),
                      key=_cve_rank)
        for c in cves[:8]:
            sev = str(c.get("severity") or "?").upper()
            cvss = _float(c.get("cvss"))
            t.append(f"\n  {sanitize(sev, max_len=8):<8} ",
                     SEV_STYLES.get(sev.lower(), "dim"))
            t.append(f"{cvss:<5.1f} " if cvss is not None else "?     ")
            t.append(sanitize(c.get("id"), single_line=True, max_len=40), "cyan")
            if c.get("in_kev"):
                t.append(" KEV", "bold red")
        if len(cves) > 8:
            t.append(f"\n  … {len(cves) - 8} more CVE(s) — see the CVEs tab",
                     "dim")
        for ex in [e for e in p.get("exploits") or [] if isinstance(e, dict)][:3]:
            t.append("\n  💥 ")
            t.append("EDB-" + sanitize(ex.get("edb_id") or "?", max_len=12),
                     "magenta")
            t.append("  " + sanitize(ex.get("title"), single_line=True,
                                     max_len=70))
    return t


def empty_state_text() -> Text:
    t = Text()
    t.append("No scan loaded.\n\n", "bold")
    t.append("  S        ", "bold cyan")
    t.append("Scan Setup — configure and start a new scan\n")
    t.append("  L        ", "bold cyan")
    t.append("History — open a scan from ./scans/\n")
    t.append("  l        ", "bold cyan")
    t.append("Load a scan JSON by path\n")
    t.append("  ctrl+k   ", "bold cyan")
    t.append("Command palette\n")
    t.append("  ?        ", "bold cyan")
    t.append("Help")
    return t


def _summary_of(value: Any) -> str:
    if isinstance(value, dict):
        keys = ", ".join(sanitize(k, single_line=True, max_len=24)
                         for k in list(value)[:4])
        more = "…" if len(value) > 4 else ""
        return f"{len(value)} entries ({keys}{more})" if value else "empty"
    if isinstance(value, list):
        return f"{len(value)} item(s)"
    return sanitize(value, single_line=True, max_len=100)


NOTICE_STYLES = {"error": "bold red", "warning": "yellow", "info": "cyan"}


def extra_text(data: dict) -> Text:
    """Extra tab: notices first (incomplete results must be visible)."""
    t = Text()
    notices = [n for n in data.get("notices") or [] if isinstance(n, dict)]
    if notices:
        t.append(f"⚠ Notices ({len(notices)}) — this result may be "
                 "incomplete\n", "bold yellow")
        for n in notices:
            lvl = str(n.get("level") or "warning").lower()
            t.append(f"  {lvl.upper():<8}", NOTICE_STYLES.get(lvl, "yellow"))
            t.append(sanitize(n.get("source") or "?", single_line=True,
                              max_len=30) + ": ", "bold")
            t.append(sanitize(n.get("message"), single_line=True, max_len=300))
            cnt = _int(n.get("count"), 1)
            if cnt > 1:
                t.append(f"  ×{cnt}", "dim")
            targets = n.get("targets")
            if isinstance(targets, list) and targets:
                t.append("  (" + ", ".join(sanitize(x, single_line=True,
                                                    max_len=40)
                                           for x in targets[:5])
                         + ("…" if len(targets) > 5 else "") + ")", "dim")
            t.append("\n")
    else:
        t.append("No notices recorded for this scan.\n", "dim")
    t.append("\n")
    ef = data.get("extra_findings")
    if isinstance(ef, dict) and ef:
        t.append("Extra findings\n", "bold")
        for k, v in ef.items():
            t.append("  " + sanitize(k, single_line=True, max_len=40), "bold cyan")
            t.append(": " + _summary_of(v) + "\n")
    else:
        t.append("No extra findings. Active modules (verify/fuzz/AD/…) "
                 "haven't been run on this scan yet.\n", "dim")
    for key, label in (("dns_info", "DNS"), ("osint_info", "OSINT"),
                       ("netfabric_info", "Network fabric")):
        if data.get(key):
            t.append(f"\n{label}: ", "bold")
            t.append(_summary_of(data[key]))
    return t


def compliance_text(data: dict) -> Text:
    t = Text()
    ef = data.get("extra_findings") or {}
    comp = ef.get("compliance") if isinstance(ef, dict) else None
    if not isinstance(comp, dict) or not comp:
        t.append("No compliance results in this scan. Press m to evaluate "
                 "(cis, pci, hipaa).", "dim")
        return t
    for fw, r in comp.items():
        if not isinstance(r, dict):
            continue
        t.append(sanitize(r.get("framework", fw), single_line=True, max_len=40),
                 "bold")
        t.append(f"  pass {_int(r.get('pass'))}  fail {_int(r.get('fail'))}  "
                 f"score {sanitize(r.get('score_pct', 0), max_len=8)}%\n")
        for res in r.get("results") or []:
            if not isinstance(res, dict):
                continue
            outcome = str(res.get("outcome") or "")
            mark, style = {"PASS": ("✓", "green"),
                           "FAIL": ("✗", "red")}.get(outcome, ("~", "dim"))
            t.append(f"  {mark} ", style)
            t.append(f"{sanitize(res.get('id'), single_line=True, max_len=14):<14} ")
            t.append(sanitize(res.get("title"), single_line=True, max_len=90))
            t.append("\n")
        t.append("\n")
    return t


def authorization_text(targets: Sequence[str], checks: Sequence[str], *,
                       safe_mode: bool = False) -> Text:
    t = Text()
    t.append("Target(s): ", "bold")
    shown = [sanitize(x, single_line=True, max_len=60) for x in targets[:6]]
    t.append(", ".join(shown))
    if len(targets) > 6:
        t.append(f"  (+{len(targets) - 6} more)", "dim")
    t.append("\n\nThis will run checks that send active or intrusive "
             "traffic:\n", "bold")
    for c in checks:
        style = "red" if c.startswith(("INTRUSIVE", "DANGEROUS")) else "yellow"
        t.append(f"  • {sanitize(c, single_line=True)}\n", style)
    if safe_mode:
        t.append("\nSafe mode is ON: the scanner switches every intrusive "
                 "check off.\n", "green")
    t.append("\nProceed only with explicit written authorization to test "
             "these targets. Active checks can trigger alerts, account "
             "lockouts or service disruption.", "dim")
    return t


# ════════════════════════════════════════════════════════════════════════
#  Child scan argv: validation, Setup-screen builder, flag registry
# ════════════════════════════════════════════════════════════════════════
_INTERACTIVE_DESTS = {
    "interactive": "-i/--interactive", "shell": "--shell",
    "dashboard": "--dashboard", "list_network": "--list-network",
    "platform_caps": "--platform-caps",
}


def validate_target(target: str) -> Optional[str]:
    """None when the target is a valid IP / CIDR / hostname, else why not."""
    from ..safety_kit.safety import Scope
    t = (target or "").strip()
    if not t:
        return "target is empty"
    if t.startswith("-"):
        return f"invalid target {sanitize(t, single_line=True, max_len=60)!r}"
    try:
        Scope.from_target(t)
    except ValueError as e:
        return str(e)
    return None


def check_child_argv(argv: Sequence[str]) -> list[str]:
    """Validate an explotica argv for an unattended child scan.

    Returns the ACTIVE/INTRUSIVE checks it would run (from the CLI's own
    rules). Raises ValueError with a readable reason when the argv doesn't
    parse, would start something interactive (the child has no terminal),
    or names no target.
    """
    from .. import cli
    argv = [str(a) for a in argv]
    for tok in argv:
        if tok in ("-h", "--help", "--version"):
            raise ValueError(f"{tok} can't be used here")
    checks = cli.active_checks_for_argv(argv)        # raises ValueError
    with contextlib.redirect_stderr(io.StringIO()), \
            contextlib.redirect_stdout(io.StringIO()):
        try:
            args = cli.build_parser().parse_args(argv)
        except SystemExit:
            raise ValueError("invalid arguments") from None
    for dest, name in _INTERACTIVE_DESTS.items():
        if getattr(args, dest, None):
            raise ValueError(f"{name} can't run from the TUI (the child scan "
                             "has no terminal)")
    if not (args.target or args.auto or args.from_json):
        raise ValueError("no target given — add a target or --auto "
                         "(Scan Setup builds this for you)")
    if args.target:
        err = validate_target(args.target)
        if err:
            raise ValueError(err)
    if getattr(args, "ports", None):
        try:
            cli.parse_ports(args.ports)
        except ValueError as e:
            raise ValueError(f"--ports: {e}") from None
    # The child refuses flag combinations that would silently do nothing;
    # catch them here so the operator sees why before anything starts.
    prereq = getattr(cli, "check_prerequisites", None)
    if prereq is not None:
        with contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.apply_presets(args)
            problem = prereq(args)
        if problem:
            raise ValueError(problem)
    return list(checks)


# ── Scan Setup form definition (also the source of the flag registry) ────
SETUP_TARGET_TYPES = (
    ("rb-cidr", "CIDR range"),
    ("rb-host", "Single host (IP or hostname)"),
    ("rb-domain", "Domain (adds --no-arp)"),
    ("rb-auto", "Auto-discover local subnets (--auto)"),
)
SETUP_PORT_CHOICES = (
    ("rb-top100", "Top 100 (fast)", "top100"),
    ("rb-top1000", "Top 1000 (recommended)", "top1000"),
    ("rb-all", "All 65535 (slow)", "all"),
    ("rb-custom", "Custom…", None),
)
SETUP_SPEEDS = (
    ("rb-normal", "Normal", None),
    ("rb-aggressive", "Aggressive (128 workers)", "--aggressive"),
    ("rb-ultra", "Ultra (256 workers)", "--ultra"),
    ("rb-turbo", "Turbo (384 workers — may miss slow hosts)", "--turbo"),
)
SETUP_PROFILES = (
    ("rb-discover", "Discovery only — hosts + ports", ()),
    ("rb-standard", "Standard — CVEs + version probes + nmap",
     ("--vuln-scan", "--deep", "--use-nmap", "--epss-kev")),
    ("rb-full", "Full coverage — passive intel + active probes (nmap vuln, "
     "CVE verify, ICS)", ("--full-coverage",)),
    ("rb-all-things", "All the things — full coverage + INTRUSIVE attacks",
     ("--all-the-things",)),
    ("rb-custom-profile", "Custom — pick modules below", None),
)
SETUP_DEFAULTS = {"target-type": "rb-cidr", "port-range": "rb-top1000",
                  "speed-mode": "rb-ultra", "profile": "rb-full"}

# (checkbox id, flag, label, default) — used when Profile = Custom
SETUP_MODULES = (
    ("cb-vuln", "--vuln-scan", "vuln-scan — NVD CVE matching", True),
    ("cb-deep", "--deep", "deep — version probes", True),
    ("cb-nmap", "--use-nmap", "use-nmap — nmap -sV + vuln NSE", True),
    ("cb-searchsploit", "--use-searchsploit", "use-searchsploit — Exploit-DB",
     True),
    ("cb-rich", "--rich-intel", "rich-intel — TLS/HTTP/SMB", True),
    ("cb-epss", "--epss-kev", "epss-kev — EPSS + CISA KEV", True),
    ("cb-unmask", "--unmask", "unmask — protocol probes", True),
    ("cb-udp", "--udp-probe", "udp-probe — DNS/SNMP/NTP/IKE/IPMI/…", True),
    ("cb-crawl", "--web-crawl", "web-crawl — HTTP crawler", False),
    ("cb-shodan", "--shodan", "shodan — InternetDB lookup", False),
    ("cb-ssh-enum", "--ssh-enum", "ssh-enum — SSH algorithms", True),
    ("cb-dns", "--dns-enum", "dns-enum — records + brute + AXFR", False),
    ("cb-service-intel", "--service-intel", "service-intel — RDP/LDAP/k8s",
     True),
    ("cb-http-audit", "--http-audit", "http-audit — CORS/methods/GraphQL",
     True),
    ("cb-verify", "--verify-cves", "verify-cves — Shellshock/BlueKeep/Log4Shell/…", True),
    ("cb-verify-v2", "--verify-cves-v2", "verify-cves-v2 — Citrix/…", True),
    ("cb-ics", "--ics", "ics — Modbus/BACnet/DNP3/S7", False),
    ("cb-honeypot", "--honeypot-check", "honeypot-check", True),
    ("cb-os-fp", "--os-fp-db", "os-fp-db — OS fingerprint", True),
    ("cb-prioritize", "--prioritize", "prioritize — smart scoring", True),
    ("cb-defcreds", "--check-default-creds", "check-default-creds", False),
    ("cb-takeover", "--check-takeover", "check-takeover", False),
    ("cb-smtp", "--smtp-audit", "smtp-audit — open relay test", False),
    ("cb-fuzz", "--web-fuzz", "web-fuzz — SQLi/XSS/traversal", False),
    ("cb-syn", "--syn-scan", "syn-scan — raw SYN (root/Npcap)", False),
    ("cb-osint", "--osint", "osint — crt.sh/ASN/RDAP", False),
    ("cb-netfabric", "--netfabric", "netfabric — DHCP + traceroute", False),
    ("cb-subdomain", "--subdomain-enum", "subdomain-enum", False),
    ("cb-container", "--container-scan", "container-scan — Docker/k8s",
     False),
    ("cb-dbfp", "--db-fingerprint", "db-fingerprint — DB handshakes",
     False),
    ("cb-snmpinv", "--snmp-inventory", "snmp-inventory — SNMP walk", False),
    ("cb-bloodhound", "--bloodhound", "bloodhound — AD graph (AD creds)",
     False),
    ("cb-adcs", "--adcs-audit", "adcs-audit — ESC1-ESC8 (AD creds)", False),
    ("cb-ticketrisk", "--ticket-risk", "ticket-risk — krbtgt/RC4 (AD creds)",
     False),
    ("cb-asrep", "--asrep-roast", "asrep-roast — needs AD domain", False),
    ("cb-websec", "--web-security", "web-security — headers/cookies", False),
    ("cb-webappscan", "--web-appscan", "web-appscan — form/API fuzzing",
     False),
    ("cb-jwt", "--jwt-crack", "jwt-crack — JWT attacks", False),
    ("cb-graphql", "--graphql-audit", "graphql-audit — depth/cost", False),
    ("cb-domxss", "--dom-xss", "dom-xss — DOM sink payloads", False),
    ("cb-idor", "--idor-test", "idor-test — BOLA surface", False),
    ("cb-plugins", "--plugins", "plugins — installed probe plugins", False),
)
_AD_DEPENDENT = {"cb-bloodhound", "cb-adcs", "cb-ticketrisk", "cb-asrep"}
_AD_CREDS_NEEDED = {"cb-bloodhound", "cb-adcs", "cb-ticketrisk"}

# (checkbox id, flag, label, default, section) — honoured for every profile
SETUP_TOGGLES = (
    ("cb-udp-full", "--udp-full", "udp-full — all 65535 UDP ports (slow)",
     False, "udp"),
    ("cb-udp-raw", "--udp-raw", "udp-raw — raw-ICMP tier (needs Npcap/root)",
     False, "udp"),
    ("cb-udp-fragment", "--udp-fragment",
     "udp-fragment — fragmented probes (needs raw)", False, "udp"),
    ("cb-ad-ssl", "--ad-ssl", "AD over LDAPS (--ad-ssl)", False, "creds"),
    ("cb-no-ping", "--no-ping", "Treat every host as up (-Pn)", False,
     "options"),
    ("cb-safe-mode", "--safe-mode",
     "SAFE MODE — switch off every intrusive check", False, "options"),
)

# (input id, flag, placeholder, secret, section)
SETUP_VALUE_INPUTS = (
    ("udp-source-port", "--udp-source-port",
     "UDP source port for evasion (e.g. 53)", False, "udp"),
    ("udp-data-length", "--udp-data-length",
     "UDP padding bytes for evasion (e.g. 24)", False, "udp"),
    ("udp-decoys", "--udp-decoys", "UDP decoy IPs, comma-separated (needs raw)",
     False, "udp"),
    ("ssh-creds", "--ssh-creds", "SSH user:password (or user with a key)",
     True, "creds"),
    ("ssh-key", "--ssh-key", "SSH private key path", False, "creds"),
    ("winrm-creds", "--winrm-creds", "WinRM user:password", True, "creds"),
    ("ad-domain", "--ad-enum", "AD domain (e.g. corp.local)", False, "creds"),
    ("ad-creds", "--ad-creds", "AD user:password (authenticated LDAP)", True,
     "creds"),
    ("ad-dc", "--ad-dc", "AD DC host/IP (e.g. dc01.corp.local)", False,
     "creds"),
    ("db-creds", "--db-creds", "DB creds product:user:pass,… ", True, "creds"),
    ("snmp-community", "--snmp-community", "SNMP community (default: public)",
     True, "creds"),
    ("kube-token", "--kube-token", "Kubernetes bearer token", True, "creds"),
    ("web-login", "--web-login", "Web login form URL (for web-appscan)",
     False, "creds"),
    ("web-login-creds", "--web-login-creds", "Web login user:password", True,
     "creds"),
    ("compliance", "--compliance", "Compliance frameworks (cis,pci,hipaa)",
     False, "extras"),
    ("cloud-keyword", "--check-cloud", "Cloud asset keyword (S3/Azure/GCP)",
     False, "extras"),
    ("web-flow", "--web-flow", "Web flow JSON file — scripted HTTP steps "
     "(INTRUSIVE)", False, "extras"),
)

# (checkbox id, label, default) — handled by the TUI around the child scan
SETUP_OUTPUTS = (
    ("cb-out-json", "Save JSON to scans/ (shows up in History)", True),
    ("cb-out-html", "HTML report", True),
    ("cb-out-pdf", "PDF report (needs weasyprint)", False),
    ("cb-out-md", "Markdown report", False),
    ("cb-out-dashboard", "Open the web dashboard when done", False),
)


def normalize_frameworks(text: str) -> str:
    return ",".join(p.strip().lower() for p in str(text).split(",") if p.strip())


def _looks_like_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False


def build_setup_argv(form: dict, *, json_out: Optional[str] = None,
                     html_out: Optional[str] = None) -> list[str]:
    """Scan Setup form state → explotica argv. Pure; validate separately.

    form: target_type, target, ports, custom_ports, speed, profile (radio
    ids), checked (set of ticked checkbox ids), values ({input id: text}).
    """
    checked = set(form.get("checked") or ())
    values = form.get("values") or {}
    args: list[str] = []
    ttype = form.get("target_type") or SETUP_DEFAULTS["target-type"]
    target = str(form.get("target") or "").strip()
    if ttype == "rb-auto":
        args.append("--auto")
    elif target:
        args.append(target)
        if ttype == "rb-domain" or (ttype == "rb-host"
                                    and not _looks_like_ip(target)):
            args.append("--no-arp")

    pchoice = form.get("ports") or SETUP_DEFAULTS["port-range"]
    spec = {rid: s for rid, _l, s in SETUP_PORT_CHOICES}.get(pchoice)
    if pchoice == "rb-custom":
        spec = str(form.get("custom_ports") or "").strip() or None
    if spec:
        args += ["--ports", spec]

    sflag = {rid: f for rid, _l, f in SETUP_SPEEDS}.get(
        form.get("speed") or SETUP_DEFAULTS["speed-mode"])
    if sflag:
        args.append(sflag)

    profile = form.get("profile") or SETUP_DEFAULTS["profile"]
    pflags = {rid: f for rid, _l, f in SETUP_PROFILES}.get(profile, ())
    if pflags is None:   # custom
        args += [flag for cid, flag, _l, _d in SETUP_MODULES if cid in checked]
    else:
        args += list(pflags)

    args += [flag for cid, flag, _l, _d, _s in SETUP_TOGGLES if cid in checked]
    for iid, flag, _ph, _secret, _sec in SETUP_VALUE_INPUTS:
        v = str(values.get(iid) or "").strip()
        if not v:
            continue
        if flag == "--compliance":
            v = normalize_frameworks(v)
        args += [flag, v]
    if json_out:
        args += ["--json", str(json_out)]
    if html_out:
        args += ["--report-html", str(html_out)]
    return args


def validate_setup(form: dict) -> list[str]:
    """Readable problems with the Setup form (empty list = OK to launch)."""
    from ..cli import parse_ports
    errs: list[str] = []
    checked = set(form.get("checked") or ())
    values = {k: str(v or "").strip() for k, v in (form.get("values") or {}).items()}
    ttype = form.get("target_type") or SETUP_DEFAULTS["target-type"]
    target = str(form.get("target") or "").strip()
    if ttype != "rb-auto":
        if not target:
            errs.append("Target is empty — enter a CIDR, IP or hostname, or "
                        "pick Auto-discover.")
        else:
            e = validate_target(target)
            if e:
                errs.append(f"Target: {e}")
    if (form.get("ports") or SETUP_DEFAULTS["port-range"]) == "rb-custom":
        spec = str(form.get("custom_ports") or "").strip()
        if not spec:
            errs.append("Custom ports: enter e.g. 22,80,443 or 1-1024.")
        else:
            try:
                parse_ports(spec)
            except ValueError as e:
                errs.append(f"Custom ports: {e}")
    sp = values.get("udp-source-port")
    if sp and not (sp.isdigit() and 1 <= int(sp) <= 65535):
        errs.append("UDP source port must be a number 1-65535.")
    dl = values.get("udp-data-length")
    if dl and not dl.isdigit():
        errs.append("UDP padding must be a whole number ≥ 0.")
    dec = values.get("udp-decoys")
    if dec:
        for piece in (x.strip() for x in dec.split(",")):
            if piece and not _looks_like_ip(piece):
                errs.append(f"UDP decoys: {sanitize(piece, max_len=40)!r} is "
                            "not an IP address.")
                break
    wf = values.get("web-flow")
    if wf and not Path(wf).is_file():
        errs.append(f"Web flow: file not found: {sanitize(wf, max_len=80)}")
    if values.get("web-login-creds") and not values.get("web-login"):
        errs.append("Web login credentials need the web login URL.")
    if values.get("web-login"):
        profile = form.get("profile") or SETUP_DEFAULTS["profile"]
        if not (profile == "rb-all-things" or (profile == "rb-custom-profile"
                                               and "cb-webappscan" in checked)):
            errs.append("Web login is used by web-appscan — tick it (Custom "
                        "profile) or pick All the things.")
    for iid, label in (("ssh-creds", "SSH"), ("winrm-creds", "WinRM"),
                       ("ad-creds", "AD"), ("web-login-creds", "Web login")):
        v = values.get(iid)
        if v and ":" not in v and not (iid == "ssh-creds"
                                       and values.get("ssh-key")):
            errs.append(f"{label} credentials: use user:password.")
    if values.get("ssh-key") and not values.get("ssh-creds"):
        errs.append("SSH key: also enter the SSH user in 'SSH user:password' "
                    "(the user alone is fine).")
    dbc = values.get("db-creds")
    if dbc and any(len(item.split(":")) < 3 for item in dbc.split(",") if item):
        errs.append("DB creds: use product:user:password (comma-separated).")
    comp = values.get("compliance")
    if comp:
        try:
            from ..specialized.compliance import ALL_FRAMEWORKS
            bad = [f for f in normalize_frameworks(comp).split(",")
                   if f not in ALL_FRAMEWORKS]
            if bad:
                errs.append(f"Compliance: unknown framework(s) {', '.join(bad)}"
                            f" — choose from {', '.join(sorted(ALL_FRAMEWORKS))}.")
        except ImportError:
            pass
    if (form.get("profile") or SETUP_DEFAULTS["profile"]) == "rb-custom-profile":
        if checked & _AD_DEPENDENT and not values.get("ad-domain"):
            errs.append("BloodHound / ADCS / ticket-risk / AS-REP need the AD "
                        "domain (Credentials section).")
        if checked & _AD_CREDS_NEEDED and not values.get("ad-creds"):
            errs.append("BloodHound / ADCS / ticket-risk need AD credentials "
                        "(user:password).")
    return errs


# ── Re-enrich actions (global hotkeys / palette) ─────────────────────────
@dataclass(frozen=True)
class EnrichAction:
    """A whole-scan action run as `explotica --from-json <snapshot> …`."""
    name: str
    label: str
    flags: tuple[str, ...] = ()
    value_flag: Optional[str] = None
    prompt: Optional[str] = None
    placeholder: str = ""
    default: str = ""
    secret: bool = False
    tab: Optional[str] = None


ENRICH_ACTIONS: dict[str, EnrichAction] = {a.name: a for a in (
    EnrichAction("verify", "verify probes", ("--verify-cves", "--verify-cves-v2")),
    EnrichAction("sshcreds", "SSH credentialed scan", value_flag="--ssh-creds",
                 prompt="🔑 SSH credentialed scan", placeholder="user:password",
                 secret=True),
    EnrichAction("winrm", "WinRM credentialed scan", value_flag="--winrm-creds",
                 prompt="🪟 WinRM credentialed scan", placeholder="user:password",
                 secret=True),
    EnrichAction("ad", "AD enumeration", value_flag="--ad-enum",
                 prompt="🏢 Active Directory enumeration",
                 placeholder="domain (e.g. corp.local)"),
    EnrichAction("asrep", "AS-REP roast", ("--asrep-roast",),
                 value_flag="--ad-enum", prompt="🔥 AS-REP roast",
                 placeholder="domain (e.g. corp.local)"),
    EnrichAction("fuzz", "web fuzz", ("--web-fuzz",)),
    EnrichAction("defcreds", "default credential check",
                 ("--check-default-creds",)),
    EnrichAction("takeover", "subdomain takeover check", ("--check-takeover",)),
    EnrichAction("cloud", "cloud asset discovery", value_flag="--check-cloud",
                 prompt="☁ Cloud asset discovery",
                 placeholder="keyword (e.g. company name)"),
    EnrichAction("priorities", "prioritization", ("--prioritize",), tab="cves"),
    EnrichAction("compliance", "compliance evaluation", value_flag="--compliance",
                 prompt="📋 Compliance evaluation",
                 placeholder="cis | pci | hipaa | cis,pci,hipaa", default="cis",
                 tab="compliance"),
)}

DEFAULT_RESCAN_FLAGS = (
    "--ports", "top1000", "--vuln-scan", "--deep", "--epss-kev",
    "--rich-intel", "--use-searchsploit", "--no-arp",
)

# Flags the TUI adds itself around user choices.
CONTROL_FLAGS = frozenset({
    "--json", "--from-json", "--report-html", "--yes", "--safe-mode",
    "--ports", "--auto", "--no-arp",
})


def _flags_in(tokens: Iterable[str]) -> set[str]:
    return {t for t in tokens if isinstance(t, str) and t.startswith("--")}


SETUP_FLAGS = frozenset(
    {f for _r, _l, f in SETUP_SPEEDS if f}
    | {f for _r, _l, fl in SETUP_PROFILES if fl for f in fl}
    | {f for _c, f, _l, _d in SETUP_MODULES}
    | {f for _c, f, _l, _d, _s in SETUP_TOGGLES}
    | {f for _i, f, _p, _x, _s in SETUP_VALUE_INPUTS}
    | {"--auto", "--no-arp", "--ports", "--json", "--report-html"}
)
"""Every flag the Scan Setup screen can emit (see build_setup_argv)."""

TUI_EMITTABLE_FLAGS = frozenset(
    SETUP_FLAGS
    | {f for a in ENRICH_ACTIONS.values() for f in a.flags}
    | {a.value_flag for a in ENRICH_ACTIONS.values() if a.value_flag}
    | _flags_in(DEFAULT_RESCAN_FLAGS)
    | CONTROL_FLAGS
)
"""Every flag the TUI itself can put on a child command line."""


# ── Command palette entries: (action name, label, description) ───────────
PALETTE_ENTRIES = (
    ("open_setup", "🛰  Scan Setup", "Configure and start a new scan"),
    ("scan", "⚡ Quick scan", "Type a target and flags"),
    ("history", "📜 Scan history", "Browse ./scans/*.json and open one"),
    ("load", "📂 Load scan JSON", "Open a scan file by path"),
    ("save", "💾 Save scan as…", "Write the current scan to a path"),
    ("stop_scan", "■ Stop running scan(s)", "Gracefully stop child scans"),
    ("toggle_safe_mode", "🛡 Toggle safe mode",
     "Block every intrusive check in scans started here"),
    ("verify", "✅ Verify probes", "Shellshock/BlueKeep/Log4Shell/ProxyShell/Apache"),
    ("sshcreds", "🔑 SSH credentialed scan", "Package inventory → NVD"),
    ("winrm", "🪟 WinRM credentialed scan", "Windows host inspection"),
    ("ad", "🏢 AD enumeration", "DC discovery + Kerberos user enum"),
    ("asrep", "🔥 AS-REP roast", "Extract hashcat-format hashes"),
    ("fuzz", "💉 Web fuzz", "Path traversal/CRLF/XSS/SSRF"),
    ("defcreds", "🔓 Default credential check", "FTP anon, admin/admin, …"),
    ("takeover", "🎯 Subdomain takeover check", ""),
    ("cloud", "☁ Cloud asset discovery", "S3/Azure/GCP name enumeration"),
    ("smtp", "📧 SMTP audit (open relay)", "INTRUSIVE, runs in-process"),
    ("priorities", "📊 Compute priorities", "CVSS+EPSS+KEV smart scoring"),
    ("compliance", "📋 Compliance evaluation", "CIS / PCI / HIPAA"),
    ("report", "📝 Write report", "HTML / PDF / Markdown"),
    ("dashboard", "🌐 Open web dashboard", "Read-only view of this scan"),
    ("listnet", "🗺 List local subnets", ""),
    ("spider", "🕸 Network spider", "Recursive subnet discovery via SNMP"),
    ("edit_actions_cfg", "⚙ Reload actions.json", "Per-host action presets"),
    ("show_help", "❓ Help", "All keys"),
)

_PLACEHOLDER_RE = re.compile(r"^\{prompt:([^}]*)\}$")
_SECRET_PROMPT_NAMES = ("pass", "secret", "token", "cred", "key")


# ════════════════════════════════════════════════════════════════════════
#  Worker pool — concurrent, stoppable child scans
# ════════════════════════════════════════════════════════════════════════
@dataclass
class ScanProcess:
    """One child scan started from the TUI (queued, running or finished)."""
    id: str
    ip: str                    # what it targets, for display
    action: str                # human-readable action name
    argv: list[str]            # explotica args (no interpreter prefix)
    started_at: float = field(default_factory=time.time)
    submitted_at: float = field(default_factory=time.time)
    # pending/queued/running → done | incomplete | failed | stopped
    status: str = "pending"
    ended_at: Optional[float] = None
    error: Optional[str] = None
    stderr_full: str = ""
    stdout_full: str = ""
    exit_code: Optional[int] = None
    json_out: Optional[str] = None
    kind: str = "merge"        # merge | replace | none
    keep_json: bool = False    # json_out is a user file (not temp)
    base: Optional[dict] = field(default=None, repr=False)
    temp_files: list[str] = field(default_factory=list)
    timeout: Optional[float] = None
    post: dict = field(default_factory=dict)
    checks: list[str] = field(default_factory=list)
    generation: int = 0
    stop_requested: bool = False
    timed_out: bool = False
    popen: Optional[subprocess.Popen] = field(default=None, repr=False,
                                              compare=False)
    # Secrets travel in the child's environment, never on argv.
    env: dict = field(default_factory=dict, repr=False)
    secret_values: set = field(default_factory=set, repr=False)

    @classmethod
    def new(cls, ip: str, action: str, argv: Sequence[str],
            **kw: Any) -> "ScanProcess":
        return cls(id=uuid.uuid4().hex[:8], ip=str(ip), action=action,
                   argv=[str(a) for a in argv], **kw)

    def externalize_secrets(self) -> None:
        """Move credential values from argv into env (idempotent)."""
        self.secret_values |= secret_fragments(self.argv)
        self.argv, env = externalize_secrets(self.argv)
        self.env.update(env)

    @property
    def cmd(self) -> list[str]:
        return scan_command(self.argv)

    @property
    def elapsed(self) -> float:
        return (self.ended_at or time.time()) - self.started_at

    @property
    def active(self) -> bool:
        return self.status in ("queued", "running")

    def secrets(self) -> set[str]:
        return secret_fragments(self.argv) | set(self.secret_values)

    def short_error(self) -> str:
        return self.error or (f"exit {self.exit_code}"
                              if self.exit_code is not None else "failed")


def _decode(b: Any) -> str:
    if b is None:
        return ""
    if isinstance(b, bytes):
        return b.decode("utf-8", "replace")
    return str(b)


class WorkerPool:
    """Runs child scans concurrently (bounded) and reports their outcome.

    One worker thread per job owns the child's pipes for its whole life
    (communicate() in short slices), so output is always drained and a stop
    request — just a flag set from the UI thread — is acted on by the same
    thread with terminate_scan(). Nothing here touches Textual: callbacks
    are invoked from worker threads and the App marshals them to its loop.

      on_change(proc)          any status change
      on_complete(proc, data)  terminal state; data = parsed --json or None
    """

    POLL_S = 0.25

    def __init__(self, on_change: Optional[Callable] = None,
                 on_complete: Optional[Callable] = None, *,
                 spawner: Optional[Callable[[list[str]], subprocess.Popen]] = None,
                 max_concurrent: int = 4, stop_grace_s: float = 10.0):
        self.processes: list[ScanProcess] = []
        self._lock = threading.Lock()
        self.on_change = on_change or (lambda *_a: None)
        self.on_complete = on_complete or (lambda *_a: None)
        self._spawn = spawner or spawn_scan
        self._slots = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        self.stop_grace_s = stop_grace_s
        self._threads: dict[str, threading.Thread] = {}

    # ── public API ──────────────────────────────────────────────────────
    def submit(self, proc: ScanProcess) -> ScanProcess:
        proc.status = "queued"
        proc.started_at = proc.submitted_at = time.time()
        with self._lock:
            self.processes.append(proc)
        th = threading.Thread(target=self._worker, args=(proc,), daemon=True,
                              name=f"explotica-scan-{proc.id}")
        self._threads[proc.id] = th
        self._notify(self.on_change, proc)
        th.start()
        return proc

    def start(self, ip: str, action: str, argv: Sequence[str],
              json_out: Optional[str] = None, **kw: Any) -> ScanProcess:
        return self.submit(ScanProcess.new(ip, action, argv, json_out=json_out,
                                           **kw))

    def get(self, proc_id: str) -> Optional[ScanProcess]:
        with self._lock:
            return next((p for p in self.processes if p.id == proc_id), None)

    def stop(self, proc_id: str) -> bool:
        """Request a graceful stop. Never blocks."""
        proc = self.get(proc_id)
        if proc is None or not proc.active:
            return False
        proc.stop_requested = True
        self._notify(self.on_change, proc)
        return True

    def stop_all(self, *, wait: bool = False,
                 timeout: Optional[float] = None) -> int:
        procs = self.running()
        for p in procs:
            p.stop_requested = True
        if wait:
            deadline = time.time() + (timeout if timeout is not None
                                      else self.stop_grace_s + 8)
            for p in procs:
                th = self._threads.get(p.id)
                if th is not None:
                    th.join(max(0.0, deadline - time.time()))
        return len(procs)

    def running(self) -> list[ScanProcess]:
        with self._lock:
            return [p for p in self.processes if p.active]

    def active_count(self) -> int:
        return len(self.running())

    def all_processes(self) -> list[ScanProcess]:
        with self._lock:
            return list(self.processes)

    def clear_completed(self) -> None:
        with self._lock:
            self.processes = [p for p in self.processes if p.active]
            keep = {p.id for p in self.processes}
        for pid in [k for k in self._threads if k not in keep]:
            self._threads.pop(pid, None)
        self._notify(self.on_change, None)

    # ── worker ──────────────────────────────────────────────────────────
    def _notify(self, cb: Callable, *args: Any) -> None:
        try:
            cb(*args)
        except Exception:  # noqa: BLE001 — a UI callback must not kill a job
            log.exception("worker-pool callback failed")

    def _worker(self, proc: ScanProcess) -> None:
        data: Optional[dict] = None
        try:
            while not self._slots.acquire(timeout=self.POLL_S):
                if proc.stop_requested:
                    proc.status = "stopped"
                    proc.error = "stopped before it started"
                    return
            try:
                if proc.stop_requested:
                    proc.status = "stopped"
                    proc.error = "stopped before it started"
                    return
                self._run_child(proc)
            finally:
                self._slots.release()
            data = self._evaluate(proc)
        except Exception as e:  # noqa: BLE001 — never die silently
            log.exception("scan worker crashed")
            proc.status = "failed"
            proc.error = f"internal error: {type(e).__name__}: {e}"
        finally:
            proc.popen = None
            proc.ended_at = time.time()
            for f in proc.temp_files:
                with contextlib.suppress(OSError):
                    os.unlink(f)
            self._notify(self.on_complete, proc, data)
            self._notify(self.on_change, proc)

    def _run_child(self, proc: ScanProcess) -> None:
        try:
            if proc.env:
                popen = self._spawn(list(proc.argv), env_extra=dict(proc.env))
            else:
                popen = self._spawn(list(proc.argv))
        except Exception as e:  # noqa: BLE001
            proc.status = "failed"
            proc.error = f"could not start the scan: {e}"
            proc.stderr_full = f"{type(e).__name__}: {e}"
            return
        proc.popen = popen
        proc.status = "running"
        proc.started_at = time.time()
        self._notify(self.on_change, proc)
        deadline = (time.time() + proc.timeout) if proc.timeout else None
        out: Any = b""
        err: Any = b""
        while True:
            try:
                out, err = popen.communicate(timeout=self.POLL_S)
                break
            except subprocess.TimeoutExpired:
                pass
            timed_out = deadline is not None and time.time() > deadline
            if proc.stop_requested or timed_out:
                proc.timed_out = timed_out and not proc.stop_requested
                # Same thread that owns the pipes → no concurrent readers.
                terminate_scan(popen, self.stop_grace_s)
                with contextlib.suppress(Exception):
                    out, err = popen.communicate(timeout=2)
                break
        proc.exit_code = popen.returncode
        proc.stdout_full = _decode(out)
        proc.stderr_full = _decode(err)

    def _read_json(self, proc: ScanProcess) -> tuple[Optional[dict], str]:
        if not proc.json_out:
            return None, ""
        p = Path(proc.json_out)
        try:
            if not p.exists() or p.stat().st_size == 0:
                return None, "the scan wrote no JSON results"
            if p.stat().st_mtime < proc.submitted_at - 2:
                # a user-chosen --json path still holding an older scan
                return None, "the scan wrote no new JSON results"
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as e:
            return None, f"unreadable results JSON: {e}"
        if not isinstance(data, dict):
            return None, "results JSON is not a scan object"
        return data, ""

    def _evaluate(self, proc: ScanProcess) -> Optional[dict]:
        if proc.status == "failed":          # could not spawn
            return None
        if proc.stop_requested:
            proc.status = "stopped"
            proc.error = "stopped by user"
            data, _why = self._read_json(proc)   # partial result, if any
            return data
        if proc.timed_out:
            proc.status = "failed"
            proc.error = f"timed out after {proc.timeout:.0f}s"
            return None
        if proc.exit_code != 0:
            # The CLI writes its JSON before exiting 1 ("incomplete: a
            # requested check failed") or 130 ("interrupted"). Such results
            # are real but partial: keep them, never report success.
            data, _why = self._read_json(proc)
            if data is not None:
                proc.status = "incomplete"
                proc.error = (f"exit {proc.exit_code}: finished with errors — "
                              "results are incomplete (see notices)")
                return data
            proc.status = "failed"
            last = next((ln.strip() for ln in reversed(proc.stderr_full.splitlines())
                         if ln.strip()), "")
            proc.error = last[:160] if last else f"exit code {proc.exit_code}"
            return None
        data, why = self._read_json(proc)
        if proc.json_out and data is None:
            proc.status = "failed"
            proc.error = why
            return None
        proc.status = "done"
        return data


def job_details_text(proc: ScanProcess, extra_secrets: Iterable[str] = ()) -> Text:
    """Everything about one child scan, with secrets scrubbed."""
    secrets = proc.secrets() | set(extra_secrets)

    def clean(s: Any, limit: int = 32000) -> str:
        s = redact_text(s, secrets)
        if len(s) > limit:
            s = s[:limit] + "\n(…truncated…)"
        return sanitize(s)

    t = Text()
    style = {"failed": "bold red", "done": "bold green",
             "stopped": "bold yellow",
             "incomplete": "bold yellow"}.get(proc.status, "bold")
    t.append(proc.status.upper(), style)
    t.append(": " + sanitize(proc.action, single_line=True) + " on ")
    t.append(sanitize(proc.ip, single_line=True), "cyan")
    exit_str = str(proc.exit_code) if proc.exit_code is not None else "n/a"
    t.append(f"\nElapsed: {proc.elapsed:.1f}s    Exit code: {exit_str}", "dim")
    if proc.stop_requested and proc.active:
        t.append("\nStopping… (waiting for the scan to write partial results)",
                 "yellow")
    if proc.error:
        t.append("\nSummary: ", "bold")
        t.append(clean(proc.error, 500), "red")
    if proc.checks:
        t.append("\nAuthorized checks: ", "bold")
        t.append(", ".join(sanitize(c, single_line=True) for c in proc.checks),
                 "yellow")
    t.append("\n\nCOMMAND\n", "bold")
    t.append(display_command(proc.argv), "#79c0ff")
    if proc.stderr_full.strip():
        t.append("\n\nSTDERR\n", "bold")
        t.append(clean(proc.stderr_full), "#ff7b72")
    if proc.stdout_full.strip():
        t.append("\n\nSTDOUT\n", "bold")
        t.append(clean(proc.stdout_full), "#8b949e")
    if not proc.stderr_full.strip() and not proc.stdout_full.strip():
        t.append("\n\n(no output captured)", "dim")
    return t


def _new_temp_json(tag: str) -> str:
    fd, path = tempfile.mkstemp(prefix=f"explotica-tui-{tag}-", suffix=".json")
    os.close(fd)
    return path


# ════════════════════════════════════════════════════════════════════════
#  Textual screens + app — defined on first access (see module docstring)
# ════════════════════════════════════════════════════════════════════════
_TEXTUAL_EXPORTS = (
    "ExploticaTUI", "CommandModal", "ConfirmModal", "InfoModal",
    "HostActionModal", "ScanSetupScreen", "CommandPaletteModal",
    "ScanHistoryModal", "HelpModal", "ErrorModal", "StopScanModal",
    "SCREEN_CLASSES",
)


def __getattr__(name: str) -> Any:   # PEP 562
    if name in _TEXTUAL_EXPORTS:
        _define_textual_classes()
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _define_textual_classes() -> None:  # noqa: C901 — one cohesive UI layer
    if "ExploticaTUI" in globals():
        return
    from textual import on
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical, VerticalScroll
    from textual.message import Message
    from textual.screen import ModalScreen
    from textual.widgets import (Button, Checkbox, DataTable, Footer, Header,
                                 Input, OptionList, RadioButton, RadioSet,
                                 Static, TabbedContent, TabPane)
    from textual.widgets.option_list import Option

    # ── generic modals ──────────────────────────────────────────────────
    class CommandModal(ModalScreen[Optional[str]]):
        """Prompt for one value. Returns the text, or None on Esc."""
        CSS = """
        CommandModal { align: center middle; }
        #cmd-box { background: $surface; border: thick $primary;
                   padding: 1 2; width: 90%; max-width: 90; height: auto; }
        #cmd-title { margin-bottom: 1; }
        """
        BINDINGS = [Binding("escape", "dismiss(None)", "Cancel")]

        def __init__(self, title: str, placeholder: str = "",
                     default: str = "", *, password: bool = False,
                     help_text: str = "") -> None:
            super().__init__()
            self.title_text = title
            self.placeholder = placeholder
            self.default = default
            self.password = password
            self.help_text = help_text

        def compose(self) -> ComposeResult:
            with Vertical(id="cmd-box"):
                yield Static(Text(self.title_text, style="bold"), id="cmd-title")
                if self.help_text:
                    yield Static(Text(self.help_text, style="dim"))
                yield Input(value=self.default, placeholder=self.placeholder,
                            password=self.password, id="cmd-input")

        def on_mount(self) -> None:
            self.query_one("#cmd-input", Input).focus()

        @on(Input.Submitted, "#cmd-input")
        def _submitted(self, event: Input.Submitted) -> None:
            event.stop()
            self.dismiss(event.value)

    class ConfirmModal(ModalScreen[bool]):
        """Yes/no. Cancel has focus, so a stray Enter never confirms."""
        CSS = """
        ConfirmModal { align: center middle; }
        #confirm-box { background: $surface; border: thick $warning;
                       padding: 1 2; width: 90%; max-width: 96; height: auto;
                       max-height: 90%; }
        #confirm-title { margin-bottom: 1; }
        #confirm-body { height: auto; max-height: 24; }
        #confirm-buttons { height: auto; margin-top: 1; }
        #confirm-buttons Button { margin: 0 1; }
        """
        BINDINGS = [Binding("escape,n", "cancel", "Cancel"),
                    Binding("y", "confirm", "Confirm")]

        def __init__(self, title: str, body: Text | str, *,
                     confirm_label: str = "Confirm", danger: bool = False):
            super().__init__()
            self.title_text = title
            self.body = body if isinstance(body, Text) else Text(str(body))
            self.confirm_label = confirm_label
            self.danger = danger

        def compose(self) -> ComposeResult:
            with Vertical(id="confirm-box"):
                yield Static(Text(self.title_text, style="bold"),
                             id="confirm-title")
                with VerticalScroll(id="confirm-body"):
                    yield Static(self.body)
                with Horizontal(id="confirm-buttons"):
                    yield Button(f"{self.confirm_label} (y)", id="confirm-yes",
                                 variant="error" if self.danger else "primary")
                    yield Button("Cancel (n/Esc)", id="confirm-no")

        def on_mount(self) -> None:
            self.query_one("#confirm-no", Button).focus()

        @on(Button.Pressed)
        def _pressed(self, event: Button.Pressed) -> None:
            event.stop()
            self.dismiss(event.button.id == "confirm-yes")

        def action_confirm(self) -> None:
            self.dismiss(True)

        def action_cancel(self) -> None:
            self.dismiss(False)

    class InfoModal(ModalScreen[None]):
        """Read-only scrollable message (errors, listnet output, …)."""
        CSS = """
        InfoModal { align: center middle; }
        #info-box { background: $surface; border: thick $primary;
                    padding: 1 2; width: 90%; max-width: 110; height: auto;
                    max-height: 90%; }
        #info-body { height: auto; max-height: 30; }
        """
        BINDINGS = [Binding("escape,q,enter", "dismiss(None)", "Close")]

        def __init__(self, title: str, body: Text | str, *,
                     error: bool = False) -> None:
            super().__init__()
            self.title_text = title
            self.body = body if isinstance(body, Text) else Text(str(body))
            self.error = error

        def compose(self) -> ComposeResult:
            with Vertical(id="info-box"):
                yield Static(Text(self.title_text,
                                  style="bold red" if self.error else "bold"))
                with VerticalScroll(id="info-body"):
                    yield Static(self.body)
                yield Static(Text("Esc / Enter to close", style="dim"))

    # ── per-host action menu ────────────────────────────────────────────
    class HostActionModal(ModalScreen[Optional[tuple]]):
        """Pick a per-host action. Returns (label, flags-or-None) or None."""
        CSS = """
        HostActionModal { align: center middle; }
        #action-box { background: $surface; border: thick $accent;
                      padding: 1 2; width: 90%; max-width: 96; height: 90%;
                      max-height: 32; }
        #action-list { height: 1fr; }
        """
        BINDINGS = [Binding("escape", "dismiss(None)", "Cancel")]

        def __init__(self, target: str, hostname: str, actions: list[dict],
                     cfg_path: str) -> None:
            super().__init__()
            self.target = target
            self.hostname = hostname
            self.actions = actions
            self.cfg_path = cfg_path

        def compose(self) -> ComposeResult:
            title = Text("🎯 Scan actions for ")
            title.append(sanitize(self.target, single_line=True, max_len=80),
                         "bold cyan")
            if self.hostname:
                title.append("  (" + sanitize(self.hostname, single_line=True,
                                              max_len=60) + ")", "dim")
            with Vertical(id="action-box"):
                yield Static(title, id="action-title")
                yield Static(Text("Press the action's key, or ↑/↓ + Enter. "
                                  "Esc cancels.", style="dim"))
                yield OptionList(id="action-list")
                yield Static(Text("presets: " + self.cfg_path, style="dim"))

        def on_mount(self) -> None:
            ol = self.query_one("#action-list", OptionList)
            if not self.actions:
                ol.add_option(Option(Text("No actions configured — edit "
                                          + self.cfg_path, style="red"),
                                     disabled=True))
            for i, a in enumerate(self.actions):
                prompt = Text()
                prompt.append(f" {a['key']} ", "bold reverse")
                prompt.append("  " + sanitize(a["label"], single_line=True))
                if a.get("description"):
                    prompt.append("\n      " + sanitize(a["description"],
                                                       single_line=True),
                                  "dim")
                ol.add_option(Option(prompt, id=str(i)))
            if self.actions:
                ol.highlighted = 0
            ol.focus()

        def on_key(self, event) -> None:
            ch = event.character
            if not ch or not ch.isprintable() or ch.isspace():
                return
            for a in self.actions:
                if a["key"] == ch:
                    event.stop()
                    event.prevent_default()
                    self._choose(a)
                    return

        @on(OptionList.OptionSelected, "#action-list")
        def _selected(self, event: OptionList.OptionSelected) -> None:
            event.stop()
            if event.option.id is not None:
                self._choose(self.actions[int(event.option.id)])

        def _choose(self, a: dict) -> None:
            flags = list(a["flags"]) if a.get("flags") is not None else None
            self.dismiss((a["label"], flags))

    # ── stop picker ─────────────────────────────────────────────────────
    class StopScanModal(ModalScreen[Optional[str]]):
        """Pick a running scan to stop (or all). Returns id / '__all__'."""
        CSS = """
        StopScanModal { align: center middle; }
        #stop-box { background: $surface; border: thick $error;
                    padding: 1 2; width: 90%; max-width: 96; height: auto;
                    max-height: 80%; }
        #stop-list { height: auto; max-height: 20; }
        """
        BINDINGS = [Binding("escape", "dismiss(None)", "Cancel")]

        def __init__(self, procs: list[ScanProcess]) -> None:
            super().__init__()
            self.procs = procs

        def compose(self) -> ComposeResult:
            with Vertical(id="stop-box"):
                yield Static(Text("■ Stop which scan?", style="bold"))
                yield Static(Text("The scan is asked to stop gracefully and "
                                  "writes partial results.", style="dim"))
                yield OptionList(id="stop-list")

        def on_mount(self) -> None:
            ol = self.query_one("#stop-list", OptionList)
            for p in self.procs:
                t = Text()
                t.append(f"{p.status:<8}", "yellow")
                t.append(sanitize(p.ip, single_line=True, max_len=30), "cyan")
                t.append("  " + sanitize(p.action, single_line=True, max_len=40))
                t.append(f"  ({p.elapsed:.0f}s)", "dim")
                ol.add_option(Option(t, id=p.id))
            if len(self.procs) > 1:
                ol.add_option(Option(Text(f"Stop ALL {len(self.procs)} scans",
                                          style="bold red"), id="__all__"))
            ol.highlighted = 0
            ol.focus()

        @on(OptionList.OptionSelected, "#stop-list")
        def _selected(self, event: OptionList.OptionSelected) -> None:
            event.stop()
            self.dismiss(event.option.id)

    # ── Scan Setup ──────────────────────────────────────────────────────
    class ScanSetupScreen(ModalScreen[Optional[dict]]):
        """Every scan option as a widget. Returns the form dict or None."""
        CSS = """
        ScanSetupScreen { align: center middle; }
        #setup-box { background: $surface; border: thick $accent;
                     padding: 0 1; width: 100%; max-width: 104;
                     height: 100%; }
        .setup-section { color: $accent; text-style: bold; margin-top: 1; }
        .setup-grid { layout: grid; grid-size: 2; grid-gutter: 0 1;
                      height: auto; }
        #cmd-preview { background: $boost; padding: 0 1; margin-top: 1;
                       height: auto; }
        #setup-errors { height: auto; }
        #setup-buttons { height: auto; margin: 1 0; }
        #setup-buttons Button { margin: 0 1; }
        """
        BINDINGS = [Binding("escape", "cancel", "Cancel"),
                    Binding("ctrl+r", "run", "Run scan")]

        def __init__(self, default_target: str = "", *,
                     safe_mode: bool = False, scans_dir: str = "scans") -> None:
            super().__init__()
            self.default_target = default_target
            self.safe_mode = safe_mode
            self.scans_dir = scans_dir

        @staticmethod
        def _section(title: str) -> Static:
            return Static(Text(title), classes="setup-section")

        def _radio_set(self, rid: str, choices: Sequence[tuple]) -> RadioSet:
            return RadioSet(*(RadioButton(Text(c[1]), id=c[0],
                                          value=(c[0] == SETUP_DEFAULTS[rid]))
                              for c in choices), id=rid)

        def compose(self) -> ComposeResult:
            with VerticalScroll(id="setup-box"):
                yield Static(Text("🛰  Scan Setup", style="bold"))
                yield Static(Text("Each option maps to an explotica flag — the "
                                  "exact command is shown at the bottom. "
                                  "Ctrl+R runs, Esc cancels.", style="dim"))
                yield self._section("TARGET")
                yield RadioSet(*(RadioButton(Text(label), id=rid,
                                             value=(rid == "rb-cidr"))
                                 for rid, label in SETUP_TARGET_TYPES),
                               id="target-type")
                yield Input(value=self.default_target,
                            placeholder="e.g. 192.168.1.0/24, 10.0.0.5, "
                                        "example.com",
                            id="target-input")
                yield self._section("PORTS")
                yield self._radio_set("port-range", SETUP_PORT_CHOICES)
                yield Input(placeholder="custom ports, e.g. 22,80,443 or 1-1024",
                            id="custom-ports")
                yield self._section("SPEED")
                yield self._radio_set("speed-mode", SETUP_SPEEDS)
                yield self._section("PROFILE")
                yield self._radio_set("profile", SETUP_PROFILES)
                yield self._section("MODULES (Profile = Custom)  "
                                    "· yellow = active · red = intrusive")
                with Vertical(id="modules-grid", classes="setup-grid"):
                    for cid, flag, label, default in SETUP_MODULES:
                        yield Checkbox(self._tier_label(flag, label),
                                       value=default, id=cid, compact=True)
                yield self._section("UDP (advanced — any of these implies "
                                    "udp-probe)")
                for cid, flag, label, default, sec in SETUP_TOGGLES:
                    if sec == "udp":
                        yield Checkbox(self._tier_label(flag, label),
                                       value=default, id=cid, compact=True)
                yield from self._inputs("udp")
                yield self._section("CREDENTIALS (optional — never shown in "
                                    "clear)")
                yield from self._inputs("creds")
                for cid, _flag, label, default, sec in SETUP_TOGGLES:
                    if sec == "creds":
                        yield Checkbox(Text(label), value=default, id=cid,
                                       compact=True)
                yield self._section("COMPLIANCE & EXTRAS")
                yield from self._inputs("extras")
                yield self._section("SCAN OPTIONS")
                for cid, _flag, label, default, sec in SETUP_TOGGLES:
                    if sec == "options":
                        val = self.safe_mode if cid == "cb-safe-mode" else default
                        yield Checkbox(Text(label), value=val, id=cid,
                                       compact=True)
                yield self._section("OUTPUTS")
                for cid, label, default in SETUP_OUTPUTS:
                    yield Checkbox(Text(label), value=default, id=cid,
                                   compact=True)
                yield self._section("EQUIVALENT COMMAND")
                yield Static("", id="cmd-preview")
                yield Static("", id="setup-errors")
                with Horizontal(id="setup-buttons"):
                    yield Button("▶ Run scan (Ctrl+R)", id="btn-run",
                                 variant="success")
                    yield Button("Cancel (Esc)", id="btn-cancel")

        @staticmethod
        def _tier_label(flag: str, label: str) -> Text:
            from ..safety_kit.safety import ACTIVE_CHECKS, INTRUSIVE_CHECKS
            dest = flag.lstrip("-").replace("-", "_")
            if dest in INTRUSIVE_CHECKS:
                return Text(label, style="red")
            if dest in ACTIVE_CHECKS:
                return Text(label, style="yellow")
            return Text(label)

        def _inputs(self, section: str):
            for iid, _flag, ph, secret, sec in SETUP_VALUE_INPUTS:
                if sec == section:
                    yield Input(placeholder=ph, password=secret, id=iid)

        def on_mount(self) -> None:
            self._sync_modules_enabled()
            self._update_preview()
            self.query_one("#target-input", Input).focus()

        def _radio(self, rid: str) -> str:
            try:
                rs = self.query_one(f"#{rid}", RadioSet)
                if rs.pressed_button is not None and rs.pressed_button.id:
                    return rs.pressed_button.id
            except Exception:  # noqa: BLE001
                pass
            return SETUP_DEFAULTS.get(rid, "")

        def collect_form(self) -> dict:
            return {
                "target_type": self._radio("target-type"),
                "target": self.query_one("#target-input", Input).value,
                "ports": self._radio("port-range"),
                "custom_ports": self.query_one("#custom-ports", Input).value,
                "speed": self._radio("speed-mode"),
                "profile": self._radio("profile"),
                "checked": {cb.id for cb in self.query(Checkbox)
                            if cb.value and cb.id},
                "values": {i.id: i.value for i in self.query(Input) if i.id},
            }

        def _sync_modules_enabled(self) -> None:
            custom = self._radio("profile") == "rb-custom-profile"
            grid = self.query_one("#modules-grid")
            grid.disabled = not custom

        def _update_preview(self) -> None:
            form = self.collect_form()
            save = "cb-out-json" in form["checked"]
            stamp = "<timestamp>"
            json_out = (f"{self.scans_dir}/tui-{stamp}.json" if save
                        else "<temp>.json")
            html_out = (f"{self.scans_dir}/tui-{stamp}.html"
                        if "cb-out-html" in form["checked"] else None)
            argv = build_setup_argv(form, json_out=json_out, html_out=html_out)
            if self.safe_mode and "--safe-mode" not in argv:
                argv.append("--safe-mode")
            argv, secret_env = externalize_secrets(argv)
            preview = Text(display_command(argv), style="#79c0ff")
            if secret_env:
                preview.append("\n+ credentials passed in the environment ("
                               + ", ".join(secret_env) + "), never on the "
                               "command line", "dim")
            extras = [name for cid, name in (("cb-out-pdf", "PDF"),
                                             ("cb-out-md", "Markdown"),
                                             ("cb-out-dashboard", "dashboard"))
                      if cid in form["checked"]]
            if extras:
                preview.append("\n+ written by the TUI when the scan finishes: "
                               + ", ".join(extras), "dim")
            self.query_one("#cmd-preview", Static).update(preview)
            errs = validate_setup(form)
            note = Text()
            if errs:
                for e in errs:
                    note.append("✗ " + e + "\n", "bold red")
            else:
                try:
                    checks = check_child_argv(argv)
                    if checks:
                        note.append(f"⚠ {len(checks)} active/intrusive check(s)"
                                    " — you'll be asked to confirm.", "yellow")
                    else:
                        note.append("✓ passive scan — no authorization "
                                    "prompt needed.", "green")
                except ValueError as e:
                    note.append("✗ " + sanitize(e, single_line=True), "bold red")
            self.query_one("#setup-errors", Static).update(note)

        def on_input_changed(self, event: Input.Changed) -> None:
            event.stop()
            self._update_preview()

        def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
            event.stop()
            self._update_preview()

        def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
            event.stop()
            if event.radio_set.id == "profile":
                self._sync_modules_enabled()
            self._update_preview()

        def action_run(self) -> None:
            form = self.collect_form()
            errs = validate_setup(form)
            if errs:
                self._update_preview()
                self.app.notify(errs[0], severity="error", markup=False,
                                timeout=6)
                return
            self.dismiss(form)

        def action_cancel(self) -> None:
            self.dismiss(None)

        @on(Button.Pressed)
        def _pressed(self, event: Button.Pressed) -> None:
            event.stop()
            if event.button.id == "btn-run":
                self.action_run()
            elif event.button.id == "btn-cancel":
                self.action_cancel()

    # ── Command palette ─────────────────────────────────────────────────
    class CommandPaletteModal(ModalScreen[Optional[str]]):
        """Filterable list of every action. Returns the action name."""
        CSS = """
        CommandPaletteModal { align: center middle; }
        #palette-box { background: $surface; border: thick $accent;
                       padding: 1 2; width: 90%; max-width: 90; height: 90%;
                       max-height: 30; }
        #palette-list { height: 1fr; }
        """
        BINDINGS = [Binding("escape", "dismiss(None)", "Cancel"),
                    Binding("down", "cursor_down", show=False),
                    Binding("up", "cursor_up", show=False)]

        def compose(self) -> ComposeResult:
            with Vertical(id="palette-box"):
                yield Static(Text.assemble(("🎯 Command palette", "bold"),
                                           ("   type to filter · ↑/↓ · Enter",
                                            "dim")))
                yield Input(placeholder="search…", id="palette-input")
                yield OptionList(id="palette-list")

        def on_mount(self) -> None:
            self._refresh_list("")
            self.query_one("#palette-input", Input).focus()

        def _refresh_list(self, query: str) -> None:
            ol = self.query_one("#palette-list", OptionList)
            ol.clear_options()
            q = query.strip().lower()
            for name, label, desc in PALETTE_ENTRIES:
                if q and q not in name and q not in label.lower() \
                        and q not in desc.lower():
                    continue
                prompt = Text(label)
                if desc:
                    prompt.append("   " + desc, "dim")
                ol.add_option(Option(prompt, id=name))
            if ol.option_count:
                ol.highlighted = 0

        @on(Input.Changed, "#palette-input")
        def _changed(self, event: Input.Changed) -> None:
            event.stop()
            self._refresh_list(event.value)

        @on(Input.Submitted, "#palette-input")
        def _submitted(self, event: Input.Submitted) -> None:
            event.stop()
            opt = self.query_one("#palette-list", OptionList).highlighted_option
            self.dismiss(opt.id if opt is not None else None)

        @on(OptionList.OptionSelected, "#palette-list")
        def _selected(self, event: OptionList.OptionSelected) -> None:
            event.stop()
            self.dismiss(event.option.id)

        def action_cursor_down(self) -> None:
            self.query_one("#palette-list", OptionList).action_cursor_down()

        def action_cursor_up(self) -> None:
            self.query_one("#palette-list", OptionList).action_cursor_up()

    # ── Scan history ────────────────────────────────────────────────────
    class ScanHistoryModal(ModalScreen[Optional[str]]):
        """Browse scans/*.json and pick one. Returns its path."""
        CSS = """
        ScanHistoryModal { align: center middle; }
        #history-box { background: $surface; border: thick $accent;
                       padding: 1 2; width: 95%; max-width: 120; height: 90%;
                       max-height: 30; }
        #history-table { height: 1fr; }
        """
        BINDINGS = [Binding("escape,q", "dismiss(None)", "Cancel"),
                    Binding("r", "toggle_sort", "Sort recent/risk")]

        def __init__(self, scans_dir: str = "scans") -> None:
            super().__init__()
            self.scans_dir = scans_dir
            self._sort = "recent"
            self._paths: list[str] = []

        def compose(self) -> ComposeResult:
            with Vertical(id="history-box"):
                yield Static(Text.assemble(
                    ("📜 Scan history", "bold"),
                    ("   Enter = open · r = sort by recent/risk · Esc = close",
                     "dim")))
                yield DataTable(id="history-table", cursor_type="row",
                                zebra_stripes=True)

        def on_mount(self) -> None:
            t = self.query_one("#history-table", DataTable)
            t.add_columns("#", "Target", "Up/Hosts", "Open", "CVEs", "When",
                          "File")
            self._reload()
            t.focus()

        def _reload(self) -> None:
            from .scan_history import list_scans
            t = self.query_one("#history-table", DataTable)
            t.clear()
            self._paths = []
            try:
                metas = list_scans(self.scans_dir, sort=self._sort)
            except OSError as e:
                t.add_row("—", _txt(f"cannot list {self.scans_dir}: {e}"),
                          "", "", "", "", "")
                return
            if not metas:
                t.add_row("—", Text(f"no saved scans in {self.scans_dir}/",
                                    style="dim"), "", "", "", "", "")
                return
            for i, m in enumerate(metas, 1):
                self._paths.append(str(m.path))
                if not m.ok:
                    t.add_row(str(i), Text("corrupt / unreadable", style="red"),
                              "-", "-", "-", m.age,
                              _txt(m.name, single_line=True, max_len=40))
                    continue
                tgt, hosts, ports, cves, age, name = m.row()
                t.add_row(str(i), _txt(tgt, single_line=True, max_len=40),
                          hosts, ports, cves, age,
                          _txt(name, single_line=True, max_len=40))

        def action_toggle_sort(self) -> None:
            self._sort = "risk" if self._sort != "risk" else "recent"
            self._reload()
            self.app.notify(f"Sorted by {self._sort}", timeout=2)

        @on(DataTable.RowSelected, "#history-table")
        def _selected(self, event: DataTable.RowSelected) -> None:
            event.stop()
            idx = event.cursor_row
            if 0 <= idx < len(self._paths):
                self.dismiss(self._paths[idx])

    # ── Job details (a.k.a. error modal) ────────────────────────────────
    class ErrorModal(ModalScreen[None]):
        """Full details of one child scan: command (redacted), exit code,
        stderr/stdout. Can copy the (redacted) command or stop the scan."""
        CSS = """
        ErrorModal { align: center middle; }
        #err-box { background: $surface; border: thick $error;
                   padding: 1 2; width: 95%; max-width: 120; height: 90%; }
        #err-body { height: 1fr; }
        #err-buttons { height: auto; }
        #err-buttons Button { margin: 0 1; }
        """
        BINDINGS = [Binding("escape,q", "dismiss(None)", "Close"),
                    Binding("c", "copy_cmd", "Copy command"),
                    Binding("x", "stop_job", "Stop scan")]

        def __init__(self, proc: ScanProcess,
                     extra_secrets: Iterable[str] = ()) -> None:
            super().__init__()
            self.proc = proc
            self.extra_secrets = set(extra_secrets)

        def compose(self) -> ComposeResult:
            with Vertical(id="err-box"):
                with VerticalScroll(id="err-body"):
                    yield Static(job_details_text(self.proc, self.extra_secrets),
                                 id="err-text")
                with Horizontal(id="err-buttons"):
                    yield Button("Close (Esc)", id="err-close")
                    yield Button("Copy command (c)", id="err-copy")
                    if self.proc.active:
                        yield Button("Stop scan (x)", id="err-stop",
                                     variant="error")

        @on(Button.Pressed)
        def _pressed(self, event: Button.Pressed) -> None:
            event.stop()
            if event.button.id == "err-close":
                self.dismiss(None)
            elif event.button.id == "err-copy":
                self.action_copy_cmd()
            elif event.button.id == "err-stop":
                self.action_stop_job()

        def action_copy_cmd(self) -> None:
            try:
                self.app.copy_to_clipboard(display_command(self.proc.argv))
                self.app.notify("Command copied (credentials masked).",
                                timeout=3, markup=False)
            except Exception as e:  # noqa: BLE001
                self.app.notify(f"Copy failed: {e}", severity="error",
                                timeout=4, markup=False)

        def action_stop_job(self) -> None:
            stop = getattr(self.app, "stop_job", None)
            if stop is not None and self.proc.active:
                stop(self.proc.id)
                self.query_one("#err-text", Static).update(
                    job_details_text(self.proc, self.extra_secrets))

    # ── Help ────────────────────────────────────────────────────────────
    class HelpModal(ModalScreen[None]):
        CSS = """
        HelpModal { align: center middle; }
        #help-box { background: $surface; border: thick $primary;
                    padding: 1 2; width: 95%; max-width: 100; height: 90%; }
        """
        BINDINGS = [Binding("escape,q,question_mark", "dismiss(None)", "Close")]

        def __init__(self, body: Text) -> None:
            super().__init__()
            self.body = body

        def compose(self) -> ComposeResult:
            with VerticalScroll(id="help-box"):
                yield Static(self.body)

    # ── Messages (worker threads → app loop; post_message is thread-safe)
    class PoolChanged(Message):
        pass

    class JobFinished(Message):
        def __init__(self, proc: ScanProcess, data: Optional[dict]) -> None:
            super().__init__()
            self.proc = proc
            self.data = data

    class Toast(Message):
        def __init__(self, text: str, severity: str = "information",
                     timeout: float = 5.0) -> None:
            super().__init__()
            self.text = text
            self.severity = severity
            self.timeout = timeout

    class ShowInfo(Message):
        def __init__(self, title: str, body: Text, error: bool = False) -> None:
            super().__init__()
            self.title = title
            self.body = body
            self.error = error

    # ════════════════════════════════════════════════════════════════════
    #  Main app
    # ════════════════════════════════════════════════════════════════════
    class ExploticaTUI(App):
        CSS = """
        Screen { background: #0d1117; }
        Header { background: #161b22; color: #58a6ff; }
        Footer { background: #161b22; }
        DataTable { background: #161b22; }
        #left-column { width: 1fr; }
        #right-column { width: 45%; border-left: solid #30363d; }
        #detail-pane { background: #161b22; padding: 0 1; height: 2fr; }
        #process-pane { background: #0d1117; border-top: solid #30363d;
                        height: 1fr; }
        #proc-summary { height: auto; padding: 0 1; }
        #proc-table { height: 1fr; }
        #compliance-view, #extra-view { padding: 0 1; }
        #status-bar { background: #161b22; color: #8b949e; padding: 0 1;
                      height: 1; }
        """

        BINDINGS = [
            Binding("q", "quit", "Quit"),
            Binding("?", "show_help", "Help"),
            Binding("/", "search", "Filter"),
            Binding("escape", "clear_search", "Clear filter", show=False),
            # selection + per-host scans (Enter on a host = action menu)
            Binding("space", "toggle_select", "Select", show=False),
            Binding("asterisk", "select_all", "Select all", show=False),
            Binding("n", "clear_selection", "Clear selection", show=False),
            Binding("R", "rescan", "Rescan"),
            Binding("B", "bulk_action", "Bulk rescan", show=False),
            Binding("g", "config_host", "Host flags", show=False),
            # scans
            Binding("S", "open_setup", "Setup"),
            Binding("s", "scan", "Quick scan", show=False),
            Binding("x", "stop_scan", "Stop"),
            Binding("M", "toggle_safe_mode", "Safe mode"),
            Binding("ctrl+k", "open_palette", "Palette"),
            Binding("P", "open_palette", "Palette", show=False),
            # files
            Binding("l", "load", "Load", show=False),
            Binding("L", "history", "History"),
            Binding("ctrl+s", "save", "Save as", show=False),
            Binding("r", "report", "Report", show=False),
            Binding("d", "dashboard", "Dashboard", show=False),
            # whole-scan actions (re-enrich via --from-json)
            Binding("v", "verify", "Verify probes", show=False),
            Binding("c", "sshcreds", "SSH creds scan", show=False),
            Binding("W", "winrm", "WinRM scan", show=False),
            Binding("a", "ad", "AD enum", show=False),
            Binding("A", "asrep", "AS-REP roast", show=False),
            Binding("f", "fuzz", "Web fuzz", show=False),
            Binding("D", "defcreds", "Default creds", show=False),
            Binding("t", "takeover", "Takeover", show=False),
            Binding("C", "cloud", "Cloud assets", show=False),
            Binding("p", "priorities", "Priorities", show=False),
            Binding("m", "compliance", "Compliance", show=False),
            Binding("e", "extra", "Extra/notices", show=False),
            # diagnostics
            Binding("E", "show_last_error", "Last scan details", show=False),
            Binding("G", "edit_actions_cfg", "Reload actions", show=False),
            Binding("ctrl+l", "clear_process_log", "Clear finished",
                    show=False),
            # tabs
            Binding("1", "switch_tab('hosts')", "Hosts", show=False),
            Binding("2", "switch_tab('cves')", "CVEs", show=False),
            Binding("3", "switch_tab('ports')", "Ports", show=False),
            Binding("4", "switch_tab('exploits')", "Exploits", show=False),
            Binding("5", "switch_tab('compliance')", "Compliance tab",
                    show=False),
            Binding("6", "switch_tab('extra')", "Extra tab", show=False),
        ]

        def __init__(self, scan_data: Optional[dict] = None,
                     scan_path: Optional[str] = None, *,
                     load_error: Optional[str] = None,
                     spawner: Optional[Callable] = None,
                     scans_dir: str = "scans",
                     max_concurrent: int = 4,
                     stop_grace_s: float = 10.0) -> None:
            super().__init__()
            self.scan_data: dict = {}
            self.scan_path: Optional[str] = None
            self.hosts: list[dict] = []
            self._host_by_ip: dict[str, dict] = {}
            if scan_data is not None:
                try:
                    self.scan_data = normalize_scan(scan_data)
                    self.scan_path = str(scan_path) if scan_path else None
                except ScanLoadError as e:
                    load_error = load_error or str(e)
            self._rebuild_host_index()
            self.selected_hosts: set[str] = set()
            self.per_host_config: dict[str, list[str]] = {}
            self.filter_text = ""
            self.safe_mode = False
            self._generation = 0
            self._load_error = load_error
            self._scans_dir = scans_dir
            self._secrets: set[str] = set()
            self._temp_files: set[str] = set()
            self._dashboard: Optional[subprocess.Popen] = None
            # In-process network spider: stoppable via `x`, quit, exit.
            self._spider_stop: Optional[threading.Event] = None
            self._dashboard_port: int = 8765
            self._dashboard_log: Optional[str] = None
            self._shut_down = False
            self.host_actions, self._action_warnings = load_actions_checked()
            self.pool = WorkerPool(
                on_change=lambda *_a: self._post(PoolChanged()),
                on_complete=lambda proc, data: self._post(JobFinished(proc, data)),
                spawner=spawner, max_concurrent=max_concurrent,
                stop_grace_s=stop_grace_s,
            )

        # ── plumbing ────────────────────────────────────────────────────
        def _post(self, message: Message) -> None:
            """Thread-safe hand-off to the UI loop (no-op once closed)."""
            try:
                self.post_message(message)
            except RuntimeError:
                pass

        def _toast(self, text: str, severity: str = "information",
                   timeout: float = 5.0) -> None:
            """Notify with secrets masked and markup off (text may be
            untrusted)."""
            msg = sanitize(redact_text(text, self._secrets), max_len=400)
            try:
                self.notify(msg, severity=severity, timeout=timeout,
                            markup=False)
            except Exception:  # noqa: BLE001 — never crash on a toast
                log.debug("notify failed", exc_info=True)

        @property
        def scan_loaded(self) -> bool:
            return bool(self.scan_data)

        def _rebuild_host_index(self) -> None:
            self.hosts = sorted(self.scan_data.get("hosts") or [],
                                key=host_sort_key)
            self._host_by_ip = {h["ip"]: h for h in self.hosts}

        # ── layout ──────────────────────────────────────────────────────
        def compose(self) -> ComposeResult:
            yield Header()
            with TabbedContent(id="tabs", initial="hosts"):
                with TabPane("Hosts", id="hosts"):
                    with Horizontal():
                        with Vertical(id="left-column"):
                            yield Input(placeholder="filter (IP, hostname, "
                                                    "CVE)…  Enter = back to "
                                                    "table", id="search")
                            yield DataTable(id="host-table", cursor_type="row",
                                            zebra_stripes=True)
                        with Vertical(id="right-column"):
                            with VerticalScroll(id="detail-pane"):
                                yield Static("", id="detail-body")
                            with Vertical(id="process-pane"):
                                yield Static("", id="proc-summary")
                                yield DataTable(id="proc-table",
                                                cursor_type="row")
                with TabPane("CVEs", id="cves"):
                    yield DataTable(id="cve-table", cursor_type="row",
                                    zebra_stripes=True)
                with TabPane("Ports", id="ports"):
                    yield DataTable(id="port-table", cursor_type="row",
                                    zebra_stripes=True)
                with TabPane("Exploits", id="exploits"):
                    yield DataTable(id="exploit-table", cursor_type="row",
                                    zebra_stripes=True)
                with TabPane("Compliance", id="compliance"):
                    with VerticalScroll(id="compliance-view"):
                        yield Static("", id="compliance-body")
                with TabPane("Extra", id="extra"):
                    with VerticalScroll(id="extra-view"):
                        yield Static("", id="extra-body")
            yield Static("", id="status-bar")
            yield Footer()

        def on_mount(self) -> None:
            self.host_table = self.query_one("#host-table", DataTable)
            self.cve_table = self.query_one("#cve-table", DataTable)
            self.port_table = self.query_one("#port-table", DataTable)
            self.exploit_table = self.query_one("#exploit-table", DataTable)
            self.proc_table = self.query_one("#proc-table", DataTable)
            self.host_table.add_columns("Sel", "Cfg", "IP", "Hostname",
                                        "Vendor", "Open", "CVEs", "Worst")
            self.cve_table.add_columns("CVE", "Severity", "CVSS", "EPSS",
                                       "KEV", "Hosts")
            self.port_table.add_columns("Port", "Service", "Product/Version",
                                        "Hosts", "CVEs")
            self.exploit_table.add_columns("EDB-ID", "Host", "Port", "Title",
                                           "Type", "Platform")
            for label, key in (("", "st"), ("Target", "target"),
                               ("Action", "action"), ("Time", "time"),
                               ("Result", "result")):
                self.proc_table.add_column(label, key=key)
            self._proc_cells: dict[str, tuple] = {}
            self._refresh_all()
            self.host_table.focus()
            self.set_interval(1.0, self._refresh_tracker)
            for w in self._action_warnings:
                self._toast(f"actions.json: {w}", "warning", 8)
            if self._load_error:
                self.push_screen(InfoModal(
                    "Could not open the scan file",
                    Text(sanitize(self._load_error)
                         + "\n\nThe TUI started empty. Press S for Scan Setup,"
                           " L for History or l to load another file."),
                    error=True))

        def on_unmount(self) -> None:
            self.shutdown_children()

        def shutdown_children(self) -> None:
            """Stop child scans + dashboard, delete temp files. Idempotent."""
            if self._shut_down:
                return
            self._shut_down = True
            if self._spider_stop is not None:
                self._spider_stop.set()
            try:
                self.pool.stop_all(wait=True,
                                   timeout=self.pool.stop_grace_s + 8)
            except Exception:  # noqa: BLE001
                log.exception("stopping child scans failed")
            self._stop_dashboard()
            for f in list(self._temp_files):
                with contextlib.suppress(OSError):
                    os.unlink(f)
            self._temp_files.clear()

        # ── refresh everything ──────────────────────────────────────────
        def _refresh_all(self, keep_cursor: bool = True) -> None:
            self._refresh_title()
            self._populate_hosts(keep_cursor=keep_cursor)
            self._populate_cves()
            self._populate_ports()
            self._populate_exploits()
            self.query_one("#compliance-body", Static).update(
                compliance_text(self.scan_data) if self.scan_loaded
                else Text("No scan loaded.", style="dim"))
            self.query_one("#extra-body", Static).update(
                extra_text(self.scan_data) if self.scan_loaded
                else Text("No scan loaded.", style="dim"))
            self._show_current_detail()
            self._update_status()
            self._refresh_tracker()

        def _refresh_title(self) -> None:
            self.title = "Explotica"
            if not self.scan_loaded:
                self.sub_title = "no scan loaded — S setup · L history"
                return
            c = scan_counts(self.scan_data)
            target = sanitize(self.scan_data.get("target"), single_line=True,
                              max_len=50)
            safe = " · SAFE MODE" if self.safe_mode else ""
            self.sub_title = (f"{target} · {c['hosts']} hosts · "
                              f"{c['critical']} crit · {c['high']} high · "
                              f"{c['kev']} KEV{safe}")

        def _update_status(self) -> None:
            t = Text()
            if self.safe_mode:
                t.append(" SAFE MODE ", "bold black on green")
                t.append(" ")
            if not self.scan_loaded:
                t.append("No scan · S setup · L history · l load · ? help",
                         "dim")
            else:
                if self.selected_hosts:
                    t.append(f"{len(self.selected_hosts)} selected · ", "green")
                if self.per_host_config:
                    t.append(f"{len(self.per_host_config)} custom-cfg · ",
                             "yellow")
                notices = self.scan_data.get("notices") or []
                if notices:
                    t.append(f"⚠ {len(notices)} notice(s) (6) · ",
                             "bold yellow")
                src = self.scan_path or "unsaved — ctrl+s to save"
                t.append("Source: " + sanitize(src, single_line=True,
                                               max_len=60), "dim")
                t.append(" · Enter actions · space select · ? help", "dim")
            self.query_one("#status-bar", Static).update(t)

        # ── tables ──────────────────────────────────────────────────────
        def _populate_hosts(self, keep_cursor: bool = True) -> None:
            t = self.host_table
            cur = self._current_row_ip() if keep_cursor else None
            t.clear()
            seen: set[str] = set()
            for h in self.hosts:
                ip = h["ip"]
                if ip in seen or not host_matches(h, self.filter_text):
                    continue
                seen.add(ip)
                sev = severity_of_host(h)
                n_open = len(open_ports(h))
                n_cves = sum(1 for _ in host_cves(h))
                t.add_row(
                    Text("✓", "green") if ip in self.selected_hosts else "",
                    Text("⚙", "yellow") if ip in self.per_host_config else "",
                    _txt(ip, "cyan", single_line=True, max_len=40),
                    _txt(h.get("hostname") or "-", single_line=True, max_len=24),
                    _txt(h.get("vendor") or "-", single_line=True, max_len=18),
                    str(n_open), str(n_cves),
                    Text(sev.upper(), SEV_STYLES.get(sev, "dim"))
                    if sev != "none" else "-",
                    key=ip,
                )
            if cur and cur in seen:
                with contextlib.suppress(Exception):
                    t.move_cursor(row=t.get_row_index(cur), animate=False)

        def _populate_cves(self) -> None:
            t = self.cve_table
            t.clear()
            seen: dict[str, list[tuple[str, dict]]] = {}
            for h in self.hosts:
                for _p, c in host_cves(h):
                    seen.setdefault(str(c.get("id") or "?"), []).append(
                        (h["ip"], c))

            def rank(item):
                occ = item[1]
                return (not any(c.get("in_kev") for _ip, c in occ),
                        -max((_float(c.get("epss_score")) or 0.0)
                             for _ip, c in occ),
                        -max((_float(c.get("cvss")) or 0.0) for _ip, c in occ))

            for cid, occ in sorted(seen.items(), key=rank)[:500]:
                c = occ[0][1]
                sev = sanitize(c.get("severity") or "?", max_len=10).upper()
                cvss, epss = _float(c.get("cvss")), _float(c.get("epss_score"))
                t.add_row(
                    _txt(cid, "cyan", single_line=True, max_len=40),
                    Text(sev, SEV_STYLES.get(sev.lower(), "dim")),
                    f"{cvss:.1f}" if cvss is not None else "-",
                    f"{epss:.2f}" if epss is not None else "-",
                    Text("KEV", "bold red") if any(x.get("in_kev")
                                                   for _i, x in occ) else "",
                    str(len({ip for ip, _c in occ})),
                    key=cid,
                )

        def _populate_ports(self) -> None:
            t = self.port_table
            t.clear()
            port_map: dict[tuple[int, str], list[tuple[dict, dict]]] = {}
            for h in self.hosts:
                for p in open_ports(h):
                    port_map.setdefault(port_key(p), []).append((h, p))
            for key in sorted(port_map):
                entries = port_map[key]
                sample = next((p for _h, p in entries if _product(p)),
                              entries[0][1])
                cves = sum(len([c for c in p.get("cves") or []
                                if isinstance(c, dict)]) for _h, p in entries)
                t.add_row(
                    f"{key[0]}/{key[1]}",
                    _txt(sample.get("service") or "-", single_line=True,
                         max_len=24),
                    _txt(_product(sample) or "-", single_line=True, max_len=40),
                    str(len({h['ip'] for h, _p in entries})),
                    str(cves),
                    key=f"{key[0]}/{key[1]}",
                )

        def _populate_exploits(self) -> None:
            t = self.exploit_table
            t.clear()
            for h in self.hosts:
                for p in open_ports(h):
                    for ex in p.get("exploits") or []:
                        if not isinstance(ex, dict):
                            continue
                        t.add_row(
                            _txt(ex.get("edb_id") or "?", max_len=12),
                            _txt(h["ip"], single_line=True, max_len=40),
                            port_label(p),
                            _txt(ex.get("title"), single_line=True, max_len=60),
                            _txt(ex.get("type") or "-", single_line=True,
                                 max_len=16),
                            _txt(ex.get("platform") or "-", single_line=True,
                                 max_len=16),
                        )

        # ── detail pane ─────────────────────────────────────────────────
        def _show_current_detail(self) -> None:
            body = self.query_one("#detail-body", Static)
            if not self.scan_loaded:
                body.update(empty_state_text())
                return
            ip = self._current_row_ip()
            host = self._host_by_ip.get(ip) if ip else None
            if host is None:
                body.update(Text("No hosts match." if self.hosts
                                 else "This scan found no hosts.", style="dim"))
            else:
                body.update(host_detail_text(host))

        def on_data_table_row_highlighted(self, event) -> None:
            if event.data_table.id == "host-table":
                self._show_current_detail()

        def on_data_table_row_selected(self, event) -> None:
            tid = event.data_table.id
            if tid == "host-table":
                self.action_host_menu()
            elif tid == "proc-table":
                proc = self.pool.get(str(event.row_key.value))
                if proc is not None:
                    self.push_screen(ErrorModal(proc, self._secrets))

        def _current_row_ip(self) -> Optional[str]:
            t = getattr(self, "host_table", None)
            if t is None or not t.row_count:
                return None
            try:
                return str(t.coordinate_to_cell_key(t.cursor_coordinate)
                           .row_key.value)
            except Exception:  # noqa: BLE001
                return None

        # ── process tracker (updated in place — no widget churn) ────────
        def _proc_row(self, p: ScanProcess) -> tuple:
            if p.status == "running" and p.stop_requested:
                st, style, res = "■", "yellow", "stopping…"
            elif p.status in ("running", "queued"):
                st, style, res = "⏳", "yellow", p.status
            elif p.status == "done":
                st, style, res = "✓", "green", "done"
            elif p.status == "stopped":
                st, style, res = "■", "yellow", "stopped"
            elif p.status == "incomplete":
                st, style, res = "⚠", "yellow", "incomplete — see notices"
            else:
                st, style, res = "✗", "red", p.short_error()
            return (Text(st, style),
                    _txt(p.ip, "cyan", single_line=True, max_len=22),
                    _txt(p.action, single_line=True, max_len=28),
                    f"{p.elapsed:.0f}s",
                    Text(sanitize(redact_text(res, p.secrets() | self._secrets),
                                  single_line=True, max_len=60), style))

        def _refresh_tracker(self) -> None:
            t = getattr(self, "proc_table", None)
            if t is None:
                return
            procs = self.pool.all_processes()
            ids = {p.id for p in procs}
            for key in list(t.rows):
                if key.value not in ids:
                    t.remove_row(key)
                    self._proc_cells.pop(key.value, None)
            cols = ("st", "target", "action", "time", "result")
            for p in procs:
                cells = self._proc_row(p)
                plain = tuple(str(c) for c in cells)
                if p.id in self._proc_cells:
                    old = self._proc_cells[p.id]
                    for col, cell, a, b in zip(cols, cells, plain, old, strict=True):
                        if a != b:
                            t.update_cell(p.id, col, cell)
                else:
                    t.add_row(*cells, key=p.id)
                self._proc_cells[p.id] = plain
            counts = {s: 0 for s in ("running", "queued", "done", "failed",
                                     "stopped", "incomplete")}
            for p in procs:
                counts[p.status] = counts.get(p.status, 0) + 1
            s = Text("⚡ Scans  ", "bold")
            s.append(f"{counts['running']} running", "yellow")
            if counts["queued"]:
                s.append(f" · {counts['queued']} queued", "yellow")
            s.append(f" · {counts['done']} done", "green")
            s.append(f" · {counts['failed']} failed", "red")
            if counts["incomplete"]:
                s.append(f" · {counts['incomplete']} incomplete", "yellow")
            if counts["stopped"]:
                s.append(f" · {counts['stopped']} stopped", "yellow")
            s.append("   Enter = details · x stop · ctrl+l clear" if procs
                     else "   Enter on a host starts one", "dim")
            self.query_one("#proc-summary", Static).update(s)

        @on(PoolChanged)
        def _pool_changed(self, _msg) -> None:
            self._refresh_tracker()

        @on(Toast)
        def _toast_msg(self, msg) -> None:
            self._toast(msg.text, msg.severity, msg.timeout)

        @on(ShowInfo)
        def _show_info(self, msg) -> None:
            self.push_screen(InfoModal(msg.title, msg.body, error=msg.error))

        # ── job completion ──────────────────────────────────────────────
        @on(JobFinished)
        def _job_finished(self, msg) -> None:
            proc: ScanProcess = msg.proc
            data = msg.data
            self._refresh_tracker()
            what = f"{proc.action} on {proc.ip}"
            if proc.status == "stopped":
                if proc.kind == "replace" and data is not None:
                    self._accept_new_scan(proc, data, partial=True)
                else:
                    self._toast(f"■ Stopped: {what}", "warning")
                return
            incomplete = proc.status == "incomplete"
            if proc.status not in ("done", "incomplete"):
                self._toast(f"✗ {what} failed: {proc.short_error()} — press E "
                            "for details", "error", 10)
                return
            if proc.kind == "replace":
                if data is None:
                    self._toast(f"✗ {what}: no results", "error")
                else:
                    self._accept_new_scan(proc, data, incomplete=incomplete)
                return
            if proc.kind != "merge" or data is None:
                self._toast(f"✓ {what} finished ({proc.elapsed:.0f}s)")
                return
            if proc.generation != self._generation or not self.scan_loaded:
                self._toast(f"{what} finished, but a different scan is open "
                            "now — results were not merged.", "warning", 8)
                return
            try:
                data = normalize_scan(data)
            except ScanLoadError as e:
                self._toast(f"✗ {what}: {e}", "error")
                return
            summary = merge_scan(self.scan_data, data, base=proc.base)
            proc.base = None
            self._rebuild_host_index()
            self._save_scan()
            self._refresh_all()
            bits = []
            if summary["hosts_updated"] or summary["hosts_added"]:
                bits.append(f"{summary['hosts_updated']} host(s) updated, "
                            f"{summary['hosts_added']} added")
            if summary["findings"]:
                bits.append("findings: " + ", ".join(summary["findings"][:5]))
            if incomplete:
                self._toast(f"⚠ {what} finished WITH ERRORS (exit "
                            f"{proc.exit_code}) — merged, but incomplete: "
                            + ("; ".join(bits) or "no changes")
                            + ". See notices (6) or press E.", "warning", 12)
            else:
                self._toast(f"✓ {what} ({proc.elapsed:.0f}s): "
                            + ("; ".join(bits) or "no changes"))
            bad = [n for n in summary["notices"]
                   if str(n.get("level")) in ("error", "warning")]
            if bad and not incomplete:
                self._toast(f"⚠ {len(bad)} new notice(s) — results may be "
                            "incomplete (Extra tab, 6)", "warning", 8)
            tab = proc.post.get("tab")
            if tab:
                self.action_switch_tab(tab)

        def _accept_new_scan(self, proc: ScanProcess, data: dict,
                             partial: bool = False,
                             incomplete: bool = False) -> None:
            try:
                data = normalize_scan(data)
            except ScanLoadError as e:
                self._toast(f"✗ {proc.action}: {e}", "error")
                return
            path = proc.json_out if proc.keep_json else None
            self._set_scan(data, path)
            if partial:
                self._toast("■ Scan stopped — partial results loaded "
                            "(incomplete; see notices in Extra)", "warning", 8)
            elif incomplete:
                self._toast(f"⚠ {proc.action} finished WITH ERRORS (exit "
                            f"{proc.exit_code}): {len(self.hosts)} host(s) "
                            "loaded, results incomplete — see notices (6)",
                            "warning", 12)
            else:
                self._toast(f"✓ {proc.action} finished: "
                            f"{len(self.hosts)} host(s)"
                            + (f", saved to {path}" if path else
                               " (not saved — ctrl+s to save)"))
            for fmt in ("pdf", "md"):
                if proc.post.get(fmt):
                    self._write_report_async(fmt, proc.post[fmt])
            if proc.post.get("dashboard"):
                self.action_dashboard()

        # ── load / save ─────────────────────────────────────────────────
        def _set_scan(self, data: dict, path: Optional[str]) -> None:
            """Replace the open scan and reset ALL view state."""
            self._generation += 1
            self.scan_data = data
            self.scan_path = str(path) if path else None
            self._rebuild_host_index()
            self.selected_hosts.clear()
            self.per_host_config.clear()
            self.filter_text = ""
            search = self.query_one("#search", Input)
            if search.value:
                with search.prevent(Input.Changed):
                    search.value = ""
            self._refresh_all(keep_cursor=False)
            if self.host_table.row_count:
                self.host_table.move_cursor(row=0, animate=False)
            self._show_current_detail()
            notices = data.get("notices") or []
            serious = [n for n in notices
                       if str(n.get("level")) in ("error", "warning")]
            if serious:
                self._toast(f"⚠ This scan has {len(serious)} notice(s): "
                            "results may be incomplete (Extra tab, 6)",
                            "warning", 8)

        def _open_scan_path(self, path: str) -> None:
            try:
                data = load_scan_file(path)
            except ScanLoadError as e:
                self.push_screen(InfoModal("Could not open scan",
                                           Text(sanitize(str(e))), error=True))
                return
            self._set_scan(data, path)
            self._toast(f"Loaded {Path(path).name}: {len(self.hosts)} host(s)")

        def _save_scan(self) -> bool:
            """Autosave to the scan's own file (if it has one)."""
            if not self.scan_path:
                return False
            try:
                write_json_atomic(self.scan_path, self.scan_data)
                return True
            except Exception as e:  # noqa: BLE001
                self._toast(f"Autosave to {self.scan_path} failed: {e}",
                            "error", 8)
                return False

        def action_load(self) -> None:
            def done(path: Optional[str]) -> None:
                if path and path.strip():
                    self._open_scan_path(path.strip().strip('"'))
            self.push_screen(CommandModal("📂 Load scan JSON",
                                          "path to a scan JSON",
                                          self.scan_path or ""), done)

        def action_history(self) -> None:
            def done(path: Optional[str]) -> None:
                if path:
                    self._open_scan_path(path)
            self.push_screen(ScanHistoryModal(self._scans_dir), done)

        def action_save(self) -> None:
            if not self.scan_loaded:
                self._toast("Nothing to save — no scan loaded.", "warning")
                return

            def done(path: Optional[str]) -> None:
                if not path or not path.strip():
                    return
                path = path.strip().strip('"')
                try:
                    write_json_atomic(path, self.scan_data)
                except Exception as e:  # noqa: BLE001
                    self._toast(f"Save failed: {e}", "error", 8)
                    return
                self.scan_path = path
                self._update_status()
                self._toast(f"Saved to {path}")
            default = self.scan_path or str(Path(self._scans_dir)
                                            / f"tui-{_stamp()}.json")
            self.push_screen(CommandModal("💾 Save scan as", "path", default),
                             done)

        # ── search / tabs ───────────────────────────────────────────────
        def on_input_changed(self, event: Input.Changed) -> None:
            if event.input.id == "search":
                self.filter_text = event.value
                self._populate_hosts()
                self._show_current_detail()

        def on_input_submitted(self, event: Input.Submitted) -> None:
            if event.input.id == "search":
                self.host_table.focus()

        def action_search(self) -> None:
            self.action_switch_tab("hosts")
            self.query_one("#search", Input).focus()

        def action_clear_search(self) -> None:
            inp = self.query_one("#search", Input)
            if inp.value:
                inp.value = ""        # Input.Changed repopulates
            self.host_table.focus()

        def action_switch_tab(self, tab_id: str) -> None:
            with contextlib.suppress(Exception):
                self.query_one("#tabs", TabbedContent).active = tab_id

        def action_extra(self) -> None:
            self.action_switch_tab("extra")

        # ── launching child scans ───────────────────────────────────────
        def _require_scan(self) -> bool:
            if not self.scan_loaded:
                self._toast("No scan loaded — press S (Setup), L (History) "
                            "or l (Load) first.", "warning")
                return False
            return True

        def _discard(self, procs: Iterable[ScanProcess]) -> None:
            for p in procs:
                for f in p.temp_files:
                    with contextlib.suppress(OSError):
                        os.unlink(f)

        def _launch_jobs(self, procs: list[ScanProcess], *, title: str) -> None:
            """Validate, ask for authorization if needed, then start."""
            if not procs:
                return
            all_checks: list[str] = []
            for p in procs:
                if self.safe_mode and "--safe-mode" not in p.argv:
                    p.argv.append("--safe-mode")
                p.externalize_secrets()      # creds → child env, not argv
                self._secrets |= p.secrets()
                try:
                    p.checks = check_child_argv(p.argv)
                except ValueError as e:
                    self._discard(procs)
                    self._toast(f"Can't start {p.action}: {e}", "error", 8)
                    return
                for c in p.checks:
                    if c not in all_checks:
                        all_checks.append(c)

            def go(ok: Optional[bool]) -> None:
                if not ok:
                    self._discard(procs)
                    self._toast("Cancelled — nothing was started.")
                    return
                for p in procs:
                    if p.checks and "--yes" not in p.argv:
                        p.argv.append("--yes")   # authorized just now
                    p.generation = self._generation
                    self.pool.submit(p)
                first = procs[0]
                self._toast(f"Started {first.action} on "
                            + (first.ip if len(procs) == 1
                               else f"{len(procs)} targets"))

            if all_checks:
                self.push_screen(ConfirmModal(
                    f"⚠ Authorization required — {title}",
                    authorization_text([p.ip for p in procs], all_checks,
                                       safe_mode=self.safe_mode),
                    confirm_label="I am authorized — run", danger=True), go)
            else:
                go(True)

        def _snapshot(self, ips: Optional[set[str]] = None) -> tuple[str, dict]:
            """Write the open scan (optionally only some hosts) to a temp file
            for `--from-json`. Returns (path, snapshot dict)."""
            snap = copy.deepcopy(self.scan_data)
            if ips is not None:
                snap["hosts"] = [h for h in snap.get("hosts") or []
                                 if h.get("ip") in ips]
            path = _new_temp_json("in")   # private new file: no rename needed
            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(snap, f)
            except OSError:
                with contextlib.suppress(OSError):
                    os.unlink(path)
                raise
            return path, snap

        def _enrich_job(self, action: str, flags: Sequence[str], *,
                        label: Optional[str] = None,
                        ips: Optional[set[str]] = None,
                        post: Optional[dict] = None) -> Optional[ScanProcess]:
            try:
                snap_path, snap = self._snapshot(ips)
            except OSError as e:
                self._toast(f"Can't write a temp snapshot: {e}", "error")
                return None
            out = _new_temp_json("out")
            argv = ["--from-json", snap_path, *flags, "--json", out]
            return ScanProcess.new(
                label or ("whole scan" if ips is None else f"{len(ips)} host(s)"),
                action, argv, json_out=out, kind="merge", base=snap,
                temp_files=[snap_path, out], timeout=3600.0,
                post=dict(post or {}))

        def _run_enrich(self, name: str) -> None:
            if not self._require_scan():
                return
            spec = ENRICH_ACTIONS[name]
            if self.safe_mode:
                from ..safety_kit.safety import INTRUSIVE_CHECKS
                dests = [f.lstrip("-").replace("-", "_")
                         for f in (*spec.flags, spec.value_flag) if f]
                core = [d for d in dests if d != "ad_enum"] or dests
                if core and all(d in INTRUSIVE_CHECKS for d in core):
                    self._toast(f"{spec.label} is intrusive — blocked by safe "
                                "mode (M to turn it off).", "warning", 6)
                    return

            def launch(value: Optional[str]) -> None:
                flags = list(spec.flags)
                if spec.value_flag:
                    if value is None or not value.strip():
                        return
                    v = value.strip()
                    if spec.value_flag == "--compliance":
                        v = normalize_frameworks(v)
                    flags = [spec.value_flag, v, *flags]
                proc = self._enrich_job(spec.label, flags,
                                        post={"tab": spec.tab} if spec.tab
                                        else None)
                if proc is not None:
                    self._launch_jobs([proc], title=spec.label)

            if spec.prompt:
                self.push_screen(CommandModal(spec.prompt, spec.placeholder,
                                              spec.default,
                                              password=spec.secret), launch)
            else:
                launch(None)

        def action_verify(self) -> None:
            self._run_enrich("verify")

        def action_sshcreds(self) -> None:
            self._run_enrich("sshcreds")

        def action_winrm(self) -> None:
            self._run_enrich("winrm")

        def action_ad(self) -> None:
            self._run_enrich("ad")

        def action_asrep(self) -> None:
            self._run_enrich("asrep")

        def action_fuzz(self) -> None:
            self._run_enrich("fuzz")

        def action_defcreds(self) -> None:
            self._run_enrich("defcreds")

        def action_takeover(self) -> None:
            self._run_enrich("takeover")

        def action_cloud(self) -> None:
            self._run_enrich("cloud")

        def action_priorities(self) -> None:
            self._run_enrich("priorities")

        def action_compliance(self) -> None:
            self._run_enrich("compliance")

        # ── new scans ───────────────────────────────────────────────────
        def _output_path(self, ext: str, stamp: str) -> str:
            return str(Path(self._scans_dir) / f"tui-{stamp}.{ext}")

        def action_open_setup(self) -> None:
            target = str(self.scan_data.get("target") or "") \
                if self.scan_loaded else ""
            if target in ("?",) or target.startswith("auto"):
                target = ""

            def done(form: Optional[dict]) -> None:
                if not form:
                    return
                stamp = _stamp()
                checked = form["checked"]
                save = "cb-out-json" in checked
                try:
                    if checked & {"cb-out-json", "cb-out-html", "cb-out-pdf",
                                  "cb-out-md"}:
                        Path(self._scans_dir).mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    self._toast(f"Can't create {self._scans_dir}/: {e}",
                                "error")
                    return
                json_out = (self._output_path("json", stamp) if save
                            else _new_temp_json("setup"))
                html_out = (self._output_path("html", stamp)
                            if "cb-out-html" in checked else None)
                argv = build_setup_argv(form, json_out=json_out,
                                        html_out=html_out)
                post = {"pdf": self._output_path("pdf", stamp)
                        if "cb-out-pdf" in checked else None,
                        "md": self._output_path("md", stamp)
                        if "cb-out-md" in checked else None,
                        "dashboard": "cb-out-dashboard" in checked}
                label = ("auto-discovered subnets"
                         if form.get("target_type") == "rb-auto"
                         else str(form.get("target") or "").strip())
                proc = ScanProcess.new(label, "setup scan", argv,
                                       json_out=json_out, kind="replace",
                                       keep_json=save,
                                       temp_files=[] if save else [json_out],
                                       post=post)
                self._launch_jobs([proc], title="new scan")

            self.push_screen(ScanSetupScreen(target, safe_mode=self.safe_mode,
                                             scans_dir=self._scans_dir), done)

        def action_scan(self) -> None:
            default = ""
            if self.scan_loaded:
                tgt = str(self.scan_data.get("target") or "")
                if tgt and tgt != "?" and not tgt.startswith("auto"):
                    default = f"{tgt} --ports top1000 --vuln-scan"

            def done(text: Optional[str]) -> None:
                if not text or not text.strip():
                    return
                try:
                    argv = split_flags(text)
                except ValueError as e:
                    self._toast(f"Can't parse that: {e}", "error")
                    return
                json_out = None
                for i, tok in enumerate(argv):
                    if tok == "--json" and i + 1 < len(argv):
                        json_out = argv[i + 1]
                    elif tok.startswith("--json="):
                        json_out = tok.split("=", 1)[1]
                if json_out is None:
                    try:
                        Path(self._scans_dir).mkdir(parents=True, exist_ok=True)
                    except OSError as e:
                        self._toast(f"Can't create {self._scans_dir}/: {e}",
                                    "error")
                        return
                    json_out = self._output_path("json", _stamp())
                    argv += ["--json", json_out]
                label = next((a for a in argv if not a.startswith("-")),
                             "auto" if "--auto" in argv else "?")
                proc = ScanProcess.new(label, "quick scan", argv,
                                       json_out=json_out, kind="replace",
                                       keep_json=True)
                self._launch_jobs([proc], title="quick scan")

            self.push_screen(CommandModal(
                "⚡ Quick scan — target and flags", "e.g. 192.168.1.0/24 "
                "--ports top100 --vuln-scan", default,
                help_text="Runs `explotica <args>` in the background; the "
                          "results open when it finishes (saved in scans/)."),
                done)

        # ── per-host actions ────────────────────────────────────────────
        def _targets(self) -> list[str]:
            if self.selected_hosts:
                return sorted(self.selected_hosts, key=ip_sort_key)
            ip = self._current_row_ip()
            return [ip] if ip else []

        def action_host_menu(self) -> None:
            """Enter on a host: action menu for it (or for the selection)."""
            targets = self._targets()
            if not targets:
                return
            host = self._host_by_ip.get(self._current_row_ip() or "")
            hostname = str(host.get("hostname") or "") if host else ""
            display = (targets[0] if len(targets) == 1
                       else f"{targets[0]} (+{len(targets) - 1} more)")

            def done(choice: Optional[tuple]) -> None:
                if not choice:
                    return
                label, flags = choice
                if flags is None:
                    self._prompt_custom_flags(targets, label)
                else:
                    self._resolve_placeholders(
                        list(flags), label,
                        lambda fl: self._launch_host_action(targets, label, fl))

            self.push_screen(HostActionModal(display, hostname,
                                             self.host_actions,
                                             str(config_path())), done)

        def _prompt_custom_flags(self, targets: list[str], label: str) -> None:
            def done(text: Optional[str]) -> None:
                if not text or not text.strip():
                    return
                try:
                    flags = split_flags(text)
                except ValueError as e:
                    self._toast(f"Can't parse flags: {e}", "error")
                    return
                self._launch_host_action(targets, label, flags)
            self.push_screen(CommandModal(
                f"Custom flags for {targets[0]}"
                + (f" (+{len(targets) - 1} more)" if len(targets) > 1 else ""),
                "e.g. --ports all --use-nmap",
                "--ports top1000 --vuln-scan --deep --no-arp"), done)

        def _resolve_placeholders(self, flags: list[str], label: str,
                                  done: Callable[[list[str]], None]) -> None:
            idx = next((i for i, f in enumerate(flags)
                        if _PLACEHOLDER_RE.match(f)), None)
            if idx is None:
                done(flags)
                return
            name = _PLACEHOLDER_RE.match(flags[idx]).group(1).strip() or "value"
            secret = any(s in name.lower() for s in _SECRET_PROMPT_NAMES)

            def answered(ans: Optional[str]) -> None:
                if ans is None or not ans.strip():
                    self._toast(f"{label}: cancelled ({name} is required).")
                    return
                flags[idx] = ans.strip()
                self._resolve_placeholders(flags, label, done)

            self.push_screen(CommandModal(f"Enter {name} for {label}",
                                          name, "", password=secret), answered)

        def _launch_host_action(self, targets: list[str], label: str,
                                flags: list[str]) -> None:
            if "--from-json-merge" in flags:
                # Whole-scan re-enrichment, restricted to the chosen hosts.
                flags = [f for f in flags if f != "--from-json-merge"]
                proc = self._enrich_job(label, flags,
                                        label=(targets[0] if len(targets) == 1
                                               else f"{len(targets)} hosts"),
                                        ips=set(targets))
                if proc is not None:
                    self._launch_jobs([proc], title=label)
                return
            procs = []
            for ip in targets:
                err = validate_target(ip)
                if err:
                    self._toast(f"Skipping {ip}: {err}", "warning")
                    continue
                out = _new_temp_json("host")
                procs.append(ScanProcess.new(
                    ip, label, [ip, *flags, "--json", out], json_out=out,
                    kind="merge", temp_files=[out], timeout=3600.0))
            self._launch_jobs(procs, title=label)

        def action_toggle_select(self) -> None:
            ip = self._current_row_ip()
            if not ip:
                return
            if ip in self.selected_hosts:
                self.selected_hosts.discard(ip)
            else:
                self.selected_hosts.add(ip)
            self._populate_hosts()
            self._update_status()

        def action_select_all(self) -> None:
            for h in self.hosts:
                if host_matches(h, self.filter_text):
                    self.selected_hosts.add(h["ip"])
            self._populate_hosts()
            self._update_status()
            self._toast(f"Selected {len(self.selected_hosts)} host(s)")

        def action_clear_selection(self) -> None:
            self.selected_hosts.clear()
            self._populate_hosts()
            self._update_status()

        def action_config_host(self) -> None:
            ip = self._current_row_ip()
            if not ip:
                self._toast("No host under the cursor.", "warning")
                return
            current = " ".join(self.per_host_config.get(ip, []))

            def done(text: Optional[str]) -> None:
                if text is None:
                    return
                if not text.strip():
                    self.per_host_config.pop(ip, None)
                    self._toast(f"Cleared custom flags for {ip}")
                else:
                    try:
                        flags = split_flags(text)
                        check_child_argv([ip, *flags])
                    except ValueError as e:
                        self._toast(f"Not saved — {e}", "error", 8)
                        return
                    self.per_host_config[ip] = flags
                    self._toast(f"Saved rescan flags for {ip}")
                self._populate_hosts()
                self._update_status()

            self.push_screen(CommandModal(
                f"⚙ Rescan flags for {ip} (empty = defaults)",
                "e.g. --ports top1000 --vuln-scan --deep --verify-cves",
                current or " ".join(DEFAULT_RESCAN_FLAGS)), done)

        def action_rescan(self) -> None:
            if not self._require_scan():
                return
            ips = self._targets()
            if not ips:
                self._toast("No host to rescan.", "warning")
                return
            procs = []
            for ip in ips:
                err = validate_target(ip)
                if err:
                    self._toast(f"Skipping {ip}: {err}", "warning")
                    continue
                flags = list(self.per_host_config.get(ip)
                             or DEFAULT_RESCAN_FLAGS)
                if "--no-arp" not in flags and "/" not in ip:
                    flags.append("--no-arp")
                out = _new_temp_json("rescan")
                procs.append(ScanProcess.new(
                    ip, "rescan", [ip, *flags, "--json", out], json_out=out,
                    kind="merge", temp_files=[out], timeout=3600.0))
            if not procs:
                return
            # Even a passive rescan gets one confirmation (it may be many hosts).
            needs_auth = False
            for p in procs:
                if self.safe_mode and "--safe-mode" not in p.argv:
                    p.argv.append("--safe-mode")
                try:
                    needs_auth = needs_auth or bool(check_child_argv(p.argv))
                except ValueError as e:
                    self._discard(procs)
                    self._toast(f"Can't rescan {p.ip}: {e}", "error", 8)
                    return
            if needs_auth:
                self._launch_jobs(procs, title=f"rescan {len(procs)} host(s)")
                return

            def go(ok: Optional[bool]) -> None:
                if ok:
                    self._launch_jobs(procs, title="rescan")
                else:
                    self._discard(procs)
            self.push_screen(ConfirmModal(
                f"🔄 Rescan {len(procs)} host(s)?",
                Text("Per-host flags (g) are used where set; otherwise: "
                     + " ".join(DEFAULT_RESCAN_FLAGS)),
                confirm_label="Rescan"), go)

        def action_bulk_action(self) -> None:
            self.action_rescan()

        # ── stop / quit ─────────────────────────────────────────────────
        def stop_job(self, proc_id: str) -> bool:
            ok = self.pool.stop(proc_id)
            if ok:
                self._toast("Stopping… the scan writes partial results first.")
            return ok

        def spider_running(self) -> bool:
            stop = self._spider_stop
            return stop is not None and not stop.is_set()

        def action_stop_scan(self) -> None:
            stopped_spider = False
            if self.spider_running():
                self._spider_stop.set()
                self._toast("Stopping the network spider…")
                stopped_spider = True
            running = self.pool.running()
            if not running:
                if not stopped_spider:
                    self._toast("No scans are running.")
                return

            def done(choice: Optional[str]) -> None:
                if choice == "__all__":
                    n = self.pool.stop_all()
                    self._toast(f"Stopping {n} scan(s)…")
                elif choice:
                    self.stop_job(choice)
            self.push_screen(StopScanModal(running), done)

        async def action_quit(self) -> None:
            running = self.pool.running()
            if not running and not self.spider_running():
                self.exit()
                return

            def done(ok: Optional[bool]) -> None:
                if ok:
                    self.exit()
            self.push_screen(ConfirmModal(
                "Quit Explotica?",
                Text(f"{len(running)} scan(s)"
                     + (" and the network spider" if self.spider_running() else "")
                     + " still running. Quitting stops them (partial scan "
                     "results are written to their --json files)."),
                confirm_label="Stop scans and quit", danger=True), done)

        def action_toggle_safe_mode(self) -> None:
            self.safe_mode = not self.safe_mode
            self._refresh_title()
            self._update_status()
            if self.safe_mode:
                self._toast("🛡 Safe mode ON — every scan started from the TUI "
                            "runs with --safe-mode (intrusive checks off).")
            else:
                self._toast("Safe mode OFF — intrusive checks allowed after "
                            "confirmation.", "warning")

        # ── diagnostics ─────────────────────────────────────────────────
        def action_show_last_error(self) -> None:
            procs = self.pool.all_processes()
            failed = [p for p in procs if p.status in ("failed", "incomplete")]
            target = failed[-1] if failed else (procs[-1] if procs else None)
            if target is None:
                self._toast("No scans have run in this session yet.")
                return
            self.push_screen(ErrorModal(target, self._secrets))

        def action_edit_actions_cfg(self) -> None:
            self.host_actions, warns = load_actions_checked()
            for w in warns:
                self._toast(f"actions.json: {w}", "warning", 8)
            self._toast(f"Loaded {len(self.host_actions)} action preset(s) "
                        f"from {config_path()} — edit it and press G again.",
                        timeout=8)

        def action_clear_process_log(self) -> None:
            self.pool.clear_completed()
            self._refresh_tracker()

        # ── help / palette ──────────────────────────────────────────────
        def _help_text(self) -> Text:
            t = Text()
            t.append("Explotica TUI — keys\n\n", "bold")
            t.append("Navigation\n", "bold")
            for k, d in (("↑/↓, PgUp/PgDn", "move in tables"),
                         ("Tab / Shift+Tab", "move focus between panes"),
                         ("1-6", "Hosts · CVEs · Ports · Exploits · "
                                 "Compliance · Extra"),
                         ("Enter (Hosts)", "action menu for the host — or for "
                                           "every selected host"),
                         ("Enter (Scans)", "details of that scan"),
                         ("/ then Enter", "filter hosts, back to the table"),
                         ("Esc", "clear filter / close dialog")):
                t.append(f"  {k:<18}", "cyan")
                t.append(d + "\n")
            t.append("\nAll keys\n", "bold")
            for b in self.BINDINGS:
                if not isinstance(b, Binding) or not b.description:
                    continue
                if b.action.startswith("switch_tab"):
                    continue
                key = ", ".join(self.get_key_display(Binding(k, b.action))
                                for k in b.key.split(","))
                t.append(f"  {key:<18}", "cyan")
                t.append(b.description + "\n")
            t.append("\nPer-host action menu (Enter on a host)\n", "bold")
            for a in self.host_actions:
                t.append(f"  {a['key']:<4}", "cyan")
                t.append(sanitize(a["label"], single_line=True, max_len=70)
                         + "\n")
            t.append(f"  presets: {config_path()} (G reloads)\n", "dim")
            t.append("\nSafety\n", "bold")
            t.append("  Any scan with active or intrusive checks asks for "
                     "authorization first. Safe mode (M) adds --safe-mode to "
                     "every scan. Credentials reach the child scan through "
                     "its environment (never the command line) and are "
                     "masked in every dialog and message.\n")
            return t

        def action_show_help(self) -> None:
            self.push_screen(HelpModal(self._help_text()))

        def action_open_palette(self) -> None:
            def done(name: Optional[str]) -> None:
                if not name:
                    return
                if not hasattr(self, f"action_{name}"):
                    self._toast(f"Unknown action: {name}", "error")
                    return
                self.call_later(self.run_action, name)
            self.push_screen(CommandPaletteModal(), done)

        # ── reports / dashboard ─────────────────────────────────────────
        def _write_report_async(self, fmt: str, path: str) -> None:
            data = copy.deepcopy(self.scan_data)

            def work() -> None:
                try:
                    from ..core.models import ScanResult
                    Path(path).parent.mkdir(parents=True, exist_ok=True)
                    sr = ScanResult.from_dict(data)
                    if fmt == "html":
                        from ..output.report import write_report
                        out = write_report(sr, path)
                    elif fmt == "pdf":
                        from ..output.report_pdf import write_pdf_report
                        import inspect
                        kw = ({"raise_errors": True} if "raise_errors" in
                              inspect.signature(write_pdf_report).parameters
                              else {})
                        # raise_errors → PDFReportError carries the reason
                        out = write_pdf_report(sr, path, **kw)
                    elif fmt == "md":
                        from ..output.report_pdf import write_markdown_report
                        out = write_markdown_report(sr, path)
                    else:
                        self._post(Toast(f"Unknown report format: {fmt}",
                                         "error"))
                        return
                    if out is None:
                        self._post(Toast(f"{fmt.upper()} report NOT written "
                                         "(no PDF backend — install "
                                         "weasyprint)", "error", 10))
                    else:
                        self._post(Toast(f"Report written to {out}"))
                except Exception as e:  # noqa: BLE001
                    self._post(Toast(f"{fmt.upper()} report failed: {e}",
                                     "error", 8))
            threading.Thread(target=work, daemon=True).start()

        def action_report(self) -> None:
            if not self._require_scan():
                return

            def done(spec: Optional[str]) -> None:
                if not spec or not spec.strip():
                    return
                parts = spec.strip().split(maxsplit=1)
                if len(parts) != 2 or parts[0].lower() not in ("html", "pdf",
                                                               "md"):
                    self._toast("Format: <html|pdf|md> <path>", "warning")
                    return
                self._write_report_async(parts[0].lower(),
                                         parts[1].strip().strip('"'))
            self.push_screen(CommandModal(
                "📝 Write report", "<html|pdf|md> <path>",
                f"html {Path(self._scans_dir) / ('report-' + _stamp() + '.html')}"),
                done)

        def _stop_dashboard(self) -> None:
            proc, self._dashboard = self._dashboard, None
            if proc is not None and proc.poll() is None:
                with contextlib.suppress(Exception):
                    terminate_scan(proc, 3.0)

        def action_dashboard(self) -> None:
            if not self._require_scan():
                return
            path = self.scan_path
            if not path or not self._save_scan():
                try:
                    path = _new_temp_json("dashboard")
                    write_json_atomic(path, self.scan_data)
                    self._temp_files.add(path)
                except OSError as e:
                    self._toast(f"Dashboard: can't write the scan: {e}",
                                "error")
                    return
            self._stop_dashboard()
            from ..core.stdio import child_env
            fd, log_path = tempfile.mkstemp(prefix="explotica-dashboard-",
                                            suffix=".log")
            self._temp_files.add(log_path)
            self._dashboard_log = log_path
            kw: dict = {}
            if os.name == "nt":
                kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kw["start_new_session"] = True
            try:
                # stdin/stdout/stderr never touch the TUI's terminal.
                from ..output.dashboard import DEFAULT_PORT, pick_port
                self._dashboard_port = pick_port("127.0.0.1", DEFAULT_PORT)
                self._dashboard = subprocess.Popen(
                    [sys.executable, "-m", "explotica.output.dashboard", path,
                     "--no-launch", "--port", str(self._dashboard_port)],
                    stdin=subprocess.DEVNULL, stdout=fd,
                    stderr=subprocess.STDOUT, env=child_env(), **kw)
            except OSError as e:
                self._toast(f"Dashboard failed to start: {e}", "error")
                return
            finally:
                os.close(fd)
            self._toast(f"Starting dashboard on http://127.0.0.1:{self._dashboard_port} "
                        "(read-only; stops when the TUI exits)…")
            self.set_timer(2.5, self._check_dashboard)

        def _check_dashboard(self) -> None:
            proc = self._dashboard
            if proc is None:
                return
            if proc.poll() is None:
                self._toast("Dashboard running at "
                            f"http://127.0.0.1:{self._dashboard_port}")
                return
            tail = ""
            with contextlib.suppress(OSError):
                lines = Path(self._dashboard_log or "").read_text(
                    encoding="utf-8", errors="replace").strip().splitlines()
                tail = lines[-1] if lines else ""
            self._toast(f"Dashboard exited (code {proc.returncode})"
                        + (f": {tail}" if tail else ""), "error", 10)
            self._dashboard = None

        # ── in-process tools ────────────────────────────────────────────
        def action_listnet(self) -> None:
            self._toast("Listing local subnets…")

            def work() -> None:
                try:
                    from ..discovery.enumerate import format_summary, list_subnets
                    body = Text(sanitize(format_summary(list_subnets())))
                    self._post(ShowInfo("🗺 Local subnets", body))
                except Exception as e:  # noqa: BLE001
                    self._post(Toast(f"listnet failed: {e}", "error"))
            threading.Thread(target=work, daemon=True).start()

        def action_spider(self) -> None:
            def got_seed(seed: Optional[str]) -> None:
                if not seed or not seed.strip():
                    return
                seed = seed.strip()
                err = validate_target(seed)
                if err:
                    self._toast(f"Spider: {err}", "error")
                    return

                def go(ok: Optional[bool]) -> None:
                    if not ok:
                        return
                    if self.spider_running():
                        self._toast("A spider is already running — press x "
                                    "to stop it first.", "warning")
                        return
                    stop = threading.Event()
                    self._spider_stop = stop
                    self._toast(f"Spidering from {seed}… (press x to stop)")

                    def work() -> None:
                        try:
                            from ..discovery.network_spider import spider
                            r = spider(seed, max_depth=2, stop_event=stop)
                            body = Text(
                                ("STOPPED — partial results\n" if r.get("stopped")
                                 else "")
                                + f"{r.get('subnet_count', 0)} subnet(s), "
                                f"{r.get('router_count', 0)} router(s)\n\n")
                            for sn in (r.get("subnets") or [])[:200]:
                                body.append(sanitize(sn, single_line=True,
                                                     max_len=120) + "\n")
                            self._post(ShowInfo("🕸 Network spider", body))
                        except Exception as e:  # noqa: BLE001
                            self._post(Toast(f"Spider failed: {e}", "error"))
                        finally:
                            stop.set()      # marks "not running" for x / quit
                    threading.Thread(target=work, daemon=True).start()

                self.push_screen(ConfirmModal(
                    "⚠ Authorization required — network spider",
                    authorization_text([seed], [
                        "ACTIVE: SNMP route-table queries to routers "
                        "reachable from the seed (follows routes up to 2 "
                        "hops beyond it)"]),
                    confirm_label="I am authorized — run", danger=True), go)

            self.push_screen(CommandModal("🕸 Network spider",
                                          "seed CIDR (e.g. 192.168.1.0/24)",
                                          ""), got_seed)

        def action_smtp(self) -> None:
            from ..safety_kit.safety import INTRUSIVE_CHECKS
            if self.safe_mode:
                self._toast("SMTP audit is intrusive — blocked by safe mode.",
                            "warning")
                return

            def got_host(text: Optional[str]) -> None:
                if not text or not text.strip():
                    return
                host, _sep, port_s = text.strip().rpartition(":")
                if not host or not port_s.isdigit():
                    host, port_s = text.strip(), "25"
                port = int(port_s)
                err = validate_target(host)
                if err or not 1 <= port <= 65535:
                    self._toast(f"SMTP audit: {err or 'bad port'}", "error")
                    return

                def go(ok: Optional[bool]) -> None:
                    if not ok:
                        return
                    self._toast(f"SMTP audit: {host}:{port}…")

                    def work() -> None:
                        try:
                            from ..active.smtp_test import audit_smtp
                            r = audit_smtp(host, port)
                            rt = r.get("relay_test") or {}
                            body = Text(json.dumps(r, indent=2, default=str))
                            title = ("💥 OPEN RELAY" if rt.get("finding")
                                     == "OPEN_RELAY" else "📧 SMTP audit")
                            self._post(ShowInfo(f"{title}: {host}:{port}",
                                                Text(sanitize(body.plain))))
                        except Exception as e:  # noqa: BLE001
                            self._post(Toast(f"SMTP audit failed: {e}",
                                             "error"))
                    threading.Thread(target=work, daemon=True).start()

                self.push_screen(ConfirmModal(
                    "⚠ Authorization required — SMTP audit",
                    authorization_text([f"{host}:{port}"],
                                       [INTRUSIVE_CHECKS["smtp_audit"]]),
                    confirm_label="I am authorized — run", danger=True), go)

            self.push_screen(CommandModal("📧 SMTP audit", "host[:port]",
                                          ""), got_host)

    screen_classes = (CommandModal, ConfirmModal, InfoModal, HostActionModal,
                      ScanSetupScreen, CommandPaletteModal, ScanHistoryModal,
                      HelpModal, ErrorModal, StopScanModal)
    globals().update(
        CommandModal=CommandModal, ConfirmModal=ConfirmModal,
        InfoModal=InfoModal, HostActionModal=HostActionModal,
        ScanSetupScreen=ScanSetupScreen,
        CommandPaletteModal=CommandPaletteModal,
        ScanHistoryModal=ScanHistoryModal, HelpModal=HelpModal,
        ErrorModal=ErrorModal, StopScanModal=StopScanModal,
        SCREEN_CLASSES=screen_classes,
        ExploticaTUI=ExploticaTUI,   # last: marks the set as complete
    )


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]


# ════════════════════════════════════════════════════════════════════════
#  Entry points
# ════════════════════════════════════════════════════════════════════════
def run(scan_json_path: Optional[str] = None) -> int:
    """Launch the TUI, optionally on a scan JSON file.

    With no file (or one that can't be read) the TUI still opens: empty, or
    with an error dialog — never a traceback.
    """
    if not textual_available():
        print("[!] The TUI needs the textual library:  pip install textual")
        return 1
    data: Optional[dict] = None
    error: Optional[str] = None
    if scan_json_path:
        try:
            data = load_scan_file(scan_json_path)
        except ScanLoadError as e:
            error = str(e)
    _define_textual_classes()
    app = globals()["ExploticaTUI"](data, scan_json_path if data else None,
                                    load_error=error)
    try:
        app.run()
    finally:
        app.shutdown_children()
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    p = argparse.ArgumentParser(
        prog="explotica-tui",
        description="Interactive TUI for Explotica: browse scan results and "
                    "start scans.",
    )
    p.add_argument("scan_json", nargs="?", default=None,
                   help="Scan JSON to open (optional — without it the TUI "
                        "opens empty; use Scan Setup or History).")
    args = p.parse_args(argv)
    return run(args.scan_json)


if __name__ == "__main__":
    sys.exit(main())
