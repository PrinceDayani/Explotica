"""Live web dashboard — FastAPI + Cytoscape.js network graph + scan launcher.

Serves a single-page dashboard showing hosts as nodes, open ports as labeled
sub-nodes, with severity-colored hosts and a clickable detail drawer.

It is also a *control panel*: from the browser you can pick a target and a
scan profile and launch a scan. Scans run as `python -m explotica` child
processes (core.childproc.spawn_scan: UTF-8 pipes, closed stdin, own process
group) managed by an in-process job manager, and can be cancelled.

Security model (the panel can start active scans, so it is hardened like any
other local web app that holds a capability):
  - Host-header allowlist: only 127.0.0.1 / localhost / [::1] on the served
    port (plus the bind host with --allow-remote). Blocks DNS rebinding, which
    would otherwise let any web page read scan results (hashes, credentials).
  - A random per-server token is embedded in the served page and REQUIRED
    (constant-time compare) in the X-Explotica-Token header on every /api
    request. Cross-site pages can't read the page, so they can't forge it.
  - State-changing requests are also rejected when their Origin (or
    Sec-Fetch-Site) says they came from another site, and must be JSON.
  - The launcher does NOT accept raw CLI flags from the browser. It sends
    {target, profile, aggressive, safe_mode, authorized}; argv is built
    server-side from the fixed PROFILES allowlist, the target is validated
    (strict charset, parseable scope, size cap) and the child is spawned with
    a list argv (no shell).
  - Profiles that run ACTIVE/INTRUSIVE checks require an explicit
    `authorized: true` from the UI (a checkbox listing the checks) before the
    child gets `--yes`. Without it the child would hit the CLI's own gate with
    a closed stdin and abort (fail closed).
  - Scan data is UNTRUSTED in the frontend: everything is inserted as text
    nodes; only http(s) links are ever rendered. /api/scan returns a trimmed
    view (no extra_findings payloads, no hashes or credentials).
  - All JS/CSS (including a pinned, vendored Cytoscape) is served from the app
    itself; the CSP allows scripts from 'self' only and forbids framing.
  - Binds 127.0.0.1 by default; a non-loopback bind needs --allow-remote.

Run:
  python -m explotica.output.dashboard               # empty, launch from UI
  python -m explotica.output.dashboard scans/full.json
  # then open http://127.0.0.1:8765
"""

# NOTE: no `from __future__ import annotations` here — FastAPI must see the
# real `Request` class (imported lazily inside create_app) on route params.

import functools
import hmac
import html
import json
import logging
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from ..core.childproc import scan_command, spawn_scan, terminate_scan

log = logging.getLogger(__name__)


def fastapi_available() -> bool:
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        return True
    except ImportError:
        return False


# ── Static assets (served by the app itself; no CDN) ─────────────────────
STATIC_DIR = Path(__file__).with_name("static")
CYTOSCAPE_VERSION = "3.35.1"
CYTOSCAPE_FILE = f"cytoscape-{CYTOSCAPE_VERSION}.min.js"
# name -> media type. Only these names are ever served (no path joins on
# user input, so no traversal).
_STATIC_FILES: dict[str, str] = {   # Starlette appends "; charset=utf-8"
    CYTOSCAPE_FILE: "text/javascript",
    "dashboard.js": "text/javascript",
    "dashboard.css": "text/css",
}

TOKEN_HEADER = "X-Explotica-Token"

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'")


# ── Scan launcher: profiles + job manager ────────────────────────────────
# IMPORTANT: the browser may ONLY pick a profile name from this dict. It can
# never inject arbitrary flags. The opt-in super-preset (--all-the-things:
# default creds, takeover, SMTP relay, fuzzing) stays CLI-only.
PROFILES: dict[str, dict[str, Any]] = {
    "discovery": {
        "label": "Discovery",
        "desc": "Host discovery + top 100 TCP ports. No banners, no extra probes.",
        "flags": ["-p", "top100", "--no-banners"],
    },
    "quick": {
        "label": "Quick",
        "desc": "Top 100 ports + banner grab + passive CVE match "
                "(product names are looked up at NVD).",
        "flags": ["-p", "top100", "--vuln-scan"],
    },
    "standard": {
        "label": "Standard",
        "desc": "Top 1000 ports + active version probes + CVE match.",
        "flags": ["-p", "top1000", "--vuln-scan", "--deep"],
    },
    "web": {
        "label": "Web",
        "desc": "Top 1000 ports + web crawl + HTTP audit (methods/CORS/GraphQL/"
                "WP users) + CVE match.",
        "flags": ["-p", "top1000", "--vuln-scan", "--web-crawl", "--http-audit"],
    },
    "full": {
        "label": "Full coverage (intrusive)",
        "desc": "Every --full-coverage module, aggressive timing. INTRUSIVE: "
                "nmap NSE vuln scripts, CVE verification probes and ICS probes "
                "(turn on Safe mode to skip those); UDP scan, DNS brute force, "
                "DHCP/traceroute; discloses the target to NVD, Shodan, crt.sh "
                "and RDAP. Authorized targets only.",
        "flags": ["--full-coverage"],
    },
}

# Target must start alphanumeric (blocks argparse flag injection via leading
# '-') and contain only host/CIDR-safe characters. Covers IPv4, IPv4/CIDR,
# IPv6, and hostnames.
_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-/]{0,253}$")

# Cap concurrent browser-launched scans so the box can't be DoS'd from the UI.
_MAX_ACTIVE_JOBS = 4
# Hard ceiling on subprocess wall-clock (seconds).
_JOB_TIMEOUT = 3600
# How much child output to keep per job for the failure view.
_TAIL_CHARS = 6000

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


class AuthorizationRequired(Exception):
    """The profile runs active checks and the UI did not confirm authorization."""

    def __init__(self, checks: list[str]):
        super().__init__("this profile runs active checks — confirm you are "
                         "authorized to scan the target")
        self.checks = checks


def parse_bool(value: Any, field: str = "value") -> bool:
    """Strict boolean parsing for JSON bodies: "false" is False, junk is an error."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in _TRUE:
        return True
    if isinstance(value, str) and value.strip().lower() in _FALSE:
        return False
    raise ValueError(f"'{field}' must be a boolean")


def validate_target(target: str) -> Optional[str]:
    """Return an error string if the target is unsafe/invalid, else None."""
    if not target:
        return "target is required"
    if len(target) > 253:
        return "target too long"
    if not _TARGET_RE.match(target):
        return ("invalid target — use an IP, CIDR, or hostname "
                "(no leading dash, spaces, or shell characters)")
    from ..safety_kit.safety import Scope
    try:
        Scope.from_target(target)
    except ValueError as e:
        return f"invalid target: {e}"
    from ..cli import LARGE_TARGET_ADDRESSES, target_size
    n_addr, v6_block = target_size(target)
    if v6_block > LARGE_TARGET_ADDRESSES:
        return ("IPv6 ranges larger than a /112 can't be swept — list the "
                "hosts explicitly")
    if n_addr > LARGE_TARGET_ADDRESSES:
        return (f"target has {n_addr:,} addresses — the dashboard is capped at "
                f"{LARGE_TARGET_ADDRESSES:,} (a /16). Narrow it, or use the CLI "
                "with --allow-large-target.")
    return None


def profile_flags(profile: str, *, aggressive: bool = False,
                  safe_mode: bool = False) -> list[str]:
    flags = list(PROFILES[profile]["flags"])
    if aggressive and "--full-coverage" not in flags and "--aggressive" not in flags:
        flags.append("--aggressive")
    if safe_mode:
        flags.append("--safe-mode")
    return flags


@functools.lru_cache(maxsize=32)
def _checks_cached(profile: str, safe_mode: bool) -> tuple[str, ...]:
    from ..cli import active_checks_for_argv
    return tuple(active_checks_for_argv(
        ["127.0.0.1", *profile_flags(profile, safe_mode=safe_mode)]))


def profile_active_checks(profile: str, *, safe_mode: bool = False) -> list[str]:
    """ACTIVE/INTRUSIVE checks a profile runs (the CLI's own classification)."""
    return list(_checks_cached(profile, bool(safe_mode)))


def _clean_lines(text: str) -> list[str]:
    out = []
    for line in _ANSI_RE.sub("", text or "").splitlines():
        line = line.strip()
        if line and not set(line) <= set("=-─━ "):
            out.append(line)
    return out


def failure_reason(stdout: str, stderr: str, returncode: Optional[int]) -> str:
    """Best one-line explanation of why a child scan failed.

    The CLI prints its own errors (invalid target, permission denied, …) to
    STDOUT via Rich; stderr carries logs, the authorization banner and
    Python tracebacks. Prefer a traceback's final line, then the CLI's last
    stdout line, then stderr.
    """
    err_lines = _clean_lines(stderr)
    if any(line.startswith("Traceback") for line in err_lines) and err_lines:
        return err_lines[-1][:300]
    out_lines = _clean_lines(stdout)
    if out_lines:
        return out_lines[-1][:300]
    if err_lines:
        return err_lines[-1][:300]
    return f"scan exited with code {returncode} and wrote no results"


def _tail(stdout: str, stderr: str) -> str:
    text = _ANSI_RE.sub("", stdout or "").rstrip()
    err = _ANSI_RE.sub("", stderr or "").rstrip()
    if err:
        text += ("\n" if text else "") + "--- stderr ---\n" + err
    return text[-_TAIL_CHARS:]


def _read_result(path: Path) -> tuple[bool, Optional[int], int]:
    """(usable, host_count, error_notice_count) for a job's JSON output."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, None, 0
    if not isinstance(data, dict):
        return False, None, 0
    hosts = data.get("hosts")
    hosts = hosts if isinstance(hosts, list) else []
    notices = data.get("notices")
    notices = notices if isinstance(notices, list) else []
    errors = sum(1 for n in notices if isinstance(n, dict) and n.get("level") == "error")
    return True, len(hosts), errors


class ScanJobManager:
    """Runs `python -m explotica` scans as tracked, cancellable child processes.

    One daemon thread per job; all job state is guarded by a single lock.
    When a job finishes with a usable result, ``on_complete(job_id, path,
    host_count)`` is called so the server can decide whether to show it.
    """

    def __init__(self, out_dir: Path, on_complete: Optional[Callable] = None) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._seq = 0
        self._out_dir = Path(out_dir)
        self._out_dir.mkdir(parents=True, exist_ok=True)
        self._on_complete = on_complete

    @property
    def out_dir(self) -> Path:
        return self._out_dir

    def _public(self, job: dict[str, Any]) -> dict[str, Any]:
        """A browser-safe view of a job (no filesystem paths, no argv)."""
        return {
            "id": job["id"],
            "target": job["target"],
            "profile": job["profile"],
            "aggressive": job["aggressive"],
            "safe_mode": job.get("safe_mode", False),
            "state": job["state"],
            "returncode": job["returncode"],
            "started_at": job["started_at"],
            "ended_at": job["ended_at"],
            "error": job["error"],
            "warning": job.get("warning"),
            "tail": job["tail"],
            "host_count": job.get("host_count"),
            "cancel_requested": job.get("cancel_requested", False),
            "has_result": bool(job.get("result_ok")),
        }

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values()
                       if j["state"] in ("queued", "running"))

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            jobs = sorted(self._jobs.values(), key=lambda j: j["seq"], reverse=True)
            return [self._public(j) for j in jobs]

    def get(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return self._public(job) if job else None

    def result_path(self, job_id: str) -> Optional[Path]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or not job.get("result_ok"):
                return None
            return Path(job["out"])

    def start(self, target: str, profile: str, aggressive: bool = False, *,
              safe_mode: bool = False, authorized: bool = False) -> dict[str, Any]:
        err = validate_target(target)
        if err:
            raise ValueError(err)
        if profile not in PROFILES:
            raise ValueError(f"unknown profile '{profile}'")
        checks = profile_active_checks(profile, safe_mode=safe_mode)
        if checks and authorized is not True:
            raise AuthorizationRequired(checks)

        with self._lock:
            active = sum(1 for j in self._jobs.values()
                         if j["state"] in ("queued", "running"))
            if active >= _MAX_ACTIVE_JOBS:
                raise RuntimeError(f"too many scans running (max {_MAX_ACTIVE_JOBS}); "
                                   "wait for one to finish or cancel one")
            self._seq += 1
            seq = self._seq
            job_id = f"job-{seq}"
            job = {
                "id": job_id, "seq": seq, "target": target, "profile": profile,
                "aggressive": bool(aggressive), "safe_mode": bool(safe_mode),
                "authorized": bool(checks) and authorized is True,
                "state": "queued", "returncode": None,
                "started_at": time.time(), "ended_at": None,
                "error": None, "warning": None, "tail": "",
                "out": str(self._out_dir / f"{job_id}.json"),
                "proc": None, "cancel_requested": False,
                "result_ok": False, "host_count": None,
            }
            self._jobs[job_id] = job
            public = self._public(job)

        t = threading.Thread(target=self._run, args=(job_id,), daemon=True,
                             name=f"explotica-dash-{job_id}")
        t.start()
        return public

    def cancel(self, job_id: str) -> Optional[dict[str, Any]]:
        """Request cancellation. Returns the job, or None if unknown.

        Raises RuntimeError if the job already finished.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if job["state"] not in ("queued", "running"):
                raise RuntimeError(f"job is already {job['state']}")
            job["cancel_requested"] = True
            proc = job.get("proc")
            public = self._public(job)
        if proc is not None:
            # terminate_scan waits for a graceful stop — don't block the request.
            threading.Thread(target=terminate_scan, args=(proc,), daemon=True).start()
        return public

    def build_argv(self, job: dict[str, Any]) -> list[str]:
        """explotica argv for a job (server-side only; never from the browser)."""
        argv = [job["target"],
                *profile_flags(job["profile"], aggressive=job.get("aggressive", False),
                               safe_mode=job.get("safe_mode", False)),
                "--json", job["out"], "--log-level", "WARNING"]
        # --yes only after the operator confirmed authorization in the UI. The
        # child's stdin is closed, so without it the CLI gate aborts the scan.
        if job.get("authorized"):
            argv.append("--yes")
        return argv

    def _build_cmd(self, job: dict[str, Any]) -> list[str]:
        """Full command line (python -m explotica ...) — for logs/tests."""
        return scan_command(self.build_argv(job))

    def _finish(self, job: dict[str, Any], **fields: Any) -> None:
        with self._lock:
            job.update(fields)
            job["ended_at"] = time.time()
            job["proc"] = None

    def _run(self, job_id: str) -> None:
        with self._lock:
            job = self._jobs[job_id]
            if job["cancel_requested"]:
                job.update(state="cancelled", error="cancelled before start",
                           ended_at=time.time())
                return
            job["state"] = "running"
            argv = self.build_argv(job)
        try:
            proc = spawn_scan(argv)
        except OSError as e:
            self._finish(job, state="failed", error=f"could not start scan: {e}"[:300])
            return
        with self._lock:
            job["proc"] = proc
            cancel_now = job["cancel_requested"]
        if cancel_now:
            threading.Thread(target=terminate_scan, args=(proc,), daemon=True).start()

        timed_out = False
        try:
            try:
                out_b, err_b = proc.communicate(timeout=_JOB_TIMEOUT)
            except subprocess.TimeoutExpired:
                timed_out = True
                terminate_scan(proc)
                out_b, err_b = proc.communicate()
        except Exception as e:  # noqa: BLE001 — a job must always end
            log.exception("scan job %s crashed", job_id)
            self._finish(job, state="failed", error=str(e)[:300])
            return

        out = (out_b or b"").decode("utf-8", "replace") if isinstance(out_b, bytes) else (out_b or "")
        err = (err_b or b"").decode("utf-8", "replace") if isinstance(err_b, bytes) else (err_b or "")
        rc = proc.returncode
        result_ok, host_count, error_notices = _read_result(Path(job["out"]))
        with self._lock:
            cancelled = job["cancel_requested"]

        fields: dict[str, Any] = {"returncode": rc, "tail": _tail(out, err),
                                  "result_ok": result_ok, "host_count": host_count}
        if cancelled:
            fields.update(state="cancelled",
                          error="cancelled" + (" — partial results saved"
                                               if result_ok else ""))
        elif timed_out:
            fields.update(state="failed",
                          error=f"scan exceeded the {_JOB_TIMEOUT}s timeout"
                                + (" — partial results saved" if result_ok else ""))
        elif result_ok and rc == 130:
            fields.update(state="cancelled", error="interrupted — partial results saved")
        elif result_ok and rc in (0, 1):
            fields["state"] = "done"
            if rc == 1 or error_notices:
                fields["warning"] = ("completed, but some checks failed — "
                                     "see the notices panel")
        else:
            fields.update(state="failed", error=failure_reason(out, err, rc))
        self._finish(job, **fields)

        if fields["state"] == "done" and self._on_complete:
            try:
                self._on_complete(job_id, Path(job["out"]), host_count or 0)
            except Exception:  # noqa: BLE001
                log.exception("on_complete for %s failed", job_id)


# ── Trimmed scan view for the browser ─────────────────────────────────────
_SAFE_URL_RE = re.compile(r"^https?://[^\s<>\"']+$", re.IGNORECASE)


def _clip(value: Any, n: int) -> Optional[str]:
    if value is None:
        return None
    s = str(value)
    return s if len(s) <= n else s[:n] + "…"


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None




def scan_view(data: Any) -> dict[str, Any]:
    """Whitelist the fields the UI renders. Never forwards extra_findings
    payloads (hashes, credentials), per-port intel blobs or paths."""
    if not isinstance(data, dict):
        raise ValueError("scan JSON is not an object")
    hosts_out: list[dict[str, Any]] = []
    for h in data.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        ports_out = []
        hidden = 0
        for p in h.get("ports") or []:
            if not isinstance(p, dict):
                continue
            if (p.get("state") or "open") != "open":
                hidden += 1
                continue
            cves = []
            for c in p.get("cves") or []:
                if isinstance(c, dict):
                    cves.append({"id": _clip(c.get("id"), 40),
                                 "severity": _clip(c.get("severity"), 16),
                                 "cvss": _num(c.get("cvss")),
                                 "epss_score": _num(c.get("epss_score")),
                                 "in_kev": bool(c.get("in_kev"))})
            exploits = []
            for e in p.get("exploits") or []:
                if isinstance(e, dict):
                    url = e.get("url")
                    exploits.append({
                        "edb_id": _clip(e.get("edb_id"), 20),
                        "title": _clip(e.get("title"), 120),
                        "url": url if isinstance(url, str) and _SAFE_URL_RE.match(url) else None,
                    })
            ports_out.append({
                "number": p.get("number"),
                "protocol": _clip(p.get("protocol") or "tcp", 8),
                "service": _clip(p.get("service"), 60),
                "iana_guess": bool(p.get("iana_guess")),
                "product_name": _clip(p.get("product_name"), 80),
                "product_version": _clip(p.get("product_version"), 40),
                "banner": _clip(p.get("banner"), 300),
                "cves": cves,
                "exploits": exploits,
            })
        os_hint = h.get("os_hint") if isinstance(h.get("os_hint"), dict) else None
        udp = h.get("udp_services") if isinstance(h.get("udp_services"), dict) else {}
        shodan = udp.get("shodan") if isinstance(udp.get("shodan"), dict) else None
        hosts_out.append({
            "ip": _clip(h.get("ip"), 64) or "?",
            "hostname": _clip(h.get("hostname"), 255),
            "mac": _clip(h.get("mac"), 32),
            "vendor": _clip(h.get("vendor"), 80),
            "is_up": h.get("is_up", True) is not False,
            "ttl": h.get("ttl") if isinstance(h.get("ttl"), int) else None,
            "os_hint": ({"os_family": _clip(os_hint.get("os_family"), 80),
                         "hops_estimate": os_hint.get("hops_estimate")
                         if isinstance(os_hint.get("hops_estimate"), int) else None}
                        if os_hint else None),
            "shodan": ({"ports": len(shodan.get("ports") or []),
                        "vulns": len(shodan.get("vulns") or []),
                        "tags": [str(t)[:30] for t in (shodan.get("tags") or [])][:10]}
                       if shodan else None),
            "udp_services": sorted(str(k)[:30] for k in udp if k != "shodan")[:20],
            "ports": ports_out,
            "hidden_ports": hidden,
        })
    notices = []
    for n in data.get("notices") or []:
        if isinstance(n, dict):
            notices.append({"level": _clip(n.get("level"), 10) or "warning",
                            "source": _clip(n.get("source"), 60),
                            "message": _clip(n.get("message"), 500),
                            "count": n.get("count") if isinstance(n.get("count"), int) else 1})
    from .report import EXTRA_TITLES
    extras = []
    ef = data.get("extra_findings")
    if isinstance(ef, dict):
        for key, val in ef.items():
            if val in (None, {}, []):
                continue
            count = len(val) if isinstance(val, (list, dict)) else 1
            extras.append({"key": _clip(key, 60),
                           "title": EXTRA_TITLES.get(key, str(key).replace("_", " ").capitalize()),
                           "count": count})
    return {
        "target": _clip(data.get("target"), 300),
        "started_at": _clip(data.get("started_at"), 40),
        "finished_at": _clip(data.get("finished_at"), 40),
        "duration_s": _num(data.get("duration_s")),
        "scanner_version": _clip(data.get("scanner_version"), 40),
        "hosts": hosts_out,
        "notices": notices,
        "extra_summary": extras,
        "has_dns": bool(data.get("dns_info")),
        "has_osint": bool(data.get("osint_info")),
        "has_netfabric": bool(data.get("netfabric_info")),
    }


# ── HTML shell (no inline script: CSP allows 'self' scripts only) ────────
_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="explotica-token" content="__TOKEN__">
<meta name="explotica-launch" content="__LAUNCH__">
<title>Explotica Dashboard</title>
<link rel="stylesheet" href="/static/dashboard.css">
<script src="/static/__CYTO__" defer></script>
<script src="/static/dashboard.js" defer></script>
</head>
<body>
<header>
  <h1>Explotica Dashboard</h1>
  <div class="hgroup">
    <div class="meta" id="header-meta">loading...</div>
    <button class="btn" id="new-scan" type="button">+ New scan</button>
  </div>
</header>
<div id="graph">
  <div id="empty">
    <div>No scan loaded yet.</div>
    <button class="btn" id="empty-launch" type="button">Launch a scan</button>
  </div>
</div>
<aside>
  <div id="jobs"></div>
  <input class="search" placeholder="Filter host or CVE..." id="search">
  <div class="stat-row" id="stats"></div>
  <div class="legend">
    <span class="dot" style="background:#ff3b30"></span> Critical &nbsp;
    <span class="dot" style="background:#ff9500"></span> High &nbsp;
    <span class="dot" style="background:#ffcc00"></span> Medium &nbsp;
    <span class="dot" style="background:#34c759"></span> Low &nbsp;
    <span class="dot" style="background:#8b949e"></span> No CVEs
  </div>
  <div id="notices"></div>
  <div id="extras"></div>
  <div id="detail" class="detail"><em>Click a host to see details</em></div>
</aside>

<div class="modal-bg" id="modal-bg">
  <div class="modal" role="dialog" aria-labelledby="modal-title">
    <h2 id="modal-title">Launch a scan</h2>
    <p class="sub">Runs <code>explotica</code> against the target with the chosen profile.</p>
    <div class="err" id="modal-err"></div>
    <div class="field">
      <label for="target">Target (IP, CIDR up to /16, or hostname)</label>
      <input type="text" id="target" placeholder="192.168.1.0/24" autocomplete="off" spellcheck="false">
    </div>
    <div class="field">
      <label>Profile</label>
      <div class="profiles" id="profiles"></div>
    </div>
    <label class="checkrow"><input type="checkbox" id="aggressive"> Aggressive timing (more workers, lower timeouts)</label>
    <label class="checkrow"><input type="checkbox" id="safe-mode"> Safe mode (block intrusive checks: nmap vuln scripts, CVE verification, ICS, credential tests, fuzzing)</label>
    <div class="authbox" id="authbox">
      <div class="authtitle">This profile runs active checks against the target:</div>
      <ul id="auth-checks"></ul>
      <label class="checkrow"><input type="checkbox" id="authorized"> I have explicit authorization to run these checks against this target.</label>
    </div>
    <div class="actions">
      <button class="btn secondary" id="cancel-modal" type="button">Close</button>
      <button class="btn" id="launch-scan" type="button">Launch</button>
    </div>
  </div>
</div>
</body>
</html>
"""


def render_page(token: str, launch_enabled: bool) -> str:
    return (_PAGE.replace("__TOKEN__", html.escape(token, quote=True))
                 .replace("__LAUNCH__", "1" if launch_enabled else "0")
                 .replace("__CYTO__", CYTOSCAPE_FILE))


# Kept for backwards compatibility with code that imported the template.
DASHBOARD_HTML = render_page("", True)


# ── Host / Origin allowlists ──────────────────────────────────────────────
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
_WILDCARD_BINDS = ("0.0.0.0", "::", "")


def _host_for_header(name: str) -> str:
    name = name.strip().lower()
    if ":" in name and not name.startswith("["):
        return f"[{name}]"          # bare IPv6 literal
    return name


def allowed_host_headers(port: int, bind_host: str = "127.0.0.1", *,
                         allow_remote: bool = False,
                         extra_hosts: Optional[list[str]] = None) -> set[str]:
    """Exact Host header values the server answers to."""
    names = list(_LOOPBACK_HOSTS)
    if allow_remote or bind_host not in ("127.0.0.1", "localhost", "::1"):
        if bind_host in _WILDCARD_BINDS:
            # Bound to every interface: accept this machine's own names/IPs.
            try:
                hn = socket.gethostname()
                names += [hn, socket.getfqdn()]
                for info in socket.getaddrinfo(hn, None):
                    names.append(info[4][0])
            except OSError:
                pass
        else:
            names.append(bind_host)
    names += list(extra_hosts or [])
    out: set[str] = set()
    for n in names:
        if not n:
            continue
        h = _host_for_header(n)
        out.add(f"{h}:{port}")
        if port == 80:
            out.add(h)
    return out


def _origins_for(hosts: set[str]) -> set[str]:
    return {f"http://{h}" for h in hosts}


DEFAULT_PORT = 8765


def pick_port(host: str = "127.0.0.1", preferred: int = DEFAULT_PORT, *,
              fallback: bool = True) -> int:
    """Port to serve on.

    preferred=0 → any free port. Otherwise `preferred` if it's free; if not
    and `fallback`, the next free port in preferred+1..+20, then any free
    port. Without fallback a busy port raises OSError — an explicitly
    requested port must never move silently.
    """
    bind_host = host if host not in ("", "localhost") else "127.0.0.1"
    if preferred and _port_free(host, preferred):
        return preferred
    if preferred and not fallback:
        raise OSError(f"port {preferred} on {host} is already in use — pick "
                      "another port (--port N, or --port 0 for any free port)")
    for cand in (range(preferred + 1, min(preferred + 21, 65536)) if preferred else ()):
        if _port_free(host, cand):
            return cand
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((bind_host, 0))
        return s.getsockname()[1]


def _port_free(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind((host if host not in ("", "localhost") else "127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ── App factory ──────────────────────────────────────────────────────────
def create_app(json_path: Optional[str] = None, *, host: str = "127.0.0.1",
               port: int = 8765, allow_launch: bool = True,
               allow_remote: bool = False, allowed_hosts: Optional[list[str]] = None,
               token: Optional[str] = None, job_dir: Optional[Path] = None):
    """Build the FastAPI app (no server). `app.state` exposes token / manager."""
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import HTMLResponse, JSONResponse, Response

    token = token or secrets.token_urlsafe(32)
    hosts_ok = allowed_host_headers(port, host, allow_remote=allow_remote,
                                    extra_hosts=allowed_hosts)
    origins_ok = _origins_for(hosts_ok)

    app = FastAPI(title="Explotica Dashboard", version="0.3.0",
                  docs_url=None, redoc_url=None, openapi_url=None)

    lock = threading.Lock()
    state: dict[str, Any] = {
        "scan_path": Path(json_path) if json_path else None,
        "job_id": None,
    }

    def _on_complete(job_id: str, path: Path, host_count: int) -> None:
        # A job that found nothing must not wipe the view the user is
        # looking at; its card gets a "View" button instead.
        if host_count > 0:
            with lock:
                state["scan_path"] = path
                state["job_id"] = job_id

    if job_dir is None:
        job_dir = Path(tempfile.mkdtemp(prefix="explotica_dash_"))
    mgr = ScanJobManager(job_dir, on_complete=_on_complete)
    app.state.token = token
    app.state.manager = mgr
    app.state.allowed_hosts = hosts_ok
    app.state.view = state

    def _deny(status: int, detail: str) -> Response:
        return JSONResponse({"detail": detail}, status_code=status)

    def _token_ok(value: Optional[str]) -> bool:
        if not value:
            return False
        return hmac.compare_digest(value.encode("utf-8", "replace"),
                                   token.encode("utf-8"))

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host_hdr = (request.headers.get("host") or "").strip().lower()
        if host_hdr not in hosts_ok:
            return _deny(403, "Host not allowed (open the dashboard via "
                              "http://127.0.0.1:%d)" % port)
        path = request.url.path
        method = request.method.upper()
        if method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin is not None and origin.strip().lower() not in origins_ok:
                return _deny(403, "cross-origin request rejected")
            site = request.headers.get("sec-fetch-site")
            if site is not None and site.lower() not in ("same-origin", "none"):
                return _deny(403, "cross-site request rejected")
        if path.startswith("/api/") and path != "/api/health":
            if not _token_ok(request.headers.get(TOKEN_HEADER)):
                return _deny(403, "missing or invalid dashboard token — reload the page")
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if path == "/" or path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", response_class=HTMLResponse)
    def root():
        return HTMLResponse(render_page(token, allow_launch))

    @app.get("/static/{name}")
    def static(name: str):
        media = _STATIC_FILES.get(name)
        if media is None:
            raise HTTPException(404, "not found")
        try:
            body = (STATIC_DIR / name).read_bytes()
        except OSError:
            raise HTTPException(404, "asset missing from this install")
        return Response(body, media_type=media)

    @app.get("/api/scan")
    def get_scan():
        with lock:
            p = state["scan_path"]
        if not p or not p.exists():
            raise HTTPException(404, "No scan loaded yet")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return JSONResponse(scan_view(data))
        except (ValueError, OSError) as e:
            raise HTTPException(500, f"Failed to load scan: {e}"[:300])

    @app.get("/api/profiles")
    def get_profiles():
        out = {}
        for k, v in PROFILES.items():
            try:
                checks = profile_active_checks(k)
                checks_safe = profile_active_checks(k, safe_mode=True)
            except ValueError:
                checks, checks_safe = [], []
            out[k] = {"label": v["label"], "desc": v["desc"],
                      "active_checks": checks, "active_checks_safe": checks_safe}
        return out

    @app.get("/api/jobs")
    def get_jobs():
        with lock:
            current = state["job_id"]
        jobs = mgr.list_jobs()
        for j in jobs:
            j["current"] = j["id"] == current
        return jobs

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str):
        job = mgr.get(job_id)
        if not job:
            raise HTTPException(404, "Unknown job")
        return job

    async def _json_body(request: Request) -> dict:
        ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise HTTPException(415, "Content-Type must be application/json")
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "body is not valid JSON")
        if not isinstance(body, dict):
            raise HTTPException(400, "body must be a JSON object")
        return body

    if allow_launch:
        @app.post("/api/scan")
        async def start_scan(request: Request):
            req = await _json_body(request)
            target = str(req.get("target") or "").strip()
            profile = str(req.get("profile") or "quick").strip()
            try:
                aggressive = parse_bool(req.get("aggressive"), "aggressive")
                safe_mode = parse_bool(req.get("safe_mode"), "safe_mode")
            except ValueError as e:
                raise HTTPException(400, str(e))
            authorized = req.get("authorized") is True
            try:
                job = mgr.start(target, profile, aggressive,
                                safe_mode=safe_mode, authorized=authorized)
            except AuthorizationRequired as e:
                return JSONResponse({"detail": str(e), "active_checks": e.checks},
                                    status_code=403)
            except ValueError as e:
                raise HTTPException(400, str(e))
            except RuntimeError as e:
                raise HTTPException(429, str(e))
            return {"job_id": job["id"], "job": job}

        @app.post("/api/jobs/{job_id}/cancel")
        def cancel_job(job_id: str):
            try:
                job = mgr.cancel(job_id)
            except RuntimeError as e:
                raise HTTPException(409, str(e))
            if job is None:
                raise HTTPException(404, "Unknown job")
            return job

        @app.post("/api/jobs/{job_id}/view")
        def view_job(job_id: str):
            p = mgr.result_path(job_id)
            if p is None or not p.exists():
                raise HTTPException(404, "That job has no results to show")
            with lock:
                state["scan_path"] = p
                state["job_id"] = job_id
            return {"ok": True}
    else:
        @app.post("/api/scan")
        def start_scan_disabled():
            raise HTTPException(403, "Scan launching is disabled (viewer mode)")

    @app.get("/api/health")
    def health():
        with lock:
            p = state["scan_path"]
        return {"ok": True, "scan_loaded": bool(p and p.exists()),
                "launch_enabled": allow_launch,
                "active_jobs": mgr.active_count()}

    return app


# ── server ───────────────────────────────────────────────────────────────
def serve(json_path: Optional[str] = None, *, host: str = "127.0.0.1",
          port: int = DEFAULT_PORT, allow_launch: bool = True,
          allow_remote: bool = False,
          allowed_hosts: Optional[list[str]] = None,
          port_fallback: bool = False) -> None:
    """Launch the dashboard server (blocks until Ctrl+C).

    json_path: optional initial scan to display. If None, the dashboard
               starts empty and you launch scans from the UI.
    allow_launch: if False, the scan-launch endpoints are disabled (viewer).
    port_fallback: if the port is busy, serve on the next free one (the
                   real URL is printed). port=0 always means "any free port".
    Raises OSError if the port can't be bound (e.g. already in use).
    """
    from ..core.stdio import ensure_utf8_stdio
    ensure_utf8_stdio()
    if not fastapi_available():
        print("[!] fastapi + uvicorn required for dashboard.")
        print("    Install: pip install fastapi uvicorn[standard]")
        raise SystemExit(1)
    requested = port
    port = pick_port(host, port, fallback=port_fallback)
    if requested and port != requested:
        print(f"[*] Port {requested} is busy - using {port} instead")

    import uvicorn
    app = create_app(json_path, host=host, port=port, allow_launch=allow_launch,
                     allow_remote=allow_remote, allowed_hosts=allowed_hosts)
    shown = f"[{host}]" if ":" in host else host
    print(f"[*] Serving Explotica dashboard at http://{shown}:{port}")
    if json_path:
        print(f"[*] Loading scan from: {json_path}")
    if allow_launch:
        print("[*] Scan launching ENABLED - open the page and click '+ New scan'")
        print(f"[*] Results of scans started from the page go to: "
              f"{app.state.manager.out_dir}")
    if host not in ("127.0.0.1", "localhost", "::1") and allow_launch:
        print("[!] WARNING: bound to a non-loopback address with scan launching")
        print("[!]          enabled. Anyone who can reach this port and load the")
        print("[!]          page can start active scans. Use --no-launch for a")
        print("[!]          read-only viewer.")
    print("[*] Press Ctrl+C to stop")
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning")
    except SystemExit as e:
        # uvicorn calls sys.exit(1) when it can't bind — don't let that kill
        # a host process such as the REPL shell.
        if e.code not in (0, None):
            raise OSError(f"dashboard server failed to start on {host}:{port} "
                          "(port in use?)") from None


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    from ..core.stdio import ensure_utf8_stdio
    ensure_utf8_stdio()
    p = argparse.ArgumentParser(
        prog="explotica-dashboard",
        description="Live web dashboard + scan launcher for Explotica.",
    )
    p.add_argument("scan_json", nargs="?", default=None,
                   help="Optional scan JSON to display on start (from --json). "
                        "Omit to start empty and launch scans from the UI.")
    p.add_argument("--host", default="127.0.0.1",
                   help="Bind interface (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=None,
                   help=f"Listen port (default {DEFAULT_PORT}, or the next free "
                        "port if it's busy; an explicit port is never moved; "
                        "0 = any free port)")
    p.add_argument("--allow-remote", action="store_true",
                   help="Permit binding to a non-loopback --host (required "
                        "to expose the dashboard off-box; understand the risk).")
    p.add_argument("--allowed-host", action="append", default=[], metavar="NAME",
                   help="Extra Host-header name the server answers to (e.g. a "
                        "DNS name for --allow-remote). Repeatable.")
    p.add_argument("--no-launch", action="store_true",
                   help="Read-only viewer: disable the scan-launch endpoints.")
    args = p.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
        print(f"[!] Refusing to bind to non-loopback host '{args.host}' without "
              f"--allow-remote.")
        print("[!] The dashboard can launch active scans; exposing it off-box is")
        print("[!] dangerous. Re-run with --allow-remote (and ideally --no-launch).")
        return 2

    try:
        serve(args.scan_json, host=args.host,
              port=DEFAULT_PORT if args.port is None else args.port,
              allow_launch=not args.no_launch, allow_remote=args.allow_remote,
              allowed_hosts=args.allowed_host, port_fallback=args.port is None)
    except OSError as e:
        print(f"[!] {e}")
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
