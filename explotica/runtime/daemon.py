"""Continuous monitoring daemon — scheduled scans + diff alerts.

Architecture:
  - SQLite DB at ~/.cache/explotica/monitor.db
  - Each cycle runs a child `explotica` scan, stores its OPEN ports and CVEs,
    and diffs them against the previous good scan of the same target.
  - Alerts (console always; Slack / generic webhook optional) are persisted
    and retried until delivered, so a webhook outage doesn't lose a finding.

Run:
  explotica-daemon --target 192.168.1.0/24 --interval 6h \\
    --scan-args="--ports top1000 --vuln-scan --epss-kev" \\
    --slack-webhook https://hooks.slack.com/...

Active --scan-args (anything beyond a passive scan) need --yes on the daemon
itself: it runs unattended, so authorization is given once, at startup.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shlex
import signal
import sqlite3
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

DEFAULT_DB = Path(
    os.environ.get("EXPLOTICA_CACHE_DIR",
                   Path.home() / ".cache" / "explotica")
) / "monitor.db"

# Options whose VALUE is a secret — never logged.
_SECRET_OPTS = frozenset({
    "--ssh-creds", "--winrm-creds", "--ad-creds", "--db-creds",
    "--kube-token", "--snmp-community", "--web-login-creds",
})

# Re-alert on a failure streak at 1, then every N consecutive failures.
FAILURE_REALERT_EVERY = 5


# ── SQLite schema ─────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  duration_s REAL,
  json_path TEXT,
  host_count INTEGER,
  open_port_count INTEGER,
  cve_count INTEGER,
  kev_count INTEGER,
  degraded INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ports (
  scan_id INTEGER REFERENCES scans(id),
  host_ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp',
  service TEXT,
  product TEXT
);

CREATE TABLE IF NOT EXISTS cves (
  scan_id INTEGER REFERENCES scans(id),
  host_ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp',
  cve_id TEXT NOT NULL,
  severity TEXT,
  cvss REAL,
  epss REAL,
  in_kev INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  channel TEXT NOT NULL,          -- 'slack' | 'webhook'
  payload TEXT NOT NULL,
  delivered INTEGER DEFAULT 0,
  attempts INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ports_scan ON ports(scan_id);
CREATE INDEX IF NOT EXISTS idx_cves_scan ON cves(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
"""


def _conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(db_path))
    c.executescript(SCHEMA)
    cols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
    if "degraded" not in cols:  # DB created by an older version
        c.execute("ALTER TABLE scans ADD COLUMN degraded INTEGER DEFAULT 0")
    c.row_factory = sqlite3.Row
    return c


# ── Scan validation + persistence ─────────────────────────────────────────
def scan_problem(scan: dict, returncode: int) -> Optional[str]:
    """Why this scan must NOT be ingested (None = usable).

    A crashed or interrupted scan would otherwise be diffed as if every
    missing port had closed — and the next good scan would re-announce them
    all as "new".
    """
    if not isinstance(scan, dict):
        return "scan JSON is not an object"
    if scan.get("in_progress"):
        return "scan is an unfinished checkpoint"
    if any(n.get("source") == "shutdown" for n in scan.get("notices") or []):
        return "scan was interrupted"
    if returncode not in (0, 1):
        return f"scan exited with code {returncode}"
    return None


def is_degraded(scan: dict) -> bool:
    """A scan with error notices (a lookup/module failed) can't be trusted
    to say something DISAPPEARED — only that something appeared."""
    return any(n.get("level") == "error" for n in scan.get("notices") or [])


def _open_ports(host: dict) -> list[dict]:
    # Scans before Phase 56 had no state field: every stored port was open.
    return [p for p in host.get("ports", []) if p.get("state", "open") == "open"]


def _persist_scan(db: sqlite3.Connection, scan: dict, json_path: str) -> int:
    """Insert a scan's open ports + CVEs; return scan_id."""
    hosts = scan.get("hosts", [])
    port_rows, cve_rows = [], []
    for h in hosts:
        for p in _open_ports(h):
            proto = p.get("protocol") or "tcp"
            port_rows.append((h["ip"], p["number"], proto, p.get("service"),
                              p.get("product_name")))
            for c in p.get("cves", []):
                if c.get("id"):
                    cve_rows.append((h["ip"], p["number"], proto, c["id"],
                                     c.get("severity"), c.get("cvss"),
                                     c.get("epss_score"), int(bool(c.get("in_kev")))))
    cur = db.execute(
        "INSERT INTO scans (target, started_at, finished_at, duration_s, json_path, "
        "host_count, open_port_count, cve_count, kev_count, degraded) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (scan.get("target"), scan.get("started_at") or "", scan.get("finished_at"),
         scan.get("duration_s"), json_path, len(hosts), len(port_rows),
         len(cve_rows), sum(r[7] for r in cve_rows), int(is_degraded(scan))))
    scan_id = cur.lastrowid
    db.executemany("INSERT INTO ports (scan_id, host_ip, port, protocol, service, "
                   "product) VALUES (?, ?, ?, ?, ?, ?)",
                   [(scan_id, *r) for r in port_rows])
    db.executemany("INSERT INTO cves (scan_id, host_ip, port, protocol, cve_id, "
                   "severity, cvss, epss, in_kev) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   [(scan_id, *r) for r in cve_rows])
    db.commit()
    return scan_id


_PORT_DIFF = """
SELECT DISTINCT a.host_ip, a.port, a.protocol, a.service FROM ports a
WHERE a.scan_id = ? AND NOT EXISTS (
  SELECT 1 FROM ports b WHERE b.scan_id = ? AND b.host_ip = a.host_ip
    AND b.port = a.port AND b.protocol = a.protocol)
"""
_CVE_DIFF = """
SELECT DISTINCT a.host_ip, a.port, a.protocol, a.cve_id, a.severity, a.cvss,
       a.epss, a.in_kev FROM cves a
WHERE a.scan_id = ? AND NOT EXISTS (
  SELECT 1 FROM cves b WHERE b.scan_id = ? AND b.host_ip = a.host_ip
    AND b.port = a.port AND b.protocol = a.protocol AND b.cve_id = a.cve_id)
"""


def _diff_scans(db: sqlite3.Connection, target: str, current_scan_id: int) -> dict:
    """Compare a scan to the most recent prior scan of the same target.

    Keys are (host, port, protocol) for ports and (host, port, protocol,
    cve) for CVEs, so the same CVE appearing on a NEW host is a new finding.
    When the current scan is degraded, nothing is reported as gone.
    """
    prev = db.execute("SELECT id FROM scans WHERE target = ? AND id < ? "
                      "ORDER BY id DESC LIMIT 1", (target, current_scan_id)).fetchone()
    degraded = bool(db.execute("SELECT degraded FROM scans WHERE id = ?",
                               (current_scan_id,)).fetchone()[0])
    if prev is None:
        return {"prev_scan_id": None, "first_scan": True, "degraded": degraded,
                "new_ports": [], "gone_ports": [], "new_cves": [], "resolved_cves": []}
    prev_id = prev[0]

    def rows(sql, a, b):
        return [dict(r) for r in db.execute(sql, (a, b)).fetchall()]

    return {
        "prev_scan_id": prev_id,
        "first_scan": False,
        "degraded": degraded,
        "new_ports": rows(_PORT_DIFF, current_scan_id, prev_id),
        "gone_ports": [] if degraded else rows(_PORT_DIFF, prev_id, current_scan_id),
        "new_cves": rows(_CVE_DIFF, current_scan_id, prev_id),
        "resolved_cves": [] if degraded else rows(_CVE_DIFF, prev_id, current_scan_id),
    }


def has_changes(diff: dict) -> bool:
    return any(diff.get(k) for k in ("new_ports", "gone_ports", "new_cves",
                                     "resolved_cves"))


# ── Alerts ────────────────────────────────────────────────────────────────
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sort_cves(cves: list[dict]) -> list[dict]:
    return sorted(cves, key=lambda c: (not c.get("in_kev"), -(c.get("epss") or 0),
                                       -(c.get("cvss") or 0)))


def format_diff_text(target: str, diff: dict) -> str:
    """Human-readable summary (console + Slack)."""
    lines = [f"Explotica monitor — {target}"]
    if diff.get("first_scan"):
        lines.append("baseline recorded (first scan of this target)")
        return "\n".join(lines)
    if not has_changes(diff):
        lines.append("no change since last scan")
    new_cves = _sort_cves(diff.get("new_cves", []))
    if new_cves:
        kev = sum(1 for c in new_cves if c.get("in_kev"))
        lines.append(f"{len(new_cves)} new CVE(s), {kev} KEV-listed:")
        for c in new_cves[:10]:
            lines.append(f"  {c['cve_id']} ({c.get('severity') or '?'} "
                         f"{c.get('cvss') or '?'}) on {c['host_ip']}:{c['port']}/"
                         f"{c.get('protocol', 'tcp')}" + (" KEV" if c.get("in_kev") else ""))
    if diff.get("new_ports"):
        lines.append(f"{len(diff['new_ports'])} new open port(s):")
        for p in diff["new_ports"][:10]:
            lines.append(f"  {p['host_ip']}:{p['port']}/{p.get('protocol', 'tcp')} "
                         f"({p.get('service') or '?'})")
    if diff.get("gone_ports"):
        lines.append(f"{len(diff['gone_ports'])} port(s) no longer open")
    if diff.get("resolved_cves"):
        lines.append(f"{len(diff['resolved_cves'])} CVE finding(s) no longer present")
    if diff.get("degraded"):
        lines.append("(this scan was incomplete — removals are not reported)")
    return "\n".join(lines)


def _post_json(url: str, payload: dict) -> bool:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 — user-configured
        return resp.status < 400


def _redact_url(url: str) -> str:
    """scheme://host/… — webhook paths/queries usually embed the secret."""
    m = re.match(r"^(\w+://[^/?#]+)", url or "")
    return (m.group(1) + "/…") if m else "<webhook>"


def queue_alert(db: sqlite3.Connection, channel: str, payload: dict) -> None:
    db.execute("INSERT INTO alerts (created_at, channel, payload) VALUES (?, ?, ?)",
               (_now(), channel, json.dumps(payload)))
    db.commit()


def deliver_pending(db: sqlite3.Connection, slack_webhook: Optional[str],
                    webhook: Optional[str]) -> int:
    """Try every undelivered alert; returns how many are still pending."""
    urls = {"slack": slack_webhook, "webhook": webhook}
    pending = db.execute("SELECT id, channel, payload FROM alerts "
                         "WHERE delivered = 0 ORDER BY id").fetchall()
    left = 0
    for row in pending:
        url = urls.get(row["channel"])
        if not url:
            continue
        try:
            ok = _post_json(url, json.loads(row["payload"]))
        except Exception as e:  # noqa: BLE001
            log.warning("%s alert to %s failed: %s", row["channel"], _redact_url(url), e)
            ok = False
        db.execute("UPDATE alerts SET attempts = attempts + 1, delivered = ? "
                   "WHERE id = ?", (int(ok), row["id"]))
        left += 0 if ok else 1
    db.commit()
    return left


# ── Scan runner ───────────────────────────────────────────────────────────
def safe_filename(target: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", target).strip("_") or "target"


def redact_args(args: list[str]) -> list[str]:
    out, hide = [], False
    for a in args:
        if hide:
            out.append("***")
            hide = False
            continue
        opt, eq, _val = a.partition("=")
        if opt in _SECRET_OPTS:
            if eq:
                out.append(opt + "=***")
            else:
                out.append(a)
                hide = True
            continue
        out.append(a)
    return out


def run_one_scan(target: str, scan_args: list[str], out_dir: Path, *,
                 authorized: bool = False, timeout_s: int = 6 * 3600
                 ) -> tuple[Optional[dict], str, Optional[str]]:
    """Run one child scan. Returns (scan_dict | None, json_path, problem)."""
    from ..core.childproc import run_scan_blocking
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = out_dir / f"{safe_filename(target)}_{ts}.json"
    argv = [target, "--json", str(json_path), *scan_args]
    if authorized:
        argv.append("--yes")
    log.info("daemon: running scan: explotica %s", " ".join(redact_args(argv)))
    rc, _out, err = run_scan_blocking(argv, timeout=timeout_s)
    if rc == -1:
        return None, str(json_path), "scan timed out"
    if not json_path.exists():
        tail = (err.strip().splitlines() or ["no output"])[-1][:300]
        return None, str(json_path), f"no JSON written (exit {rc}): {tail}"
    try:
        scan = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, str(json_path), f"unreadable JSON: {e}"
    problem = scan_problem(scan, rc)
    return (None if problem else scan), str(json_path), problem


# ── Daemon loop ───────────────────────────────────────────────────────────
class MonitorDaemon:
    def __init__(self, target: str, interval_s: int, scan_args: list[str],
                  out_dir: Path, db_path: Path,
                  slack_webhook: Optional[str] = None,
                  webhook: Optional[str] = None,
                  authorized: bool = False):
        self.target = target
        self.interval_s = interval_s
        self.scan_args = scan_args
        self.out_dir = out_dir
        self.db_path = db_path
        self.slack_webhook = slack_webhook
        self.webhook = webhook
        self.authorized = authorized
        self.running = True
        self.consecutive_failures = 0

    def stop(self, *_):
        log.info("daemon: stop signal received")
        self.running = False

    def run(self):
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                signal.signal(sig, self.stop)
            except (ValueError, OSError) as e:
                log.debug("%s not installable: %s", name, e)
        log.info("daemon: starting target=%s interval=%ds out=%s db=%s",
                 self.target, self.interval_s, self.out_dir, self.db_path)
        while self.running:
            cycle_start = time.time()
            try:
                self._cycle()
            except Exception as e:  # noqa: BLE001
                log.exception("daemon: cycle crashed")
                self._on_failure(f"cycle crashed: {e}")
            wait_s = max(0.0, self.interval_s - (time.time() - cycle_start))
            log.info("daemon: sleeping %.0fs", wait_s)
            end = time.time() + wait_s
            while self.running and time.time() < end:
                time.sleep(min(1.0, end - time.time()))

    def _emit(self, payload: dict, text: str) -> None:
        """Console now; Slack/webhook via the persisted retry queue."""
        print(f"[{_now()}] {text}", flush=True)
        db = _conn(self.db_path)
        try:
            if self.slack_webhook:
                queue_alert(db, "slack", {"text": text})
            if self.webhook:
                queue_alert(db, "webhook", payload)
            left = deliver_pending(db, self.slack_webhook, self.webhook)
            if left:
                log.warning("daemon: %d alert(s) undelivered — will retry next cycle", left)
        finally:
            db.close()

    def _on_failure(self, reason: str) -> None:
        self.consecutive_failures += 1
        n = self.consecutive_failures
        log.warning("daemon: scan cycle failed (%d in a row): %s", n, reason)
        if n == 1 or n % FAILURE_REALERT_EVERY == 0:
            self._emit({"tool": "explotica", "event": "scan_failed",
                        "target": self.target, "consecutive_failures": n,
                        "reason": reason, "ts": _now()},
                       f"Explotica monitor — {self.target}: scan FAILED "
                       f"({n} in a row): {reason}")

    def _cycle(self):
        # Retry anything a previous outage left undelivered, even if this
        # cycle produces nothing new.
        if self.slack_webhook or self.webhook:
            db = _conn(self.db_path)
            try:
                deliver_pending(db, self.slack_webhook, self.webhook)
            finally:
                db.close()
        scan, json_path, problem = run_one_scan(
            self.target, self.scan_args, self.out_dir, authorized=self.authorized)
        if scan is None:
            self._on_failure(problem or "unknown failure")
            return
        if self.consecutive_failures:
            log.info("daemon: recovered after %d failed cycle(s)", self.consecutive_failures)
        self.consecutive_failures = 0
        db = _conn(self.db_path)
        try:
            scan_id = _persist_scan(db, scan, json_path)
            diff = _diff_scans(db, self.target, scan_id)
        finally:
            db.close()
        text = format_diff_text(self.target, diff)
        if diff.get("first_scan") or has_changes(diff):
            self._emit({"tool": "explotica", "event": "scan_diff",
                        "target": self.target, "scan_id": scan_id,
                        "diff": diff, "ts": _now()}, text)
        else:
            print(f"[{_now()}] {text}", flush=True)


# ── CLI ───────────────────────────────────────────────────────────────────
def parse_interval(text: str) -> int:
    """'3600', '90s', '30m', '6h', '1d' → seconds (minimum 60)."""
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", text or "", re.I)
    if not m:
        raise argparse.ArgumentTypeError(
            f"invalid interval {text!r} — use seconds or a suffix: 90s, 30m, 6h, 1d")
    n = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2).lower()]
    if n < 60:
        raise argparse.ArgumentTypeError("interval must be at least 60 seconds")
    return n


def split_scan_args(text: str) -> list[str]:
    """Split --scan-args like a shell would (quotes respected).

    On Windows POSIX mode would eat the backslashes in paths like
    C:\\keys\\id_rsa, so split non-POSIX and strip the outer quotes.
    """
    if os.name != "nt":
        return shlex.split(text or "")
    parts = shlex.split(text or "", posix=False)
    return [a[1:-1] if len(a) >= 2 and a[0] == a[-1] and a[0] in "\"'" else a
            for a in parts]


def main(argv: Optional[list[str]] = None) -> int:
    from ..core.stdio import ensure_utf8_stdio
    ensure_utf8_stdio()
    p = argparse.ArgumentParser(
        prog="explotica-daemon",
        description="Continuous monitoring daemon — scheduled scans + diff alerts.")
    p.add_argument("--target", required=True,
                   help="Target CIDR/IP/hostname (same as explotica positional)")
    p.add_argument("--interval", type=parse_interval, default=3600,
                   help="Time between scan cycles: seconds or 90s/30m/6h/1d (default 1h)")
    p.add_argument("--scan-args", default="--ports top100 --vuln-scan --epss-kev",
                   help="Extra explotica arguments per scan, quote-aware. Use "
                        "the = form when they start with a dash: "
                        "--scan-args=\"--ports top1000 --vuln-scan\"")
    p.add_argument("--out-dir", default="./scans",
                   help="Directory for each scan's JSON output")
    p.add_argument("--db", default=str(DEFAULT_DB), help="SQLite DB path for history")
    p.add_argument("--slack-webhook", help="Slack incoming-webhook URL")
    p.add_argument("--webhook", help="Generic JSON webhook URL")
    p.add_argument("--yes", "-y", action="store_true",
                   help="Confirm authorization for active --scan-args up front "
                        "(the daemon runs unattended, so it can't prompt per scan)")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    scan_args = split_scan_args(args.scan_args)
    from ..cli import active_checks_for_argv
    try:
        active = active_checks_for_argv([args.target, *scan_args])
    except ValueError as e:
        p.error(f"--scan-args: {e}")
    authorized = False
    if active:
        from ..safety_kit.safety import show_authorization_banner
        if not show_authorization_banner(target=args.target, active_checks=active,
                                         force_yes=args.yes):
            print("Authorization not confirmed — the daemon will not run active checks.")
            return 1
        authorized = True

    MonitorDaemon(
        target=args.target, interval_s=args.interval, scan_args=scan_args,
        out_dir=Path(args.out_dir), db_path=Path(args.db),
        slack_webhook=args.slack_webhook, webhook=args.webhook,
        authorized=authorized,
    ).run()
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
