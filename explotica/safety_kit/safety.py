"""Production safety — scope enforcement + authorization gate + safe-mode.

Phase 62 — production hardening.

Three pillars:
  1. Scope enforcement — block probes outside the user-declared target range
  2. Authorization gate — explicit confirmation required before active checks
  3. Safe-mode — disables every check that could cause harm

This module is intended to be IMPORTED EVERYWHERE active checks run. The
helpers below are dependency-free and cheap to call.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import sys
from typing import Optional

log = logging.getLogger(__name__)


# ── Scope enforcement ───────────────────────────────────────────────────
class ScopeViolation(RuntimeError):
    """Raised when an in-flight probe targets something outside the declared
    scope. Don't swallow this — surface it to the user."""


_HOSTNAME_RE = None


def _is_hostname(text: str) -> bool:
    global _HOSTNAME_RE
    if _HOSTNAME_RE is None:
        import re
        _HOSTNAME_RE = re.compile(
            r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
    return bool(_HOSTNAME_RE.match(text))


class Scope:
    """Tracks the set of IP networks + domain suffixes that scans are
    authorized to touch.

    Fails CLOSED: a target that can't be parsed raises ValueError instead of
    silently producing an empty (= permit-everything) scope. An explicitly
    constructed empty Scope() still permits everything — that's "no scope
    declared", used when there is no target (e.g. --from-json).
    """

    def __init__(self, *, networks: Optional[list[str]] = None,
                  domains: Optional[list[str]] = None,
                  strict: bool = True):
        self.networks: list = []
        self.domains: set[str] = set()
        self.strict = strict
        self.violations: list[dict] = []
        self._lock = __import__("threading").Lock()
        for cidr in networks or []:
            self.add_network(cidr)
        for d in domains or []:
            self.add_domain(d)

    @staticmethod
    def split_target(target: str) -> list[str]:
        """Split a target spec on commas and whitespace."""
        import re
        return [p for p in re.split(r"[,\s]+", target or "") if p]

    @classmethod
    def from_target(cls, target: str, strict: bool = True,
                    *, resolve: bool = False) -> "Scope":
        """Build a scope from a --target argument.

        Accepts (comma- and/or whitespace-separated):
          - "192.168.1.0/24", "2001:db8::/64"   → network
          - "192.168.1.5", "fe80::1"            → single host
          - "example.com", "https://example.com/app" → domain + *.domain
          - "auto"                               → skipped (caller adds subnets)

        Raises ValueError for any piece that is none of the above, so a typo
        like 10.0.0.0/33 can never widen the scope to "everything".
        With resolve=True, domain pieces also add their current A/AAAA
        addresses so IP-level checks on a domain target work.
        """
        s = cls(strict=strict)
        for piece in cls.split_target(target):
            if piece == "auto":
                continue
            host = piece
            if "://" in piece:
                from urllib.parse import urlsplit
                host = urlsplit(piece).hostname or ""
            try:
                if "/" in host:
                    s.add_network(host, raise_on_error=True)
                else:
                    ipaddress.ip_address(host)
                    s.add_network(host, raise_on_error=True)
                continue
            except ValueError:
                if "/" in host or ":" in host:
                    raise ValueError("invalid network in target: " + piece)
            hostname = host.lower().rstrip(".")
            if not _is_hostname(hostname):
                raise ValueError("unparseable target: " + piece)
            s.add_domain(hostname)
            if resolve:
                s.add_resolved(hostname)
        return s

    def add_network(self, cidr: str, *, raise_on_error: bool = False) -> None:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            if raise_on_error:
                raise
            log.warning("invalid CIDR in scope: %s", cidr)
            return
        if net not in self.networks:
            self.networks.append(net)

    def add_domain(self, domain: str) -> None:
        d = domain.strip().lower().strip(".")
        if d:
            self.domains.add(d)

    def add_resolved(self, hostname: str) -> list[str]:
        """Add the current addresses of `hostname` as single-host networks."""
        import socket
        added: list[str] = []
        try:
            infos = socket.getaddrinfo(hostname, None)
        except (OSError, UnicodeError):
            return added
        for info in infos:
            ip = info[4][0].split("%")[0]
            try:
                self.add_network(ip, raise_on_error=True)
                added.append(ip)
            except ValueError:
                pass
        return added

    def is_empty(self) -> bool:
        return not self.networks and not self.domains

    def _matches(self, target: str) -> bool:
        t = (target or "").strip()
        if not t:
            return False
        try:
            addr = ipaddress.ip_address(t.split("%")[0])
        except ValueError:
            addr = None
        if addr is not None:
            if getattr(addr, "ipv4_mapped", None):
                addr = addr.ipv4_mapped
            return any(addr.version == net.version and addr in net
                       for net in self.networks)
        host = t.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.domains)

    def permits(self, target: str) -> bool:
        """Check whether `target` is inside the declared scope."""
        if self.is_empty():
            return True
        if self._matches(target):
            return True
        with self._lock:
            if len(self.violations) < 1000:
                self.violations.append(
                    {"target": target, "reason": "outside-declared-scope"})
        if self.strict:
            log.error("SCOPE VIOLATION: target %s is outside declared scope.",
                      target)
            try:
                from ..core.notices import add_notice
                add_notice("scope", "blocked probe(s) outside the declared "
                           "target scope", "warning", target=str(target))
            except Exception:  # noqa: BLE001 — never let reporting break a gate
                pass
            return False
        log.warning("scope-warn: %s outside scope but allowed (non-strict)",
                    target)
        return True

    def require(self, target: str) -> None:
        if not self.permits(target) and self.strict:
            raise ScopeViolation(
                "target " + str(target) + " is outside the declared scope."
            )

    def __repr__(self) -> str:
        return ("Scope(networks=" + str([str(n) for n in self.networks])
                + ", domains=" + str(sorted(self.domains))
                + ", strict=" + str(self.strict) + ")")


_active_scope: Optional[Scope] = None


def set_active_scope(scope: Scope) -> None:
    global _active_scope
    _active_scope = scope
    log.info("active scope: %s", scope)


def get_active_scope() -> Optional[Scope]:
    return _active_scope


def in_scope(target: str) -> bool:
    s = get_active_scope()
    if s is None:
        return True
    return s.permits(target)


def require_in_scope(target: str) -> None:
    s = get_active_scope()
    if s is not None:
        s.require(target)


# ── Check classification ────────────────────────────────────────────────
# Every CLI option `dest` is classified exactly once. tests/test_flag_
# classification.py fails when a new option is added without a decision, so
# a new module can't silently bypass the authorization gate or safe-mode.
#
#   PASSIVE    — no traffic to the target beyond the base port scan
#                (local analysis, or third-party lookups). No banner.
#   ACTIVE     — extra, benign traffic to the target (standard requests,
#                read-only enumeration). Needs authorization; allowed in
#                safe-mode.
#   INTRUSIVE  — could cause harm: account lockout, failed-auth floods,
#                injection payloads, crashes (ICS/DoS-class probes),
#                spoofed/evasive packets. Needs authorization; BLOCKED in
#                safe-mode.
PASSIVE_CHECKS: dict[str, str] = {
    "vuln_scan": "CVE matching (sends product names to nvd.nist.gov)",
    "epss_kev": "EPSS / KEV enrichment (FIRST.org + CISA lookups)",
    "use_searchsploit": "local Exploit-DB lookup",
    "prioritize": "vulnerability prioritization scoring",
    "honeypot_check": "honeypot heuristics on collected data",
    "os_fp_db": "multi-signal OS fingerprinting on collected data",
    "web_security": "header/cookie analysis on collected HTTP data",
    "compliance": "compliance evaluation on collected data",
    "osint": "OSINT (discloses target to crt.sh / RDAP / Team Cymru)",
    "shodan": "Shodan InternetDB (discloses public IPs to Shodan)",
}

ACTIVE_CHECKS: dict[str, str] = {
    "deep": "ACTIVE: deep version probes",
    "unmask": "ACTIVE: protocol probes on unidentified ports",
    "rich_intel": "ACTIVE: TLS / HTTP / SMB enrichment",
    "ssh_enum": "ACTIVE: SSH algorithm enumeration",
    "service_intel": "ACTIVE: service-specific probes (RDP/LDAP/Docker/k8s)",
    "web_crawl": "ACTIVE: HTTP crawler",
    "http_audit": "ACTIVE: HTTP methods / CORS / GraphQL / WP user enum",
    "udp_probe": "ACTIVE: UDP service scan",
    "udp_full": "ACTIVE: full 65k-port UDP sweep",
    "udp_raw": "ACTIVE: raw-socket UDP scan",
    "dns_enum": "ACTIVE: DNS brute force + zone-transfer attempt",
    "subdomain_enum": "ACTIVE: subdomain brute force (thousands of queries)",
    "netfabric": "ACTIVE: DHCP broadcast + traceroute",
    "ad_enum": "ACTIVE: AD enumeration (LDAP + Kerberos user enum)",
    "bloodhound": "ACTIVE: authenticated BloodHound collection (logon event)",
    "adcs_audit": "ACTIVE: authenticated ADCS template audit (logon event)",
    "ticket_risk": "ACTIVE: authenticated Kerberos ticket-risk audit",
    "snmp_inventory": "ACTIVE: SNMP inventory walk",
    "container_scan": "ACTIVE: Docker / K8s enumeration + Trivy",
    "check_cloud": "ACTIVE: cloud bucket name enumeration (third-party)",
    "idor_test": "ACTIVE: passive IDOR surface detection on crawled URLs",
    "plugins": "ACTIVE: installed third-party probe plugins",
}

INTRUSIVE_CHECKS: dict[str, str] = {
    "syn_scan": "INTRUSIVE: raw SYN scan (IDS-visible)",
    "use_nmap": "INTRUSIVE: nmap NSE `vuln` scripts (some are DoS-class)",
    "auto_fallback": "INTRUSIVE: nmap NSE fallback on unidentified ports",
    "udp_source_port": "INTRUSIVE: UDP evasion (spoofed source port)",
    "udp_data_length": "INTRUSIVE: UDP evasion (padded probes)",
    "udp_decoys": "INTRUSIVE: UDP decoys (spoofed source addresses)",
    "udp_fragment": "INTRUSIVE: UDP IP fragmentation evasion",
    "check_default_creds": "INTRUSIVE: default credentials (LOCKOUT RISK)",
    "check_takeover": "INTRUSIVE: subdomain takeover HTTP requests",
    "smtp_audit": "INTRUSIVE: SMTP open-relay + VRFY/EXPN test",
    "asrep_roast": "INTRUSIVE: AS-REP roast (FAILED AUTH LOGS)",
    "ssh_creds": "INTRUSIVE: credentialed SSH login (lockout risk)",
    "winrm_creds": "INTRUSIVE: credentialed WinRM login (lockout risk)",
    "db_fingerprint": "INTRUSIVE: database handshake + auth attempts",
    "web_fuzz": "INTRUSIVE: web fuzzing (injection payloads)",
    "web_appscan": "INTRUSIVE: OWASP-class form/API fuzzing",
    "sqli_time": "INTRUSIVE: time-based SQL injection (5s delays)",
    "jwt_crack": "INTRUSIVE: JWT secret cracking + forged-token requests",
    "graphql_audit": "INTRUSIVE: GraphQL depth/cost queries (DoS risk)",
    "dom_xss": "INTRUSIVE: DOM XSS payload injection",
    "verify_cves": "INTRUSIVE: CVE verification probes",
    "verify_cves_v2": "INTRUSIVE: extended CVE verification probes",
    "ics": "INTRUSIVE: ICS/PLC protocol probes (fragile devices)",
    "web_flow": "INTRUSIVE: scripted multi-step HTTP flow (state-changing requests)",
}

# Options that configure HOW the scan runs (not WHICH checks run).
CONFIG_OPTIONS = frozenset({
    "target", "auto", "max_hosts_per_subnet", "list_network", "ports",
    "open_only", "exclude_filtered", "no_arp", "no_ping", "no_banners",
    "async_io", "dashboard", "dashboard_port", "json", "from_json",
    "report_html", "verbose", "interactive", "shell", "strict_scope",
    "safe_mode", "yes", "log_level", "log_file", "log_json", "platform_caps",
    "checkpoint", "checkpoint_every", "nmap_timeout", "workers", "aggressive",
    "ultra", "turbo", "port_timeout", "banner_timeout", "ad_dc", "ad_ssl",
    "ad_creds", "bloodhound_out", "ssh_key", "winrm_transport", "db_creds",
    "use_cred_vault", "snmp_community", "kube_token", "subdomain_wordlist",
    "full_coverage", "all_the_things", "allow_large_target", "resume",
    "web_login", "web_login_creds",
    "help", "version",
})


class SafeMode:
    """Safe-mode is an ALLOWLIST: only PASSIVE and ACTIVE checks may run.

    Every INTRUSIVE check — and any check name this table doesn't know —
    is blocked. Gate names are the CLI option dests (e.g. "web_fuzz").
    """

    ALLOWED_CHECKS = frozenset(PASSIVE_CHECKS) | frozenset(ACTIVE_CHECKS)
    BLOCKABLE_CHECKS = frozenset(INTRUSIVE_CHECKS) | frozenset({
        # legacy gate names still used by older call sites
        "default_creds", "kerberoast", "takeover_post", "smtp_relay",
        "active_probes",
    })

    def __init__(self, blocked: Optional[set[str]] = None, *,
                 allowlist: bool = False):
        self.blocked: set[str] = set(blocked or [])
        self.allowlist = allowlist

    @classmethod
    def safe_all(cls) -> "SafeMode":
        return cls(set(cls.BLOCKABLE_CHECKS), allowlist=True)

    @classmethod
    def disabled(cls) -> "SafeMode":
        return cls(set())

    @property
    def enabled(self) -> bool:
        return self.allowlist or bool(self.blocked)

    def is_blocked(self, check: str) -> bool:
        if check in self.blocked:
            return True
        return self.allowlist and check not in self.ALLOWED_CHECKS

    def gate(self, check: str, *, message: str = "") -> bool:
        """Return True if the check is ALLOWED to proceed."""
        if self.is_blocked(check):
            log.warning("safe-mode: blocked '%s' %s", check, message)
            try:
                from ..core.notices import add_notice
                add_notice("safe-mode", "skipped " + check
                           + " (intrusive check blocked by --safe-mode)", "info")
            except Exception:  # noqa: BLE001
                pass
            return False
        return True


_active_safe_mode: SafeMode = SafeMode.disabled()


def set_safe_mode(sm: SafeMode) -> None:
    global _active_safe_mode
    _active_safe_mode = sm


def get_safe_mode() -> SafeMode:
    return _active_safe_mode


def safe_to_run(check: str) -> bool:
    return _active_safe_mode.gate(check)


def apply_safe_mode_to_args(args) -> list[str]:
    """Clear every INTRUSIVE option on a parsed-args namespace.

    Called by the CLI AFTER presets are expanded, so `--safe-mode
    --all-the-things` can't smuggle intrusive checks back in. Returns the
    option dests that were switched off.
    """
    cleared: list[str] = []
    for dest in INTRUSIVE_CHECKS:
        val = getattr(args, dest, None)
        if not val:
            continue
        if isinstance(val, bool):
            setattr(args, dest, False)
        elif isinstance(val, int):
            setattr(args, dest, 0)
        else:
            setattr(args, dest, None)
        cleared.append(dest)
    return cleared


# ── Authorization gate ──────────────────────────────────────────────────
def _auth_banner_text(target: str, active_checks: list[str]) -> str:
    """Build banner text via string concatenation (avoids .format hook)."""
    sep = "=" * 75
    checks_lines = "\n".join("    - " + c for c in active_checks)
    parts = [
        "",
        sep,
        "                    EXPLOTICA - AUTHORIZATION REQUIRED",
        sep,
        "",
        "You are about to scan: " + target,
        "",
        "ACTIVE CHECKS ENABLED:",
        checks_lines,
        "",
        "By proceeding, you confirm:",
        "  * You have explicit written authorization to scan this target",
        "  * You understand active checks may trigger security alerts, account",
        "    lockouts, log noise, or service disruption",
        "  * You accept full legal responsibility for the scan",
        "",
        "Unauthorized scanning is illegal under the Computer Fraud and Abuse Act",
        "(US), the Computer Misuse Act (UK), and similar laws worldwide.",
        "",
        sep,
        "",
    ]
    return "\n".join(parts)


def show_authorization_banner(target: str, active_checks: list[str],
                                 *, force_yes: bool = False,
                                 stream=sys.stderr) -> bool:
    """Print the authorization banner and require explicit confirmation."""
    if not active_checks:
        return True

    stream.write(_auth_banner_text(target, active_checks))
    stream.flush()

    if os.environ.get("EXPLOTICA_I_AM_AUTHORIZED") == "1" or force_yes:
        stream.write("[auto-yes] EXPLOTICA_I_AM_AUTHORIZED=1\n")
        return True

    try:
        answer = input("Type 'I AM AUTHORIZED' to proceed: ").strip()
    except (EOFError, KeyboardInterrupt):
        stream.write("\n[aborted]\n")
        return False
    return answer == "I AM AUTHORIZED"


def classify_args_risk(args) -> tuple[list[str], list[str]]:
    """Inspect parsed CLI args. Return (low_risk_checks, active_checks).

    active_checks includes both ACTIVE and INTRUSIVE tiers — anything that
    needs the operator's authorization.
    """
    low_risk = [label for k, label in PASSIVE_CHECKS.items()
                if getattr(args, k, False)]
    active = [label for k, label in {**ACTIVE_CHECKS, **INTRUSIVE_CHECKS}.items()
              if getattr(args, k, False)]
    if getattr(args, "all_the_things", False):
        active.append("DANGEROUS: --all-the-things enables EVERY active check")
    return (low_risk, active)


# ── Rate limiting ───────────────────────────────────────────────────────
class RateLimiter:
    """Simple token-bucket rate limiter."""

    def __init__(self, pps: float):
        import threading
        import time
        self._time = time
        self._lock = threading.Lock()
        self.pps = max(0.1, pps)
        self.interval = 1.0 / self.pps
        self._next = 0.0

    def acquire(self) -> None:
        # Reserve a slot under the lock, sleep outside it — thread-safe
        # without serializing the sleeps.
        with self._lock:
            now = self._time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        wait = slot - self._time.monotonic()
        if wait > 0:
            self._time.sleep(wait)


_default_rate_limiter = RateLimiter(pps=100)


def set_global_rate_limit(pps: float) -> None:
    global _default_rate_limiter
    _default_rate_limiter = RateLimiter(pps=pps)


def get_global_rate_limiter() -> RateLimiter:
    return _default_rate_limiter
