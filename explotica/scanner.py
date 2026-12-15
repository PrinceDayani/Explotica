"""Scan orchestrator — wires discovery + enrichment + ports + banners together.

This is the brain of the tool. The individual primitives (discovery.py,
ports.py, banners.py, oui.py) are deliberately dumb and single-purpose; this
module decides ORDER, CONCURRENCY, and ERROR HANDLING.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Optional

from . import __version__
from .fingerprint.banners import grab_banner_full
from .discovery.discovery import (arp_scan, assume_up_hosts, expand_targets,
                                  icmp_sweep, resolve_hostname)
from .core.models import Host, Port, ScanResult
from .discovery.aio import run_async_scan
from .enrich.dns_enum import enum_dns
from .vulns.epss_kev import enrich_hosts_with_epss_kev
from .enrich.http_audit import audit_http
from .enrich.http_scan import scan_http
from .discovery.netfabric import dhcp_discover, traceroute_many
from .vulns.nmap_wrap import (enrich_hosts_with_nmap,
                         nmap_available)
from .enrich.osint import run_osint
from .fingerprint.protocol_probes import unmask_port, unmask_ports
from .vulns.searchsploit_wrap import (enrich_host_with_exploits,
                                searchsploit_available)
from .fingerprint.service_probes_v2 import (probe_service, SERVICE_PROBES)
from .enrich.shodan_lite import enrich_hosts_with_shodan
from .enrich.smb_scan import scan_smb
from .enrich.ssh_enum import enum_ssh
from .discovery.syn_scan import syn_scan, syn_scan_available
from .enrich.tls_scan import scan_tls
from .discovery import udp_scan
from .enrich.web_crawler import crawl as web_crawl
from .fingerprint.oui import lookup as oui_lookup
from .discovery.ports import scan_ports
from .fingerprint.service_fp import deepen_host
from .vulns.vulnscan import enrich_host as vuln_enrich_host

log = logging.getLogger(__name__)

ProgressCb = Optional[Callable[[str], None]]


# ────────────────────────────────────────────────────────────────────────────
# Helpers — small, single-purpose. Use these in `run_scan` below.
# ────────────────────────────────────────────────────────────────────────────

def _discover(target: str, use_arp: bool, timeout: float,
              progress: ProgressCb, skip_discovery: bool = False) -> list[Host]:
    """Discover live hosts. Tries ARP first if requested, else ICMP sweep.

    When skip_discovery is True (the -Pn / --no-ping path), liveness probing is
    bypassed entirely and every target IP is treated as up. Essential for
    internet hosts that drop ICMP echo but still serve open ports — without it,
    a firewalled-but-alive host is wrongly reported down and never port-scanned.
    """
    if skip_discovery:
        hosts = assume_up_hosts(target)
        if progress:
            progress(f"Skipping discovery — treating {len(hosts)} target(s) as up")
        return hosts
    if progress:
        progress(f"Discovering hosts in {target}…")
    if use_arp:
        try:
            return arp_scan(target, timeout=timeout)
        except Exception as e:
            log.warning("ARP failed (%s); falling back to ICMP", e)
    ips = expand_targets(target)
    return icmp_sweep(ips, timeout=timeout)


def _enrich(host: Host) -> Host:
    """Cheap enrichment — hostname (reverse DNS) + MAC vendor lookup + TTL hint.

    Reverse-DNS gets a short timeout (0.3s) because most consumer devices
    don't register reverse DNS and the lookup just wastes wall-clock time.

    TTL: only probed when we don't already have one AND we don't have a MAC.
    ARP-discovered hosts (have MAC) are on the local broadcast domain — running
    redundant ICMP echoes against all of them causes scapy MAC-resolution
    races and noisy warnings under high concurrency.
    """
    host.hostname = resolve_hostname(host.ip, timeout=0.3)
    host.vendor = oui_lookup(host.mac)
    # Skip ICMP TTL probe when we already have an ARP-derived MAC; we know
    # this host is local. (TTL would just confirm "Linux/Windows" which we
    # often get from OUI vendor + open-port fingerprints anyway.)
    if host.ttl is None and not host.mac:
        from .discovery.discovery import quick_ttl
        ttl = quick_ttl(host.ip, timeout=0.5)
        if ttl is not None:
            host.ttl = ttl
    if host.ttl is not None and host.os_hint is None:
        from .fingerprint.os_fingerprint import guess_os_from_ttl
        host.os_hint = guess_os_from_ttl(host.ttl)
    return host


# Phase 57: removed local _HTTP_PORTS / _HTTPS_PORTS hardcoded sets.
# Use port_classifier.is_http/is_https from the unified module instead.


def _service_intel_host(host: Host) -> None:
    """Run service_probes_v2 probes for ports we know how to deep-probe.
    Phase 56: only open ports — closed/filtered would just timeout."""
    if not host.ports:
        return
    for p in host.open_ports():
        if p.number not in SERVICE_PROBES:
            continue
        try:
            info = probe_service(host.ip, p.number)
            if info:
                p.service_intel = info
        except Exception as e:
            log.debug("service_intel %s:%d failed: %s", host.ip, p.number, e)


def _http_audit_host(host: Host) -> None:
    """Run http_audit (methods/CORS/GraphQL/WP) for each HTTP-ish port.
    Phase 57: dispatch via port_classifier (content + port hints unified)."""
    if not host.ports:
        return
    from .core.port_classifier import is_http_like, is_https
    for p in host.open_ports():
        if not is_http_like(p):
            continue
        tls = is_https(p)
        # Pull crawled paths if web crawler ran
        crawled = []
        if p.crawl_info and p.crawl_info.get("pages_crawled"):
            crawled = [
                urllib_split_path(pg["url"])
                for pg in p.crawl_info["pages_crawled"]
            ]
        try:
            audit = audit_http(host.ip, p.number, tls=tls,
                                crawled_paths=crawled or None)
            if audit:
                p.http_audit_info = audit
        except Exception as e:
            log.debug("http_audit %s:%d failed: %s", host.ip, p.number, e)


def urllib_split_path(url: str) -> str:
    """Extract just the path component from a URL."""
    from urllib.parse import urlparse
    try:
        return urlparse(url).path or "/"
    except Exception:
        return "/"


def _ssh_enum_host(host: Host) -> None:
    """Enumerate SSH algorithms on any port serving SSH.
    Phase 56: only open ports. SSH-detection-by-content (works for non-22)."""
    for p in host.open_ports():
        # SSH usually runs on 22 but can be anywhere; detect from banner or
        # from the content-based service identifier set by banners.py.
        if (p.number == 22 or p.service == "ssh"
                or (p.banner and p.banner.startswith(("SSH-", "deep: SSH-")))):
            try:
                info = enum_ssh(host.ip, p.number)
                if info:
                    p.ssh_info = info
            except Exception as e:
                log.debug("ssh_enum %s:%d failed: %s", host.ip, p.number, e)


def _web_crawl_host(host: Host) -> None:
    """Crawl every HTTP/HTTPS port on this host. Phase 57: dispatch via the
    unified port_classifier — handles content-based 'http' service identification
    so non-standard ports also get crawled."""
    from .core.port_classifier import is_http_like, is_https
    for p in host.open_ports():
        if not is_http_like(p):
            continue
        try:
            info = web_crawl(host.ip, p.number,
                              tls=is_https(p),
                              max_pages=15, depth=1, timeout=4.0)
            if info and info.get("total_pages"):
                p.crawl_info = info
        except Exception as e:
            log.debug("crawl %s:%d failed: %s", host.ip, p.number, e)


def _unmask_host(host: Host) -> None:
    """Run protocol-specific probes on this host's UNFINGERPRINTED ports.

    Fills in port.banner + product fields when a probe identifies the service.
    Parallel across this host's unfingerprinted ports.
    """
    if not host.ports:
        return
    probe_ports = unmask_ports()
    # Phase 56: only unmask OPEN ports (probing closed/filtered is wasted RTT)
    candidates = [p for p in host.open_ports()
                  if p.number in probe_ports and not p.product_name]
    if not candidates:
        return

    def probe_one(p: Port) -> None:
        result = unmask_port(host.ip, p.number)
        if not result:
            return
        banner_str, vendor, product, version = result
        # Append to banner (preserve any existing data)
        p.banner = (f"{p.banner} || unmask: {banner_str}"
                    if p.banner else f"unmask: {banner_str}")[:512]
        if vendor and not p.product_vendor:
            p.product_vendor = vendor
        if product and not p.product_name:
            p.product_name = product
        if version and not p.product_version:
            p.product_version = version

    with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as pool:
        list(pool.map(probe_one, candidates))


def _udp_probe_host(host: Host, *, full_range: bool = False,
                    prefer_raw: bool = False, evasion=None) -> None:
    """Adaptive UDP scan — attach discovered services to host.udp_services.

    Phase 69: replaces the old fixed 4-probe (SNMP/mDNS/SSDP/NetBIOS) approach
    with the udp_scan engine — protocol-correct payloads across ~40 services,
    connected-socket open/closed/filtered state detection (no admin needed),
    ICMP-aware adaptive pacing, and rich parsers that surface security findings
    (IPMI null-auth, NTP monlist amplification, anonymous SNMP, open RPC, ...).

    `full_range=True` sweeps all 65535 UDP ports; default is the curated
    high-value set, which keeps network-wide scans fast.
    """
    try:
        if full_range:
            ports = udp_scan.scan_udp(host.ip, prefer_raw=prefer_raw,
                                      evasion=evasion)
        else:
            ports = udp_scan.scan_udp_fast(host.ip, prefer_raw=prefer_raw,
                                           evasion=evasion)
        summary = udp_scan.summarize_udp(ports)
        if summary:
            host.udp_services = summary
    except Exception as e:
        log.debug("udp scan on %s failed: %s", host.ip, e)


def _rich_intel_host(host: Host) -> None:
    """Run TLS / HTTP / SMB deep scans on this host's open ports.

    Per-port enrichment happens in parallel within the host. Each port's
    result lands on the Port object (tls_info / http_info / smb_info /
    tech_stack).
    """
    if not host.ports:
        return
    open_ps = host.open_ports()
    if not open_ps:
        return

    # Phase 57: dispatch via unified port_classifier — handles content-based
    # identification, so HTTPS on port 31337 still gets the right enrichment.
    from .core.port_classifier import is_http, is_https, is_smb, is_tls

    def enrich_port(p: Port) -> None:
        try:
            if is_https(p):
                tls = scan_tls(host.ip, p.number, timeout=3.0)
                if tls:
                    p.tls_info = tls
                http = scan_http(host.ip, p.number, tls=True, timeout=3.0)
                if http:
                    p.http_info = http
                    if http.get("tech_stack"):
                        p.tech_stack = http["tech_stack"]
            elif is_http(p):
                http = scan_http(host.ip, p.number, tls=False, timeout=3.0)
                if http:
                    p.http_info = http
                    if http.get("tech_stack"):
                        p.tech_stack = http["tech_stack"]
            elif is_smb(p):
                smb = scan_smb(host.ip, p.number, timeout=3.0)
                if smb:
                    p.smb_info = smb
            elif is_tls(p):
                # IMAPS / LDAPS / SMTPS / … — certificate + cipher analysis
                tls = scan_tls(host.ip, p.number, timeout=3.0)
                if tls:
                    p.tls_info = tls
        except Exception as e:
            log.debug("rich-intel %s:%d failed: %s", host.ip, p.number, e)

    with ThreadPoolExecutor(max_workers=min(8, len(open_ps))) as pool:
        list(pool.map(enrich_port, open_ps))


def _scan_host_ports(host: Host, ports: list[int], port_timeout: float,
                      *, include_closed: bool = True,
                      include_filtered: bool = True) -> Host:
    """State-aware port scan for one host. Mutates host in place.

    Phase 56: emits open + closed + filtered by default. Caller controls
    state filtering via include_* kwargs.
    """
    host.ports = scan_ports(host.ip, ports=ports, timeout=port_timeout,
                             include_closed=include_closed,
                             include_filtered=include_filtered)
    return host


# Ports that NEVER yield text banners (binary protocols). Skipping these
# saves up to `banner_timeout` per port. We use --deep for these instead.
_BANNER_SKIP = frozenset({
    135,    # MSRPC — binary
    137,    # NetBIOS name service (UDP, won't connect)
    139,    # NetBIOS session — binary
    445,    # SMB — binary, --deep has its own probe
    593,    # RPC over HTTP — binary
    1434,   # SQL Server browser (UDP)
    1900,   # SSDP (UDP usually)
    5353,   # mDNS (UDP)
    5985,   # WinRM HTTP — won't speak unprompted
    49152,  # MS dynamic RPC
    49153, 49154, 49155, 49156, 49157,
})


def _grab_host_banners(host: Host, banner_timeout: float,
                       workers: int = 16) -> Host:
    """For each open port on host, attempt a banner IN PARALLEL.

    Skips ports in _BANNER_SKIP (known binary protocols where a banner
    attempt just wastes `banner_timeout` seconds).
    """
    if not host.ports:
        return host

    # Phase 56: only grab banners on OPEN ports — closed/filtered ports have
    # nothing to say. The state-aware scanner now emits all 3 states; we filter
    # here so we don't waste banner_timeout seconds per closed port.
    targets = [p for p in host.ports
               if p.state == "open" and p.number not in _BANNER_SKIP]
    if not targets:
        # Still apply IANA hints on open ports with no banner attempt
        from .discovery.ports import apply_iana_guess
        for p in host.ports:
            if p.state == "open":
                apply_iana_guess(p)
        return host

    def grab(p: Port) -> None:
        try:
            banner, service, product, version, probes = grab_banner_full(
                host.ip, p.number, timeout=banner_timeout
            )
            p.banner = banner
            # Phase 56: content-based service identification — overrides any
            # earlier port-number guess. Set ONLY when we have evidence.
            if service:
                p.service = service
                p.iana_guess = False
            if product and not p.product_name:
                p.product_name = product
            if version and not p.product_version:
                p.product_version = version
            if probes:
                p.probes_attempted = probes
        except Exception as e:
            log.debug("banner %s:%d failed: %s", host.ip, p.number, e)

    with ThreadPoolExecutor(max_workers=min(workers, len(targets))) as pool:
        list(pool.map(grab, targets))

    # Phase 56: after banner+fingerprint, tag any open ports that STILL have
    # no service as IANA guesses. This way the JSON is never empty, but the
    # iana_guess flag makes clear that it's just a polite hint.
    from .discovery.ports import apply_iana_guess
    for p in host.ports:
        if p.state == "open":
            apply_iana_guess(p)
    return host


def _resolve_dc_host(domain: str) -> Optional[str]:
    """Resolve a domain controller hostname for `domain` via DNS SRV.

    Returns the first DC's target hostname (LdapClient connects by name) or
    None when discovery fails. Used by the Phase 70 credentialed AD audits
    when no explicit --ad-dc is supplied.
    """
    try:
        from .ad.ad_enum import discover_dcs
        dcs = discover_dcs(domain)
        return dcs[0]["target"] if dcs else None
    except Exception as e:  # noqa: BLE001 — discovery is best-effort
        log.debug("DC resolution for %s failed: %s", domain, e)
        return None


# ─────────────────────────────────────────────────────────────────────────
# run_scan — the orchestrator. Coordinates discovery → enrichment →
# port-scan → banner-grab → vuln-scan → optional active modules → output.
# Multiple hosts run in parallel via ThreadPoolExecutor (host_workers).
# Phase 56 state contract: all probe/enrichment paths consult Port.state
# and only act on open ports.
# ─────────────────────────────────────────────────────────────────────────

def run_scan(
    target: str,
    *,
    use_arp: bool = True,
    skip_discovery: bool = False,   # -Pn: treat all targets as up (internet/firewalled hosts)
    ports: list[int] | None = None,
    discover_timeout: float = 2.0,
    port_timeout: float = 0.4,
    banner_timeout: float = 1.0,
    host_workers: int = 16,
    skip_banners: bool = False,
    vuln_scan: bool = False,
    deep: bool = False,
    use_nmap: bool = False,
    auto_fallback: bool = False,
    use_searchsploit: bool = False,
    rich_intel: bool = False,
    epss_kev: bool = False,
    unmask: bool = False,
    udp_probe: bool = False,
    udp_full: bool = False,
    udp_raw: bool = False,
    udp_evasion=None,
    web_crawl_enabled: bool = False,
    shodan_enabled: bool = False,
    ssh_enum_enabled: bool = False,
    dns_enum_enabled: bool = False,
    service_intel_enabled: bool = False,
    http_audit_enabled: bool = False,
    osint_enabled: bool = False,
    netfabric_enabled: bool = False,
    async_io: bool = False,
    syn_scan_enabled: bool = False,
    # Phase 35: passive-analysis modules (safe to auto-enable)
    honeypot_check: bool = False,
    web_security_check: bool = False,
    ics_check: bool = False,
    prioritize_scores: bool = False,
    # Phase 35: active opt-in modules
    check_default_creds: bool = False,
    check_takeover: bool = False,
    check_cloud: bool = False,
    cloud_keyword: Optional[str] = None,
    ad_enum_domain: Optional[str] = None,
    asrep_roast: bool = False,
    # Phase 70: credentialed AD deep audits (NTLM-bound LDAP)
    ad_credentials: Optional[dict] = None,   # {"user","password","dc","ssl"}
    bloodhound_collect: bool = False,
    adcs_audit: bool = False,
    ticket_risk: bool = False,
    smtp_audit: bool = False,
    # Phase 36-38
    os_fp_db: bool = False,
    verify_cve_probes: bool = False,
    credentialed_scan_enabled: bool = False,
    ssh_credentials: Optional[dict] = None,
    # Phase 39-42
    winrm_credentialed: bool = False,
    winrm_credentials: Optional[dict] = None,
    compliance_frameworks: Optional[list[str]] = None,
    verify_cves_v2: bool = False,
    web_fuzz_enabled: bool = False,
    sqli_time_based: bool = False,
    # Phase 73: advanced web cluster (opt-in, active)
    jwt_crack: bool = False,
    graphql_audit: bool = False,
    dom_xss: bool = False,
    idor_passive: bool = False,
    nmap_timeout: int = 180,
    # Phase 56: state filtering — defaults emit all 3 states
    include_closed: bool = True,
    include_filtered: bool = True,
    # Phase 61: new module wiring
    db_fingerprint_enabled: bool = False,   # MySQL/MSSQL/PG/Mongo/Redis/etc.
    db_credentials: Optional[dict] = None,  # per-product creds OR VaultProfile
    snmp_inventory_enabled: bool = False,   # SNMP credentialed software inv
    snmp_creds: Optional[dict] = None,      # community / v3_*
    web_appscan_enabled: bool = False,      # OWASP-class scan
    web_appscan_login: Optional[dict] = None,
    container_scan_enabled: bool = False,
    kube_token: Optional[str] = None,
    subdomain_enum_enabled: bool = False,   # for domain targets
    subdomain_wordlist: Optional[list[str]] = None,
    # Phase 63: production safety
    checkpoint_path: Optional[str] = None,   # write partial JSON every N hosts
    checkpoint_every_n: int = 10,
    # Phase 76: one orchestrator for live scans, --from-json re-analysis and
    # --resume. existing_hosts skips discovery; ports_known skips the port
    # scan for those hosts; completed_ips are kept as-is (already finished).
    existing_hosts: Optional[list[Host]] = None,
    ports_known: bool = False,
    completed_ips: Optional[set[str]] = None,
    web_flow: Optional[dict] = None,        # scripted multi-step HTTP flow
    run_plugins: bool = False,              # installed explotica.probes plugins
    progress: ProgressCb = None,
) -> ScanResult:
    """Run a full scan and return a ScanResult.

    Concurrency model: each host's enrich → port-scan → banner pipeline runs
    sequentially within one worker thread; multiple hosts run in parallel.
    Target-level phases (nmap, NVD, EPSS, modules) run after all hosts.

    Every phase checks the shutdown token first, so Ctrl+C stops the scan
    promptly and returns a PARTIAL result (with a "shutdown" notice) that the
    caller saves normally. Every failed phase becomes an operator notice
    instead of a silent log line.
    """
    from .core import notices as _notices
    from .safety_kit.checkpoint import Checkpoint
    from .safety_kit.safety import get_active_scope, safe_to_run
    from .safety_kit.shutdown import get_token

    _notices.reset()
    token = get_token()
    extra_findings: dict = {}
    started_iso = ScanResult.now_iso()
    t0 = time.perf_counter()
    skipped_phases: list[str] = []

    def stopping() -> bool:
        return token.is_set()

    def note(source: str, message: str, level: str = "warning",
             target_ip: Optional[str] = None) -> None:
        _notices.add_notice(source, message, level, target=target_ip)

    def result(hosts_: list[Host], **extra) -> ScanResult:
        return ScanResult(
            target=target, started_at=started_iso,
            finished_at=ScanResult.now_iso(),
            duration_s=round(time.perf_counter() - t0, 2),
            hosts=hosts_, scanner_version=__version__,
            extra_findings=extra_findings or None,
            notices=_notices.drain(), **extra)

    # ── Safe-mode: defense in depth for library callers. The CLI already
    # cleared these flags; `x = x and allowed(..)` only notes requested ones.
    allowed = safe_to_run
    syn_scan_enabled = syn_scan_enabled and allowed("syn_scan")
    use_nmap = use_nmap and allowed("use_nmap")
    auto_fallback = auto_fallback and allowed("auto_fallback")
    if udp_evasion is not None and not allowed("udp_decoys"):
        udp_evasion = None
    ics_check = ics_check and allowed("ics")
    check_default_creds = check_default_creds and allowed("check_default_creds")
    check_takeover = check_takeover and allowed("check_takeover")
    smtp_audit = smtp_audit and allowed("smtp_audit")
    asrep_roast = asrep_roast and allowed("asrep_roast")
    verify_cve_probes = verify_cve_probes and allowed("verify_cves")
    verify_cves_v2 = verify_cves_v2 and allowed("verify_cves_v2")
    credentialed_scan_enabled = credentialed_scan_enabled and allowed("ssh_creds")
    winrm_credentialed = winrm_credentialed and allowed("winrm_creds")
    db_fingerprint_enabled = db_fingerprint_enabled and allowed("db_fingerprint")
    web_fuzz_enabled = web_fuzz_enabled and allowed("web_fuzz")
    web_appscan_enabled = web_appscan_enabled and allowed("web_appscan")
    sqli_time_based = sqli_time_based and allowed("sqli_time")
    jwt_crack = jwt_crack and allowed("jwt_crack")
    graphql_audit = graphql_audit and allowed("graphql_audit")
    dom_xss = dom_xss and allowed("dom_xss")
    if web_flow and not allowed("web_flow"):
        web_flow = None

    # ── Phase 1: discovery (or the hosts we were handed) ────────────────
    if existing_hosts is not None:
        hosts = list(existing_hosts)
    else:
        hosts = _discover(target, use_arp, discover_timeout, progress,
                          skip_discovery=skip_discovery)

    # Scope: never probe a host outside the declared target. (Scope.permits
    # records each violation as an operator notice.)
    scope = get_active_scope()
    if scope is not None and not scope.is_empty():
        hosts = [h for h in hosts if scope.permits(h.ip)]

    if progress:
        progress(f"Found {len(hosts)} live host(s); enriching…")
    if not hosts:
        return result([])

    completed: set[str] = set(completed_ips or ()) & {h.ip for h in hosts}
    to_scan = [h for h in hosts if h.ip not in completed]
    fresh = [] if ports_known else list(to_scan)

    # ── Phase 2-pre: stateless SYN scan ─────────────────────────────────
    syn_results: dict[str, list[int]] = {}
    if syn_scan_enabled and fresh and ports and not stopping():
        if syn_scan_available():
            if progress:
                progress(f"stateless SYN scan: {len(fresh)} hosts × {len(ports)} ports…")
            try:
                syn_results = syn_scan(
                    [h.ip for h in fresh], ports, timeout=4.0,
                    rate_pps=5000 if host_workers >= 128 else 2000, retries=1)
                for h in fresh:
                    h.ports = [Port(number=pn, protocol="tcp", state="open",
                                    state_reason="SYN-ACK received")
                               for pn in syn_results.get(h.ip, [])]
            except Exception as e:  # noqa: BLE001
                log.warning("SYN scan failed (%s) — falling back to TCP connect", e)
                note("syn_scan", f"SYN scan failed ({e}); used TCP connect instead")
                syn_results = {}
        else:
            note("syn_scan", "raw sockets unavailable (need root/Administrator + "
                 "scapy/Npcap); used TCP connect instead")

    # ── Phase 2a: async I/O port + banner pre-pass ──────────────────────
    async_results: dict = {}
    if async_io and fresh and ports and not stopping():
        if progress:
            progress(f"async I/O: {len(fresh)} hosts × {len(ports)} ports in one event loop…")
        try:
            async_results = run_async_scan(
                [h.ip for h in fresh], ports,
                use_uvloop=True,
                port_timeout=port_timeout,
                banner_timeout=banner_timeout if not skip_banners else 0,
                grab_banners=not skip_banners,
                host_concurrency=min(host_workers * 2, 64),
                port_concurrency=2000 if host_workers >= 128 else 1000,
            )
            from .fingerprint.banners import _identify_protocol
            for h in fresh:
                probed, banner_map = async_results.get(h.ip, ([], {}))
                by_num: dict[int, Port] = {pp.number: pp for pp in probed}
                for sp in syn_results.get(h.ip, []):
                    by_num.setdefault(sp, Port(
                        number=sp, protocol="tcp", state="open",
                        state_reason="SYN-ACK (no TCP-connect confirm)"))
                for num, port in by_num.items():
                    b = banner_map.get(num)
                    if not b:
                        continue
                    port.banner = b
                    try:
                        svc, prod, ver = _identify_protocol(b.encode("utf-8", "ignore"))
                    except Exception:  # noqa: BLE001
                        continue
                    if svc:
                        port.service, port.iana_guess = svc, False
                    if prod and not port.product_name:
                        port.product_name = prod
                    if ver and not port.product_version:
                        port.product_version = ver
                # --open-only / --exclude-filtered apply to the async path too
                h.ports = sorted(
                    (pp for pp in by_num.values()
                     if pp.state == "open"
                     or (pp.state == "closed" and include_closed)
                     or (pp.state not in ("open", "closed") and include_filtered)),
                    key=lambda pp: pp.number)
        except Exception as e:  # noqa: BLE001
            log.warning("async I/O failed (%s) — falling back to thread-based", e)
            note("async_io", f"async engine failed ({e}); used thread-based scan")
            async_results = {}

    if use_nmap and not nmap_available():
        note("use_nmap", "nmap not on PATH — nmap NSE scripts skipped", "error")
        use_nmap = False
    auto_nmap_fallback = auto_fallback and vuln_scan and not use_nmap
    if auto_nmap_fallback and not nmap_available():
        note("auto_fallback", "nmap not on PATH — fallback fingerprinting skipped")
        auto_nmap_fallback = False
    if use_searchsploit and not searchsploit_available():
        note("use_searchsploit", "searchsploit not on PATH (apt install exploitdb) — "
             "exploit lookup skipped", "error")
        use_searchsploit = False

    async_populated = bool(async_results) or bool(syn_results)

    # ── Phase 2: per-host pipeline (parallel across hosts) ──────────────
    def pipeline(h: Host) -> bool:
        """Returns True when the host's pipeline ran to completion."""
        if stopping():
            return False
        try:
            if not ports_known:
                _enrich(h)
                if not async_populated:
                    _scan_host_ports(h, ports or [], port_timeout,
                                     include_closed=include_closed,
                                     include_filtered=include_filtered)
                    if not skip_banners and h.open_ports():
                        _grab_host_banners(h, banner_timeout, workers=16)
            if stopping():
                return False
            has_open = bool(h.open_ports())
            if deep and has_open:
                deepen_host(h.ip, h.open_ports(), workers=8)

            # Wave A (independent). UDP runs even with no open TCP port —
            # UDP-only devices (SNMP/IPMI/DNS) behind a TCP-deny firewall
            # are exactly what it's for.
            wave_a: list = []
            if udp_probe:
                wave_a.append(("udp_probe", lambda: _udp_probe_host(
                    h, full_range=udp_full, prefer_raw=udp_raw,
                    evasion=udp_evasion)))
            if has_open:
                if unmask:
                    wave_a.append(("unmask", lambda: _unmask_host(h)))
                if rich_intel:
                    wave_a.append(("rich_intel", lambda: _rich_intel_host(h)))
                if ssh_enum_enabled:
                    wave_a.append(("ssh_enum", lambda: _ssh_enum_host(h)))
                if web_crawl_enabled:
                    wave_a.append(("web_crawl", lambda: _web_crawl_host(h)))
                if service_intel_enabled:
                    wave_a.append(("service_intel", lambda: _service_intel_host(h)))
            if wave_a and not stopping():
                with ThreadPoolExecutor(max_workers=min(8, len(wave_a))) as sub:
                    futs = [(name, sub.submit(fn)) for name, fn in wave_a]
                    for name, f in futs:
                        try:
                            f.result()
                        except Exception as e:  # noqa: BLE001
                            log.debug("wave-A %s %s failed: %s", name, h.ip, e)
                            note(name, f"failed on some hosts: {e}", "error", h.ip)
            # Wave B: http_audit reads crawl_info, so it runs after wave A.
            if http_audit_enabled and has_open and not stopping():
                _http_audit_host(h)
            return not stopping()
        except Exception as e:  # noqa: BLE001 — one bad host can't kill the scan
            log.warning("pipeline failed for %s: %s", h.ip, e)
            note("pipeline", f"host pipeline failed: {e}", "error", h.ip)
            return False

    checkpoint = Checkpoint(checkpoint_path, every_n_hosts=checkpoint_every_n,
                            preserve_existing=not completed)

    def checkpoint_data() -> dict:
        return {
            "target": target, "started_at": started_iso, "in_progress": True,
            "scanner_version": __version__,
            "completed_ips": sorted(completed),
            "hosts_completed": len(completed), "hosts_total": len(hosts),
            "hosts": [h.to_dict() for h in hosts],
            "extra_findings": extra_findings,
        }

    done = len(hosts) - len(to_scan)
    pool = ThreadPoolExecutor(max_workers=max(1, host_workers))
    try:
        futures = {pool.submit(pipeline, h): h for h in to_scan}
        for f in as_completed(futures):
            h = futures[f]
            done += 1
            try:
                if f.result():
                    completed.add(h.ip)
            except Exception as e:  # noqa: BLE001
                note("pipeline", f"host pipeline failed: {e}", "error", h.ip)
            if progress:
                progress(f"[{done}/{len(hosts)}] {h.ip} — "
                         f"{len(h.open_ports())} open port(s)")
            checkpoint.update(checkpoint_data)
            if stopping():
                # Drop queued hosts; a plain `break` inside `with` would
                # still run every submitted host via shutdown(wait=True).
                pool.shutdown(wait=False, cancel_futures=True)
                break
    finally:
        pool.shutdown(wait=True, cancel_futures=stopping())

    def phase(name: str, enabled, fn) -> None:
        """Run one target-level phase unless stopping; failures → notices."""
        if not enabled:
            return
        if stopping():
            skipped_phases.append(name)
            return
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            log.warning("%s failed: %s", name, e)
            note(name, f"failed: {e}", "error")

    def open_hosts() -> list[Host]:
        return [h for h in hosts if h.open_ports()]

    # ── Phase 3: ONE-SHOT nmap (per-host time budget, open ports only) ──
    def _nmap() -> None:
        targets = open_hosts()
        if progress:
            progress(f"nmap one-shot on {len(targets)} host(s)…")
        enrich_hosts_with_nmap(targets, timeout=nmap_timeout)

    def _nmap_fallback() -> None:
        per_host = {h.ip: [pp.number for pp in h.open_ports() if not pp.product_name]
                    for h in hosts}
        per_host = {ip: pl for ip, pl in per_host.items() if pl}
        if not per_host:
            return
        if progress:
            progress(f"nmap fallback: {len(per_host)} host(s), "
                     f"{sum(len(v) for v in per_host.values())} unfingerprinted port(s)…")
        enrich_hosts_with_nmap([h for h in hosts if h.ip in per_host],
                               ports_per_host=per_host, timeout=nmap_timeout)

    phase("use_nmap", use_nmap, _nmap)
    phase("auto_fallback", auto_nmap_fallback, _nmap_fallback)

    # ── Phase 3b: database fingerprinting (adds versions + CVEs) — before
    # NVD / searchsploit / EPSS so its findings get enriched too.
    def _db() -> None:
        from .credentialed.db_fingerprint import (cve_lookup_for_databases,
                                                  fingerprint_host_databases)
        if progress:
            progress("Deep database fingerprinting (MySQL/PG/MSSQL/Mongo/Redis/ES/...)")
        db_results: dict[str, dict] = {}
        for h in open_hosts():
            if stopping():
                break
            r = fingerprint_host_databases(h.ip, h.open_ports(),
                                           db_credentials=db_credentials)
            if r:
                db_results[h.ip] = r
                cve_lookup_for_databases(h.ip, h.ports, r)
        if db_results:
            extra_findings["db_fingerprint"] = db_results
    phase("db_fingerprint", db_fingerprint_enabled, _db)

    # ── Phase 4: NVD CVE matching — after every fingerprinting source ───
    def _nvd() -> None:
        targets = open_hosts()
        if progress:
            progress(f"NVD CVE lookup for {len(targets)} host(s)…")
        with ThreadPoolExecutor(max_workers=min(max(1, host_workers), 8)) as vp:
            futs = {vp.submit(vuln_enrich_host, h): h for h in targets}
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as e:  # noqa: BLE001
                    note("vuln_scan", f"CVE lookup failed: {e}", "error", futs[f].ip)
    phase("vuln_scan", vuln_scan, _nvd)

    # ── Phase 5: searchsploit (richest fingerprints by now) ─────────────
    def _searchsploit() -> None:
        if progress:
            progress("searchsploit lookup…")
        with ThreadPoolExecutor(max_workers=min(max(1, host_workers), 16)) as sp:
            futs = {sp.submit(enrich_host_with_exploits, h): h for h in open_hosts()}
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as e:  # noqa: BLE001
                    note("use_searchsploit", f"lookup failed: {e}", "error", futs[f].ip)
    phase("use_searchsploit", use_searchsploit, _searchsploit)

    # ── Phase 6: EPSS + KEV prioritization (all CVE sources are in) ─────
    def _epss() -> None:
        total = sum(len(pp.cves) for h in hosts for pp in h.ports)
        if not total:
            return
        if progress:
            progress(f"EPSS+KEV enrichment for {total} CVE(s)…")
        enrich_hosts_with_epss_kev(hosts)
    phase("epss_kev", epss_kev, _epss)

    phase("shodan", shodan_enabled, lambda: enrich_hosts_with_shodan(hosts))

    def _plugins() -> None:
        from .runtime.plugins import discover_plugins, run_probe_plugins
        loaded = discover_plugins()["probes"]
        if not loaded:
            note("plugins", "no trusted probe plugins installed", "info")
            return
        out: dict = {}
        for h in open_hosts():
            for pp in h.open_ports():
                if stopping():
                    break
                r = run_probe_plugins(h.ip, pp.number)
                if r:
                    out.setdefault(h.ip, {})[pp.number] = r
        if out:
            extra_findings["plugins"] = out
    phase("plugins", run_plugins, _plugins)

    # ── Phase 7: target-level intel ──────────────────────────────────────
    is_domain = _is_domain_target(target)
    dns_info = None
    osint_info = None
    netfabric_info: Optional[dict] = None

    def _dns() -> None:
        nonlocal dns_info
        if not is_domain:
            note("dns_enum", "skipped: target is not a domain name", "info")
            return
        if progress:
            progress(f"DNS enumeration for {target}…")
        dns_info = enum_dns(target, brute_subdomains=True)
    phase("dns_enum", dns_enum_enabled, _dns)

    def _osint() -> None:
        nonlocal osint_info
        if progress:
            progress("OSINT lookup (crt.sh + ASN + RDAP)…")
        osint_info = run_osint(target, hosts)
    phase("osint", osint_enabled, _osint)

    def _netfabric() -> None:
        nonlocal netfabric_info
        info: dict = {}
        if progress:
            progress("DHCP discover…")
        try:
            dhcp = dhcp_discover()
            if dhcp:
                info["dhcp"] = dhcp
        except Exception as e:  # noqa: BLE001
            note("netfabric", f"DHCP discover failed: {e}")
        trace_targets = [h.ip for h in open_hosts()][:5]
        if trace_targets and not stopping():
            if progress:
                progress(f"traceroute to {len(trace_targets)} host(s)…")
            info["traceroute"] = traceroute_many(trace_targets)
        netfabric_info = info or None
    phase("netfabric", netfabric_enabled, _netfabric)

    # ── Phase 8: extra-finding modules ───────────────────────────────────
    def _ics() -> None:
        from .specialized.ics import probe_ics_host
        if progress:
            progress("ICS protocol probes (Modbus/BACnet/DNP3/S7/EthIP)…")
        out = {}
        for h in open_hosts():
            if stopping():
                break
            r = probe_ics_host(h.ip, [pp.number for pp in h.open_ports()])
            if r:
                out[h.ip] = r
        if out:
            extra_findings["ics"] = out
    phase("ics", ics_check, _ics)

    def _web_security() -> None:
        from .active.web_security import analyze_response
        from .core.port_classifier import is_https
        if progress:
            progress("Web security analysis (JWT/CSP/cookies)…")
        out: dict = {}
        for h in hosts:
            items = []
            for pp in h.open_ports():
                if not pp.http_info:
                    continue
                r = analyze_response(pp.http_info.get("headers", {}), b"",
                                     url_was_https=is_https(pp))
                if r.get("issue_count"):
                    items.append({"port": pp.number, **r})
            if items:
                out[h.ip] = items
        if out:
            extra_findings["web_security"] = out
    phase("web_security", web_security_check, _web_security)

    def _web_cluster() -> None:
        from .active.web_cluster import run_web_cluster
        from .core.port_classifier import is_http, is_https
        if progress:
            progress("Advanced web audits (JWT/GraphQL/DOM-XSS/IDOR)…")
        out: dict = {}
        for h in hosts:
            if stopping():
                break
            ports_tls = [(pp.number, is_https(pp)) for pp in h.open_ports()
                         if is_http(pp) or is_https(pp)]
            if not ports_tls:
                continue
            r = run_web_cluster(
                h.ip, ports_tls, discovered_urls=_discovered_urls(h),
                jwt_crack=jwt_crack, graphql_audit=graphql_audit,
                dom_xss=dom_xss, idor_passive=idor_passive)
            if r:
                out[h.ip] = r
        if out:
            extra_findings["web_advanced"] = out
    phase("web_cluster", jwt_crack or graphql_audit or dom_xss or idor_passive,
          _web_cluster)

    def _web_flow() -> None:
        extra_findings["web_flow"] = _run_web_flow(web_flow, progress)
    phase("web_flow", bool(web_flow), _web_flow)

    def _default_creds() -> None:
        from .active.default_creds import check_host_defaults
        if progress:
            progress("Default credential checks…")
        out: dict = {}
        for h in open_hosts():
            if stopping():
                break
            found = check_host_defaults(h.ip, [pp.number for pp in h.open_ports()])
            if found:
                out[h.ip] = found
        if out:
            extra_findings["default_creds"] = out
    phase("check_default_creds", check_default_creds, _default_creds)

    def _smtp() -> None:
        from .active.smtp_test import audit_smtp
        if progress:
            progress("SMTP audits (open relay + VRFY/EXPN)…")
        out: dict = {}
        for h in open_hosts():
            for pp in h.open_ports():
                if pp.number in (25, 587, 465) and not stopping():
                    r = audit_smtp(h.ip, pp.number)
                    if r:
                        out.setdefault(h.ip, {})[pp.number] = r
        if out:
            extra_findings["smtp_audit"] = out
    phase("smtp_audit", smtp_audit, _smtp)

    def _takeover() -> None:
        from .active.takeover import check_subdomains
        if not dns_info:
            note("check_takeover", "skipped: needs a domain target and DNS "
                 "enumeration results", "info")
            return
        subs = [x["name"] for x in dns_info.get("subdomains_found", [])]
        if subs:
            if progress:
                progress("Subdomain takeover detection…")
            t = check_subdomains(subs)
            if t:
                extra_findings["takeover"] = t
    phase("check_takeover", check_takeover, _takeover)

    def _cloud() -> None:
        from .specialized.cloud_assets import discover_cloud_assets
        if progress:
            progress(f"Cloud asset discovery for '{cloud_keyword}'…")
        c = discover_cloud_assets(cloud_keyword)
        if c:
            extra_findings["cloud_assets"] = c
    phase("check_cloud", bool(check_cloud and cloud_keyword), _cloud)

    def _ad_enum() -> None:
        from .ad.ad_enum import run_ad_enum
        if progress:
            progress(f"AD enumeration for {ad_enum_domain}…")
        r = run_ad_enum(ad_enum_domain)
        extra_findings["ad_enum"] = r
        if isinstance(r, dict) and r.get("skipped_reason"):
            note("ad_enum", f"skipped: {r['skipped_reason']}", "warning")
    phase("ad_enum", bool(ad_enum_domain), _ad_enum)

    def _asrep() -> None:
        from .ad.kerberoast import run_roast
        from .safety_kit.safety import in_scope
        if not in_scope(ad_enum_domain):
            note("asrep_roast", f"skipped: {ad_enum_domain} is outside the scope", "warning")
            return
        if progress:
            progress(f"AS-REP roasting for {ad_enum_domain}…")
        extra_findings["asrep_roast"] = run_roast(ad_enum_domain)
    phase("asrep_roast", bool(asrep_roast and ad_enum_domain), _asrep)

    def _ad_deep() -> None:
        from .safety_kit.safety import in_scope
        dc_host = ad_credentials.get("dc") or _resolve_dc_host(ad_enum_domain)
        if not dc_host:
            note("ad_audit", f"skipped: could not resolve a DC for {ad_enum_domain} "
                 "(supply --ad-dc HOST)", "error")
            return
        if not in_scope(dc_host):
            note("ad_audit", f"skipped: DC {dc_host} is outside the scope "
                 "(add it with --ad-dc)", "error")
            return
        common = dict(domain=ad_enum_domain, username=ad_credentials["user"],
                      password=ad_credentials["password"],
                      use_ssl=bool(ad_credentials.get("ssl")))
        if bloodhound_collect and not stopping():
            from .ad.bloodhound import run_collection
            if progress:
                progress(f"BloodHound collection on {dc_host}…")
            try:
                extra_findings["bloodhound"] = run_collection(
                    dc_host, out_path=ad_credentials.get(
                        "out", "bloodhound_explotica.zip"), **common)
            except Exception as e:  # noqa: BLE001
                extra_findings["bloodhound"] = {"collected": False, "error": str(e)}
                note("bloodhound", f"collection failed: {e}", "error")
        if adcs_audit and not stopping():
            from .ad.adcs import run_adcs_audit
            if progress:
                progress(f"ADCS ESC audit on {dc_host}…")
            try:
                extra_findings["adcs_audit"] = run_adcs_audit(dc_host, **common)
            except Exception as e:  # noqa: BLE001
                extra_findings["adcs_audit"] = {"error": str(e)}
                note("adcs_audit", f"audit failed: {e}", "error")
        if ticket_risk and not stopping():
            from .ad.ticket_risk import run_ticket_risk_audit
            if progress:
                progress(f"Kerberos ticket-risk audit on {dc_host}…")
            try:
                extra_findings["ticket_risk"] = run_ticket_risk_audit(dc_host, **common)
            except Exception as e:  # noqa: BLE001
                extra_findings["ticket_risk"] = {"error": str(e)}
                note("ticket_risk", f"audit failed: {e}", "error")
    phase("ad_audit", bool(ad_enum_domain and ad_credentials
                           and (bloodhound_collect or adcs_audit or ticket_risk)),
          _ad_deep)

    def _scan_dict() -> dict:
        return {"hosts": [h.to_dict() for h in hosts]}

    def _honeypot() -> None:
        from .specialized.honeypot import detect_honeypot_in_scan
        hp = detect_honeypot_in_scan(_scan_dict())
        if hp:
            extra_findings["honeypot_indicators"] = hp
    phase("honeypot_check", honeypot_check, _honeypot)

    def _os_fp() -> None:
        from .fingerprint.os_fp_db import fingerprint_scan
        extra_findings["os_fingerprints"] = fingerprint_scan(_scan_dict())
    phase("os_fp_db", os_fp_db, _os_fp)

    def _verify() -> None:
        from .vulns.verify_probes import verify_scan
        if progress:
            progress("Verification probes (Heartbleed/MS17-010/Shellshock/BlueKeep/Log4Shell…)")
        r = verify_scan(_scan_dict())
        if r:
            extra_findings["verified_cves"] = r
    phase("verify_cves", verify_cve_probes, _verify)

    def _creds() -> None:
        from .credentialed.creds_scan import credentialed_scan_hosts
        if progress:
            progress(f"Credentialed SSH scan ({ssh_credentials.get('username', 'root')}@…)")
        r = credentialed_scan_hosts(open_hosts(), ssh_credentials)
        if r:
            extra_findings["credentialed"] = r
    phase("ssh_creds", bool(credentialed_scan_enabled and ssh_credentials), _creds)

    def _winrm() -> None:
        from .credentialed.winrm_scan import winrm_scan_hosts
        if progress:
            progress("Credentialed WinRM scan (Windows hosts)…")
        r = winrm_scan_hosts(open_hosts(), winrm_credentials)
        if r:
            extra_findings["winrm_credentialed"] = r
    phase("winrm_creds", bool(winrm_credentialed and winrm_credentials), _winrm)

    def _verify_v2() -> None:
        from .vulns.verify_probes_v2 import verify_scan_v2
        if progress:
            progress("Extended verification probes (Citrix/Confluence/Spring4Shell/F5/…)")
        r = verify_scan_v2(_scan_dict())
        if r:
            extra_findings["verified_cves_v2"] = r
    phase("verify_cves_v2", verify_cves_v2, _verify_v2)

    def _snmp_inv() -> None:
        from .credentialed.snmp_inventory import snmp_inventory_hosts
        if progress:
            progress("SNMP credentialed inventory (hrSWInstalled walk)…")
        r = snmp_inventory_hosts(hosts, snmp_creds or {"version": "2c",
                                                       "community": "public"})
        if r:
            extra_findings["snmp_inventory"] = r
    phase("snmp_inventory", snmp_inventory_enabled, _snmp_inv)

    def _appscan() -> None:
        from .active.web_appscan import scan_hosts_webapps
        if progress:
            progress("OWASP-class web app scanner (form fuzz + API discovery)…")
        r = scan_hosts_webapps(open_hosts(), include_time_based=sqli_time_based,
                               login_creds=web_appscan_login)
        if r:
            extra_findings["web_appscan"] = r
    phase("web_appscan", web_appscan_enabled, _appscan)

    def _containers() -> None:
        from .active.container_scan import scan_hosts_containers
        if progress:
            progress("Container + K8s scanning (Docker daemon, CIS audit, Trivy)…")
        r = scan_hosts_containers(open_hosts(), kube_token=kube_token, run_trivy=True)
        if r:
            extra_findings["container_scan"] = r
    phase("container_scan", container_scan_enabled, _containers)

    def _subdomains() -> None:
        from .active.subdomain_extended import enumerate_subdomains
        if not is_domain:
            note("subdomain_enum", "skipped: target is not a domain name", "info")
            return
        if progress:
            progress("Subdomain enumeration + takeover scan…")
        r = enumerate_subdomains(target, wordlist=subdomain_wordlist,
                                 include_permutations=True)
        if r:
            extra_findings["subdomain_enum"] = r
    phase("subdomain_enum", subdomain_enum_enabled, _subdomains)

    def _risk_summary() -> None:
        from .vulns.epss_kev import summarize_epss_kev_for_hosts
        extra_findings["risk_summary"] = summarize_epss_kev_for_hosts(hosts)
    phase("risk_summary", epss_kev, _risk_summary)

    def _fuzz() -> None:
        from .active.web_fuzz import fuzz_scan
        if progress:
            progress("Active web fuzzing (SQLi/XSS/path-traversal/SSRF/CRLF)…")
        r = fuzz_scan(_scan_dict(), include_sqli_time=sqli_time_based)
        if r:
            extra_findings["web_fuzz"] = r
    phase("web_fuzz", web_fuzz_enabled, _fuzz)

    def _prioritize() -> None:
        from .vulns.prioritize import score_scan_result
        if progress:
            progress("Computing prioritization scores…")
        extra_findings["prioritization"] = score_scan_result(_scan_dict())
    phase("prioritize", prioritize_scores, _prioritize)

    def _compliance() -> None:
        from .specialized.compliance import ALL_FRAMEWORKS, evaluate
        fws = [f.strip().lower() for f in compliance_frameworks if f.strip()]
        unknown = [f for f in fws if f not in ALL_FRAMEWORKS]
        if unknown:
            note("compliance", f"unknown framework(s) ignored: {', '.join(unknown)} "
                 f"(known: {', '.join(sorted(ALL_FRAMEWORKS))})", "warning")
        if progress:
            progress(f"Compliance check: {', '.join(fws)}…")
        scan_dict = {"hosts": [h.to_dict() for h in hosts],
                     "extra_findings": extra_findings}
        comp = {fw: evaluate(scan_dict, framework=fw)
                for fw in fws if fw in ALL_FRAMEWORKS}
        if comp:
            extra_findings["compliance"] = comp
    phase("compliance", bool(compliance_frameworks), _compliance)

    checkpoint.close()
    if stopping():
        if checkpoint.enabled:
            checkpoint.finalize(checkpoint_data)
        note("shutdown",
             f"scan interrupted: {len(completed)}/{len(hosts)} host(s) completed"
             + (f"; skipped: {', '.join(skipped_phases)}" if skipped_phases else "")
             + (". Re-run with --resume to continue." if checkpoint.enabled else "."),
             "error")
    return result(hosts, dns_info=dns_info, osint_info=osint_info,
                  netfabric_info=netfabric_info)


def _is_domain_target(target: str) -> bool:
    """True for a hostname/domain target — not an IP, CIDR, range or list."""
    import ipaddress
    import re
    t = (target or "").strip().lower().rstrip(".")
    if not t or "/" in t or "," in t or " " in t:
        return False
    try:
        ipaddress.ip_address(t)
        return False
    except ValueError:
        pass
    return bool(re.fullmatch(
        r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}", t))


def _discovered_urls(h: Host) -> list[str]:
    """URLs the crawlers found on this host (input for passive IDOR checks)."""
    from .core.port_classifier import is_https
    urls: list[str] = []
    for pp in h.open_ports():
        ci = pp.crawl_info or {}
        for page in ci.get("pages_crawled") or []:
            url = page.get("url") if isinstance(page, dict) else page
            if url:
                urls.append(url)
        base = ("https" if is_https(pp) else "http") + f"://{h.ip}:{pp.number}"
        for ep in (ci.get("api_endpoints_found") or []) + (ci.get("api_endpoints") or []):
            if isinstance(ep, str):
                urls.append(ep if "://" in ep
                            else base + ("" if ep.startswith("/") else "/") + ep)
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _run_web_flow(spec: dict, progress: ProgressCb) -> dict:
    """Run a user-declared multi-step HTTP flow (see active/session_flows).

    Every step URL must resolve to a host inside the declared scope; the
    whole flow is refused otherwise. Spec:
      {"base_url": "https://app.example/", "steps": [
         {"name": "login", "method": "POST", "url": "/login",
          "data": {"user": "u", "pass": "p"}, "expect_status": [302],
          "extract": {"order_id": "order=(\\d+)"}}, ...]}
    """
    from urllib.parse import urljoin, urlsplit
    from .active.session_flows import FlowStep, run_flow, socket_transport
    from .safety_kit.safety import in_scope
    base = spec.get("base_url", "")
    steps: list = []
    for i, st in enumerate(spec.get("steps") or []):
        url = urljoin(base, st.get("url", ""))
        host = urlsplit(url).hostname or ""
        if not host or not in_scope(host):
            raise ValueError(f"step {i + 1} URL host {host or '?'} is outside the scope")
        steps.append(FlowStep(
            name=str(st.get("name", f"step{i + 1}")),
            method=str(st.get("method", "GET")),
            url=st.get("url", ""), data=dict(st.get("data") or {}),
            expect_status=tuple(st.get("expect_status")
                                or (200, 201, 204, 301, 302, 303)),
            extract=dict(st.get("extract") or {})))
    if not steps:
        raise ValueError("web flow has no steps")
    if progress:
        progress(f"Scripted web flow: {len(steps)} step(s)…")
    return run_flow(steps, socket_transport, base_url=base)
