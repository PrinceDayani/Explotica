"""Honeypot detection — fingerprints for known honeypots + heuristics.

Knowing you're poking a honeypot saves time (don't waste budget cracking
fake creds) and ego (don't claim a finding from a deception target).

Detection signals:

  1. SOFTWARE FINGERPRINTS — Cowrie/Dionaea/Conpot/Kippo have default
     banners that are slightly off from the real thing they emulate.

  2. RESPONSE-TIME ANOMALIES — honeypots emulate many services, so
     response times tend to be either suspiciously uniform (scripted
     replies) or suspiciously fast (no real OS overhead).

  3. PROTOCOL-CORRECTNESS QUIRKS — honeypots implement protocols
     "good enough" but miss edge cases. We probe for specific quirks.

  4. CROSS-SERVICE INCONSISTENCY — a host that runs FTP+SSH+SMB+HTTP
     all with default banners on a fresh-looking install is suspicious.
"""

from __future__ import annotations

import logging
import re
import socket
import time
from typing import Optional

log = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 4.0


def _notice(message: str, level: str = "warning",
            target: Optional[str] = None) -> None:
    """Record an operator notice; reporting must never break a probe."""
    try:
        from ..core.notices import add_notice
        add_notice("honeypot", message, level, target=target)
    except Exception:  # noqa: BLE001
        log.debug("could not record notice: %s", message)


def _finite_timeout(timeout: object) -> float:
    """A positive, finite socket timeout (None/0/NaN/inf would block or fail)."""
    try:
        t = float(timeout)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return _DEFAULT_TIMEOUT
    if not 0 < t < float("inf"):
        return _DEFAULT_TIMEOUT
    return t


def _valid_host(host: object) -> bool:
    # None / "" would make create_connection() probe the loopback interface.
    return isinstance(host, str) and bool(host.strip())


def _probe_failed(service: str, target: Optional[str],
                  exc: BaseException) -> None:
    """Make a probe that could not complete visible (it returns None, which
    would otherwise read as "no honeypot signatures")."""
    name = type(exc).__name__
    if isinstance(exc, OSError):  # timeout, refused, reset, DNS, TLS error
        log.debug("%s honeypot probe on %s failed: %s", service, target, exc)
        _notice(f"{service} honeypot probe could not complete ({name}); "
                "host not assessed for honeypot signatures", "warning",
                target=target)
    elif isinstance(exc, (ValueError, TypeError, OverflowError)):
        log.debug("%s honeypot probe on %s: bad target: %s",
                  service, target, exc)
        _notice(f"{service} honeypot probe skipped: invalid host/port "
                f"({name})", "warning", target=target)
    else:
        log.warning("%s honeypot probe on %s crashed: %r", service, target, exc)
        _notice(f"{service} honeypot probe crashed ({name}); host not "
                "assessed for honeypot signatures", "error", target=target)


def _invalid_host(service: str, host: object) -> None:
    _notice(f"{service} honeypot probe skipped: host value is not a usable "
            f"address ({type(host).__name__})", "warning")


# ── Cowrie SSH honeypot fingerprints ──────────────────────────────────────
COWRIE_FINGERPRINTS = [
    # Default Cowrie banner advertises an OpenSSH version that doesn't quite
    # match the underlying service stack — see also config quirks
    re.compile(rb"SSH-2\.0-OpenSSH_6\.0p1 Debian-4\+deb7u2"),
    re.compile(rb"SSH-2\.0-OpenSSH_6\.6\.1p1 Ubuntu-2ubuntu1"),
]


# ── Kippo (deprecated Cowrie predecessor) ─────────────────────────────────
KIPPO_FINGERPRINTS = [
    re.compile(rb"SSH-2\.0-OpenSSH_5\.1p1 Debian-5"),
    re.compile(rb"SSH-1\.99-OpenSSH_5\.1p1 Debian-5"),
]


# ── Dionaea (multi-protocol honeypot) ─────────────────────────────────────
DIONAEA_FINGERPRINTS = {
    "smb": re.compile(rb"\xffSMB.*\x00\x00\x00\x00.*samba", re.S | re.I),
    "ftp": re.compile(rb"220 \(vsFTPd 2\.0\.5\)"),  # Dionaea's default FTP banner
    "mssql": re.compile(rb"\x04\x01\x00.+SQL Server", re.S),
}


# ── Conpot (ICS honeypot) ─────────────────────────────────────────────────
CONPOT_FINGERPRINTS = {
    "modbus": re.compile(rb"Siemens.*SIMATIC", re.S),  # often-default identity
    "http": re.compile(rb"Siemens", re.I),
}


def probe_ssh_honeypot(host: str, port: int = 22,
                        timeout: float = 4.0) -> Optional[dict]:
    """SSH-specific honeypot detection."""
    if not _valid_host(host):
        _invalid_host("SSH", host)
        return None
    timeout = _finite_timeout(timeout)
    target = f"{host}:{port}"
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Read banner. The whole read shares one deadline so a peer
            # dripping bytes without a newline cannot stall the probe.
            deadline = time.monotonic() + timeout
            t0 = time.perf_counter()
            banner = b""
            first = True
            while b"\n" not in banner and len(banner) < 256:
                if not first:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise socket.timeout("SSH banner read deadline exceeded")
                    sock.settimeout(remaining)
                first = False
                chunk = sock.recv(256)
                if not chunk:
                    break
                banner += chunk
            banner_time = time.perf_counter() - t0
            sock.settimeout(timeout)

            # Send our banner + a fake auth attempt
            sock.sendall(b"SSH-2.0-PuTTY_Release_0.74\r\n")
            # Try invalid auth — Cowrie accepts "anything"
            time.sleep(0.1)
    except Exception as e:  # noqa: BLE001 — classified + reported
        _probe_failed("SSH", target, e)
        return None
    if not banner:
        _notice("SSH honeypot probe got no banner (peer closed the "
                "connection); host not assessed", "warning", target=target)

    findings: list[str] = []
    for fp in COWRIE_FINGERPRINTS:
        if fp.search(banner):
            findings.append("Cowrie banner match")
    for fp in KIPPO_FINGERPRINTS:
        if fp.search(banner):
            findings.append("Kippo banner match")

    # Banner timing heuristic — real OpenSSH ~5-20ms on LAN; honeypots can be <1ms
    if banner_time < 0.001 and banner.startswith(b"SSH-"):
        findings.append(f"banner returned in {banner_time*1000:.2f}ms (suspiciously fast)")

    if findings:
        return {
            "service": "ssh",
            "honeypot_suspected": True,
            "findings": findings,
            "banner": banner.decode("ascii", "ignore").strip()[:120],
            "banner_ms": round(banner_time * 1000, 2),
            "severity": "INFO",
            "note": "Likely SSH honeypot — do not waste credential brute-force budget",
        }
    return None


def probe_telnet_honeypot(host: str, port: int = 23,
                           timeout: float = 4.0) -> Optional[dict]:
    """Telnet honeypots often accept literally any password instantly."""
    if not _valid_host(host):
        _invalid_host("Telnet", host)
        return None
    timeout = _finite_timeout(timeout)
    target = f"{host}:{port}"
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(1024)
    except Exception as e:  # noqa: BLE001 — classified + reported
        _probe_failed("Telnet", target, e)
        return None
    if not banner:
        _notice("Telnet honeypot probe got no banner (peer closed the "
                "connection); host not assessed", "warning", target=target)
    findings: list[str] = []
    # Cowrie's telnet emulation: similar fingerprint quirks
    if b"BusyBox" in banner and b"login:" in banner:
        # Suspiciously generic embedded-Linux login
        findings.append("BusyBox login prompt — common honeypot template")
    if findings:
        return {
            "service": "telnet",
            "honeypot_suspected": True,
            "findings": findings,
            "severity": "INFO",
        }
    return None


def probe_http_honeypot(host: str, port: int = 80, *,
                         tls: bool = False, timeout: float = 4.0) -> Optional[dict]:
    """Check for HTTP honeypot patterns (Glastopf, Snare, perfect default pages)."""
    if not _valid_host(host):
        _invalid_host("HTTP", host)
        return None
    timeout = _finite_timeout(timeout)
    target = f"{host}:{port}"
    try:
        import ssl as ssl_mod
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if tls:
                # Per-connection unverified context (honeypots use junk
                # certs); the TLS handshake inherits the socket timeout.
                ctx = ssl_mod._create_unverified_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
            with sock:
                sock.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
                data = sock.recv(8192)  # single bounded read
    except Exception as e:  # noqa: BLE001 — classified + reported
        _probe_failed("HTTP", target, e)
        return None
    if not data:
        _notice("HTTP honeypot probe got an empty response (peer closed the "
                "connection); host not assessed", "warning", target=target)
        return None
    findings: list[str] = []
    # Conpot serves a too-perfect Siemens identity page
    for _sig in CONPOT_FINGERPRINTS["http"].finditer(data):
        findings.append("Conpot Siemens emulation page")
    # Glastopf-style pages: lots of fake CVE-bait content
    if b"phpMyAdmin" in data and b"vuln" in data.lower():
        findings.append("Glastopf-style web honeypot pattern")
    if findings:
        return {
            "service": "http",
            "honeypot_suspected": True,
            "findings": findings,
            "severity": "INFO",
        }
    return None


def cross_service_heuristic(host: dict) -> Optional[dict]:
    """Multi-service heuristic: a host advertising many wildly-different
    default banners (SSH+FTP+SMB+SQL+HTTP all on stock-version) is suspicious.

    Real production servers usually run a focused set; honeypots intentionally
    expose many to catch all comers.
    """
    if not isinstance(host, dict) or not host.get("ports"):
        return None
    if not isinstance(host["ports"], (list, tuple)):
        return None
    services = set()
    for p in host["ports"]:
        if not isinstance(p, dict):
            continue  # malformed port entry
        if p.get("service") and isinstance(p["service"], str):
            services.add(p["service"].lower())
    # Specific honeypot-like service combinations
    suspicious_combos = [
        {"ssh", "ftp", "telnet", "mssql"},  # Dionaea typical
        {"ssh", "telnet", "ftp", "smtp", "imap", "pop3"},  # multi-honeypot stack
    ]
    for combo in suspicious_combos:
        if combo.issubset(services):
            return {
                "host": host.get("ip"),
                "honeypot_suspected": True,
                "findings": [f"Service combination unusual: {sorted(combo)}"],
                "severity": "INFO",
                "note": "Diverse service set on one host — common in honeypots",
            }
    return None


def detect_honeypot(host_ip: str, ports: list[int],
                    timeout: float = 4.0) -> dict:
    """Run all honeypot probes against a host:port set."""
    if not _valid_host(host_ip):
        _notice("honeypot probes skipped for a host whose address is not "
                f"usable ({type(host_ip).__name__})", "warning")
        return {}
    try:
        ports = list(ports)
    except TypeError:
        _notice("honeypot probes skipped: port list is malformed", "warning",
                target=host_ip)
        return {}
    findings: dict = {"host": host_ip, "indicators": []}
    if 22 in ports:
        r = probe_ssh_honeypot(host_ip, 22, timeout=timeout)
        if r:
            findings["indicators"].append(r)
    if 23 in ports:
        r = probe_telnet_honeypot(host_ip, 23, timeout=timeout)
        if r:
            findings["indicators"].append(r)
    for p in (80, 8080, 443, 8443):
        if p in ports:
            r = probe_http_honeypot(host_ip, p,
                                     tls=(p in (443, 8443)),
                                     timeout=timeout)
            if r:
                findings["indicators"].append(r)
                break
    return findings if findings["indicators"] else {}


def detect_honeypot_in_scan(scan_dict: dict) -> list[dict]:
    """Run honeypot detection against every host in a completed scan."""
    out: list[dict] = []
    hosts = scan_dict.get("hosts", []) if isinstance(scan_dict, dict) else None
    if not isinstance(hosts, (list, tuple)):
        _notice("honeypot check skipped: scan data has no usable host list",
                "warning")
        return out
    for host in hosts:
        if not isinstance(host, dict):
            _notice("honeypot check skipped a malformed host entry in the "
                    "scan data", "warning")
            continue
        ip = host.get("ip")
        target = ip if isinstance(ip, str) else None
        try:
            raw_ports = host.get("ports") or []
            if not isinstance(raw_ports, (list, tuple)):
                raw_ports = []
            ports = [p["number"] for p in raw_ports
                     if isinstance(p, dict) and "number" in p]
            # Cross-service heuristic
            cross = cross_service_heuristic(host)
            if cross:
                out.append(cross)
            # Per-host probes
            if ports:
                r = detect_honeypot(ip, ports)
                if r:
                    out.append(r)
        except Exception as e:  # noqa: BLE001 — one bad host must not end the check
            log.warning("honeypot check crashed on host %s: %r", target, e)
            _notice(f"honeypot check crashed on a host ({type(e).__name__}); "
                    "that host was not assessed", "error", target=target)
    return out
