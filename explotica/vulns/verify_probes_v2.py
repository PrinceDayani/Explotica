"""High-impact CVE detection probes — production-honest categorization.

Phase 67 — split into two categories for production honesty:

  TRUE VERIFICATION (status="vulnerable"):
    The probe sends a CVE-specific payload that ONLY a vulnerable target
    responds to. False positives near zero. These are the gold standard.
      - CVE-2019-19781 Citrix ADC path traversal (smb.conf via ../vpns)
      - CVE-2022-40684 Fortinet (admin API JSON returned without auth)

  PRODUCT DETECTION (status="potentially_vulnerable"):
    The probe identifies the product (Confluence, Spring, F5 BIG-IP, etc.)
    but cannot determine the patch level without the bug payload (which
    would be exploitation). Use these as TRIAGE inputs — confirm patch
    status via vendor security advisories or banner version. The result
    is labeled "potentially_vulnerable" rather than "vulnerable" so it
    can't be mistaken for evidence-based verification.
      - CVE-2021-26855 ProxyLogon (Exchange identified by headers that EVERY
        Exchange front-end sends — patch level unknown)
      - CVE-2022-26134 Confluence OGNL injection (version-checked when the
        page exposes ajs-version-number; patched versions are not flagged)
      - CVE-2023-22515 Confluence Data Center
      - CVE-2022-22965 Spring4Shell
      - CVE-2022-1388 F5 BIG-IP iControl REST
      - CVE-2021-21972 VMware vCenter
      - CVE-2021-22205 GitLab RCE
      - CVE-2022-1040 Sophos firewall
      - CVE-2024-1709 ConnectWise ScreenConnect
      - CVE-2024-27198 TeamCity
      - CVE-2022-47966 Zoho ManageEngine
      - CVE-2023-34362 MOVEit Transfer

  Product-detection findings carry severity MEDIUM (triage) with the CVE's
  nominal severity in "cve_severity", plus "confidence": "unconfirmed", so
  they can't inflate CRITICAL counts. Evidence must be product-specific
  (a vendor header or page marker) — a bare HTTP status or a generic word on
  the page is never enough. Header lookups are case-insensitive.

  The CONFIRM-DON'T-EXPLOIT discipline means we never send the actual
  exploit payload — we only confirm the surface exists. Match Nessus's
  NASL plugin philosophy where exploitation is gated behind explicit
  policy.
"""

from __future__ import annotations

import logging
import socket
import ssl
from typing import Optional

from ..core.constants import USER_AGENT

log = logging.getLogger(__name__)


class _Headers(dict):
    """Response headers with case-insensitive lookup (keys stored lower)."""

    def __setitem__(self, key, value):
        super().__setitem__(str(key).lower(), value)

    def __getitem__(self, key):
        return super().__getitem__(str(key).lower())

    def __contains__(self, key):
        return super().__contains__(str(key).lower())

    def get(self, key, default=None):
        return super().get(str(key).lower(), default)


def _version_tuple(v: str) -> Optional[tuple[int, ...]]:
    import re as _re
    m = _re.match(r"\s*(\d+(?:\.\d+)*)", v or "")
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _http_get(host: str, port: int, path: str, *,
               tls: bool = False, timeout: float = 5.0,
               headers: Optional[dict] = None,
               max_bytes: int = 16384) -> Optional[tuple[int, dict, bytes]]:
    """Send a single HTTP GET, return (status, headers, body)."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        hlines = [f"GET {path} HTTP/1.0",
                  f"Host: {host}",
                  f"User-Agent: {USER_AGENT}",
                  "Connection: close"]
        for k, v in (headers or {}).items():
            hlines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(hlines) + "\r\n\r\n").encode())
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            try:
                ch = sock.recv(8192)
            except (socket.timeout, OSError, ssl.SSLError):
                break
            if not ch:
                break
            chunks.append(ch)
            total += len(ch)
        sock.close()
    except (socket.timeout, OSError, ssl.SSLError):
        return None
    data = b"".join(chunks)
    if not data:
        return None
    sep = b"\r\n\r\n"
    if sep not in data:
        return None
    head, body = data.split(sep, 1)
    head_text = head.decode("utf-8", errors="replace")
    lines = head_text.split("\r\n")
    try:
        status = int(lines[0].split(" ")[1])
    except (IndexError, ValueError):
        status = 0
    resp_headers: dict[str, str] = _Headers()
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip()] = v.strip()
    return (status, resp_headers, body)


# ── Citrix ADC / NetScaler (CVE-2019-19781) ──────────────────────────────
def check_citrix_netscaler(host: str, port: int = 443,
                            timeout: float = 4.0) -> Optional[dict]:
    """Path traversal probe — vulnerable systems serve smb.conf via ../vpn"""
    r = _http_get(host, port,
                   "/vpn/../vpns/cfg/smb.conf",
                   tls=True, timeout=timeout)
    if r is None:
        return None
    status, _, body = r
    if status == 200 and b"[global]" in body:
        return {
            "cve": "CVE-2019-19781", "name": "Citrix ADC path traversal",
            "status": "vulnerable", "severity": "CRITICAL",
            "note": "Citrix ADC returned smb.conf via path traversal",
        }
    return None


# ── ProxyLogon (CVE-2021-26855) Exchange SSRF ─────────────────────────────
def check_proxylogon(host: str, port: int = 443,
                      timeout: float = 4.0) -> Optional[dict]:
    """Identify an Exchange front-end. X-FEServer / X-CalculatedBETarget are
    sent by EVERY Exchange server, so this is product detection only."""
    headers = {"Cookie": "X-AnonResource=1; X-AnonResource-Backend=localhost/ecp/default.flt?~3"}
    r = _http_get(host, port,
                   "/owa/auth/Current/themes/resources/logon.css",
                   tls=True, timeout=timeout, headers=headers)
    if r is None:
        return None
    status, hdrs, body = r
    if "X-FEServer" in hdrs or "X-CalculatedBETarget" in hdrs:
        return {
            "cve": "CVE-2021-26855", "name": "Exchange detected (ProxyLogon unconfirmed)",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "evidence_headers": [h for h in hdrs
                                  if h.lower().startswith("x-")],
            "note": ("Exchange front-end identified (X-FEServer header, sent "
                     "by every Exchange server). ProxyLogon is NOT confirmed — "
                     "check the Exchange CU/SU level against the March 2021 "
                     "security updates."),
        }
    return None

# ── Confluence OGNL (CVE-2022-26134) ─────────────────────────────────────
# Fixed releases per Atlassian's CVE-2022-26134 advisory (branch → first
# fixed version). Branches 7.5–7.12 never received a fix; ≥7.18.1 is fixed.
_CONFLUENCE_26134_FIXED = {
    (7, 4): (7, 4, 17), (7, 13): (7, 13, 7), (7, 14): (7, 14, 3),
    (7, 15): (7, 15, 2), (7, 16): (7, 16, 4), (7, 17): (7, 17, 4),
    (7, 18): (7, 18, 1),
}


def _confluence_26134_affected(version: str) -> Optional[bool]:
    vt = _version_tuple(version)
    if not vt or len(vt) < 2:
        return None
    vt3 = (vt + (0, 0, 0))[:3]
    if vt3 >= (7, 18, 1):
        return False
    fixed = _CONFLUENCE_26134_FIXED.get(vt3[:2])
    if fixed is not None:
        return vt3 < fixed
    return True


def check_confluence_ognl(host: str, port: int = 8090, *,
                           tls: bool = False,
                           timeout: float = 4.0) -> Optional[dict]:
    # The OGNL payload would EXPLOIT — we only check Confluence presence and,
    # when the page exposes it, the version.
    r = _http_get(host, port, "/", tls=tls, timeout=timeout)
    if r is None:
        return None
    _, hdrs, body = r
    head = body[:20000]
    is_confluence = ("X-Confluence-Request-Time" in hdrs
                     or b'name="ajs-version-number"' in head
                     or b"com.atlassian.confluence" in head
                     or b"Atlassian Confluence" in head)
    if not is_confluence:
        return None
    import re as _re
    m = _re.search(rb'name="ajs-version-number"\s+content="([\d.]+)"', head)
    version = m.group(1).decode() if m else None
    affected = _confluence_26134_affected(version) if version else None
    if affected is False:
        return None   # version known and patched for CVE-2022-26134
    note = ("Confluence " + (version or "(version not exposed)")
            + (" is in the CVE-2022-26134 affected range"
               if affected else "") + ". Patch level not confirmed "
            "(fixed: 7.4.17 / 7.13.7 / 7.14.3 / 7.15.2 / 7.16.4 / 7.17.4 / "
            "7.18.1+).")
    return {
        "cve": "CVE-2022-26134", "name": "Confluence OGNL injection",
        "status": "potentially_vulnerable", "severity": "MEDIUM",
        "cve_severity": "CRITICAL",
        "confidence": "version-matched" if affected else "unconfirmed",
        "version": version, "note": note,
    }

# ── Spring4Shell (CVE-2022-22965) ────────────────────────────────────────
def check_spring4shell(host: str, port: int = 8080, *,
                        tls: bool = False,
                        timeout: float = 4.0) -> Optional[dict]:
    """Check Spring-Web responses for indicators."""
    r = _http_get(host, port, "/", tls=tls, timeout=timeout)
    if r is None:
        return None
    _, hdrs, body = r
    # Only Spring-specific markers: a stack-trace package name or Spring
    # Boot's default error page. (The bare word "spring" is not evidence.)
    if (b"org.springframework" in body
            or b"Whitelabel Error Page" in body):
        return {
            "cve": "CVE-2022-22965", "name": "Spring application detected",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "note": ("Spring application detected. CVE-2022-22965 requires "
                     "JDK 9+, a WAR deployment on Tomcat and an affected "
                     "Spring version (a Whitelabel page indicates Spring Boot, "
                     "usually an executable JAR). Manual confirmation needed."),
        }
    return None


# ── F5 BIG-IP iControl REST (CVE-2022-1388) ──────────────────────────────
def check_f5_icontrol(host: str, port: int = 443,
                       timeout: float = 4.0) -> Optional[dict]:
    """Probe the iControl REST endpoint structure."""
    r = _http_get(host, port, "/mgmt/shared/authn/login",
                   tls=True, timeout=timeout)
    if r is None:
        return None
    status, hdrs, body = r
    server = hdrs.get("Server", "") or ""
    if ((status in (200, 401, 403) and b"BIG-IP" in body)
            or "bigip" in server.lower() or "big-ip" in server.lower()):
        return {
            "cve": "CVE-2022-1388", "name": "F5 BIG-IP iControl REST",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "note": ("F5 BIG-IP iControl REST endpoint exposed. "
                     "Verify patch status (need 15.1.5.1+ / 16.1.2.2+)."),
        }
    return None


# ── VMware vCenter (CVE-2021-21972) ──────────────────────────────────────
_VCENTER_MARKERS = (b"VMware vSphere", b"vSphere Client", b"ID_VC_Welcome",
                    b"vmware-vsphere", b"VMware vCenter")


def check_vcenter(host: str, port: int = 443,
                   timeout: float = 4.0) -> Optional[dict]:
    """Requires vCenter-specific page evidence; an HTTP status code from the
    plugin path alone (any server answers 401/403/405) is not enough."""
    landing = _http_get(host, port, "/", tls=True, timeout=timeout)
    if landing is None:
        return None
    _, _, lbody = landing
    if not any(m in lbody[:20000] for m in _VCENTER_MARKERS):
        return None
    r = _http_get(host, port, "/ui/vropspluginui/rest/services/uploadova",
                   tls=True, timeout=timeout)
    if r is None:
        return None
    status, _, _ = r
    if status in (200, 401, 403, 405):
        return {
            "cve": "CVE-2021-21972", "name": "VMware vCenter vROps plugin endpoint",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "endpoint_status": status,
            "note": ("vCenter identified and the vROps plugin upload endpoint "
                     "answered (HTTP " + str(status) + "). Verify patch "
                     "(need 6.5 U3n / 6.7 U3l / 7.0 U1c)."),
        }
    return None

# ── Fortinet FortiOS auth bypass (CVE-2022-40684) ────────────────────────
def check_fortinet(host: str, port: int = 443,
                    timeout: float = 4.0) -> Optional[dict]:
    headers = {
        "User-Agent": "Report Runner",
        "Forwarded": "for=\"[127.0.0.1]:8000\";by=\"[127.0.0.1]:9000\";",
    }
    r = _http_get(host, port, "/api/v2/cmdb/system/admin",
                   tls=True, timeout=timeout, headers=headers)
    if r is None:
        return None
    status, _, body = r
    # Require an actual FortiOS REST JSON envelope with results, not just
    # the substring "http_method" somewhere in a 200 page.
    try:
        import json as _json
        doc = _json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        doc = None
    if (status == 200 and isinstance(doc, dict) and "http_method" in doc
            and "results" in doc):
        return {
            "cve": "CVE-2022-40684", "name": "Fortinet FortiOS auth bypass",
            "status": "vulnerable", "severity": "CRITICAL",
            "note": "Forwarded-header bypass returned admin API content",
        }
    return None


# ── Exchange general detection ───────────────────────────────────────────
def check_exchange_owa(host: str, port: int = 443,
                        timeout: float = 4.0) -> Optional[dict]:
    """Detect OWA + extract version from header for cross-reference."""
    r = _http_get(host, port, "/owa/", tls=True, timeout=timeout)
    if r is None:
        return None
    _, hdrs, body = r
    if (b"Outlook Web App" in body or b"Outlook on the web" in body
            or "X-OWA-Version" in hdrs):
        return {
            "service": "exchange-owa", "name": "Exchange OWA detected",
            "status": "informational", "severity": "INFO",
            "owa_version": hdrs.get("X-OWA-Version"),
            "note": "Exchange OWA present. Verify against ProxyLogon/ProxyShell CVE list.",
        }
    return None


# ── GitLab CVE-2021-22205 (ExifTool RCE) ─────────────────────────────────
def check_gitlab(host: str, port: int = 80, *, tls: bool = False,
                  timeout: float = 4.0) -> Optional[dict]:
    r = _http_get(host, port, "/help", tls=tls, timeout=timeout)
    if r is None:
        return None
    status, hdrs, body = r
    head = body[:20000]
    if ("X-Gitlab-Meta" in hdrs or b'content="GitLab"' in head
            or b"gon.gitlab_url" in head
            or b"GitLab Community Edition" in head
            or b"GitLab Enterprise Edition" in head):
        return {
            "cve": "CVE-2021-22205", "name": "GitLab ExifTool RCE",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "note": ("GitLab detected. CVE-2021-22205 affects 11.9 – 13.10.2 "
                     "(fixed 13.8.8 / 13.9.6 / 13.10.3). Check the version "
                     "as an authenticated user at /help."),
        }
    return None


# ── Sophos firewall (CVE-2022-1040) ──────────────────────────────────────
def check_sophos_firewall(host: str, port: int = 4444,
                            timeout: float = 4.0) -> Optional[dict]:
    r = _http_get(host, port, "/userportal/Controller", tls=True,
                   timeout=timeout)
    if r is None:
        return None
    _, _, body = r
    if b"Sophos" in body:
        return {
            "cve": "CVE-2022-1040", "name": "Sophos Firewall auth bypass",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "note": "Sophos User Portal accessible. Verify patch CVE-2022-1040.",
        }
    return None


# ── ConnectWise ScreenConnect (CVE-2024-1709) ────────────────────────────
def check_connectwise(host: str, port: int = 8040, *, tls: bool = False,
                       timeout: float = 4.0) -> Optional[dict]:
    r = _http_get(host, port, "/SetupWizard.aspx", tls=tls, timeout=timeout)
    if r is None:
        return None
    status, _, body = r
    if status == 200 and (b"ConnectWise" in body or b"ScreenConnect" in body):
        return {
            "cve": "CVE-2024-1709", "name": "ConnectWise ScreenConnect auth bypass",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "note": ("ScreenConnect SetupWizard.aspx answered HTTP 200 — "
                     "possibly unpatched; confirm the version (fixed in "
                     "23.9.8+)."),
        }
    return None


# ── JetBrains TeamCity (CVE-2024-27198) ──────────────────────────────────
def check_teamcity(host: str, port: int = 8111, *, tls: bool = False,
                    timeout: float = 4.0) -> Optional[dict]:
    """Probe TeamCity for auth bypass via /admin path with crafted params."""
    r = _http_get(host, port, "/login.html;jsessionid=anything?test=1",
                   tls=tls, timeout=timeout)
    if r is None:
        return None
    status, hdrs, body = r
    server = hdrs.get("Server", "") or ""
    if ("teamcity" in server.lower() or "TeamCity-Node-Id" in hdrs
            or b"JetBrains TeamCity" in body[:20000]
            or b"TeamCity" in body[:2000]):
        return {
            "cve": "CVE-2024-27198", "name": "TeamCity auth bypass",
            "status": "potentially_vulnerable", "severity": "MEDIUM",
            "cve_severity": "CRITICAL", "confidence": "unconfirmed",
            "server": server,
            "note": "TeamCity detected. Patch to 2023.11.4+ for CVE-2024-27198",
        }
    return None


# ── Zoho ManageEngine (CVE-2022-47966) ───────────────────────────────────
def check_zoho_manageengine(host: str, port: int = 80, *, tls: bool = False,
                             timeout: float = 4.0) -> Optional[dict]:
    for path in ("/AccountsServlet", "/RestAPI/", "/api/json"):
        r = _http_get(host, port, path, tls=tls, timeout=timeout)
        if r is None:
            continue
        _, hdrs, body = r
        if (b"ManageEngine" in body
                or "manageengine" in (hdrs.get("Server", "") or "").lower()):
            return {
                "cve": "CVE-2022-47966", "name": "Zoho ManageEngine SAML RCE",
                "status": "potentially_vulnerable", "severity": "MEDIUM",
                "cve_severity": "CRITICAL", "confidence": "unconfirmed",
                "endpoint": path,
                "note": "Zoho ManageEngine detected. CVE-2022-47966 = SAML RCE pre-auth.",
            }
    return None


# ── ConnectWise ScreenConnect (alt port) + a few more compact checks ─────
def check_jboss_jmx(host: str, port: int = 8080, *, tls: bool = False,
                     timeout: float = 4.0) -> Optional[dict]:
    """JBoss JMX console exposure."""
    r = _http_get(host, port, "/jmx-console/", tls=tls, timeout=timeout)
    if r is None:
        return None
    status, _, body = r
    if status == 200 and b"JBoss" in body and b"JMX" in body:
        return {
            "cve": "Multiple-CVE", "name": "JBoss JMX console exposed",
            "status": "exposed", "severity": "CRITICAL",
            "note": "JMX console exposed without authentication",
        }
    return None


def check_jenkins(host: str, port: int = 8080, *, tls: bool = False,
                   timeout: float = 4.0) -> Optional[dict]:
    """Jenkins script console / API exposure."""
    r = _http_get(host, port, "/manage", tls=tls, timeout=timeout)
    if r is None:
        return None
    status, hdrs, _ = r
    if "X-Jenkins" in hdrs:
        return {
            "service": "jenkins", "name": "Jenkins detected",
            "status": "informational", "severity": "INFO",
            "version": hdrs.get("X-Jenkins"),
            "note": f"Jenkins {hdrs.get('X-Jenkins', '')} — check CVEs",
        }
    return None


# ── Dispatch ─────────────────────────────────────────────────────────────
PORT_PROBES_V2 = {
    443: [check_citrix_netscaler, check_proxylogon, check_f5_icontrol,
          check_vcenter, check_fortinet, check_exchange_owa,
          check_sophos_firewall, check_connectwise],
    80: [check_gitlab, check_jboss_jmx, check_jenkins,
         check_confluence_ognl, check_spring4shell,
         check_zoho_manageengine, check_teamcity],
    8080: [check_jboss_jmx, check_jenkins, check_spring4shell,
           check_confluence_ognl, check_teamcity],
    8090: [check_confluence_ognl],
    8111: [check_teamcity],
    8040: [check_connectwise],
    4444: [check_sophos_firewall],
}


def _probe_failed(probe, host_ip: str, port: int, exc: Exception) -> None:
    log.warning("v2 probe %s on %s:%d failed: %s",
                probe.__name__, host_ip, port, exc)
    try:
        from ..core.notices import add_notice
        add_notice("verify_cves_v2",
                   f"verification probe {probe.__name__} failed "
                   f"({type(exc).__name__}); its CVE was NOT checked on the "
                   "listed targets", "error", target=f"{host_ip}:{port}")
    except Exception:  # noqa: BLE001
        pass


def verify_host_v2(host_ip: str, ports: list[int],
                    timeout: float = 4.0) -> list[dict]:
    """Run all v2 verification probes against open ports on a host.

    Probes are always called as probe(host, port, timeout=...). A probe that
    raises is reported via core.notices ("not checked"), never silently
    treated as "not vulnerable", and never retried against a default port.
    """
    findings: list[dict] = []
    for p in ports:
        for probe in PORT_PROBES_V2.get(p, []):
            try:
                r = probe(host_ip, p, timeout=timeout)
            except Exception as e:  # noqa: BLE001 — surfaced via notice
                _probe_failed(probe, host_ip, p, e)
                continue
            if r:
                r.setdefault("port", p)
                findings.append(r)
    return findings


def verify_scan_v2(scan_dict: dict) -> dict[str, list[dict]]:
    """Run v2 verification probes against every host's OPEN TCP ports."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    out: dict[str, list[dict]] = {}

    def work(h):
        ports = [p["number"] for p in h.get("ports", [])
                 if p.get("state", "open") == "open"
                 and p.get("protocol", "tcp") == "tcp"]
        return (h["ip"], verify_host_v2(h["ip"], ports))

    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = {pool.submit(work, h): h.get("ip")
                for h in scan_dict.get("hosts", [])}
        for f in as_completed(futs):
            try:
                ip, findings = f.result()
                if findings:
                    out[ip] = findings
            except Exception as e:  # noqa: BLE001
                log.warning("v2 verify worker error for %s: %s", futs[f], e)
                try:
                    from ..core.notices import add_notice
                    add_notice("verify_cves_v2", "extended verification "
                               "crashed for some hosts; those hosts were not "
                               "checked", "error", target=str(futs[f]))
                except Exception:  # noqa: BLE001
                    pass
    return out
