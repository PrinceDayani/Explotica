"""Standalone HTML report generation from a ScanResult.

Self-contained (no Jinja, no external CSS/JS) so the report can be opened on
any machine without network access. Style is a minimal dark theme.

Everything in a scan is attacker-influenced (banners, hostnames, CVE text,
crawled URLs, fuzz evidence), so every value is HTML-escaped and only http(s)
URLs ever become links.

Coverage: open TCP *and* UDP services (UDP-only hosts included), per-port
intel (TLS / HTTP / SSH / SMB / HTTP audit / service intel / crawl), host UDP
intel, DNS / OSINT / network fabric, operator notices, and every
`extra_findings` section — known ones get a friendly title, unknown ones are
rendered generically, so a new module never silently vanishes from reports.

The helpers below (scan_dict, is_open, safe_href, EXTRA_TITLES, …) are shared
with report_pdf.py (Markdown/PDF) and the web dashboard.
"""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from ..core.hostkey import host_sort_key

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE"]
_SEVERITY_COLORS = {
    "CRITICAL": "#ff3b30",
    "HIGH":     "#ff9500",
    "MEDIUM":   "#ffcc00",
    "LOW":      "#34c759",
    "UNKNOWN":  "#8e8e93",
    "NONE":     "#3a3a3c",
}

# Friendly titles for extra_findings keys (scanner.py). Unknown keys still
# render, titled from the key name.
EXTRA_TITLES: dict[str, str] = {
    "prioritization": "Prioritized findings",
    "risk_summary": "Exploitation risk summary (EPSS / KEV)",
    "verified_cves": "Verified CVEs",
    "verified_cves_v2": "Verified CVEs (extended probes)",
    "default_creds": "Default credentials accepted",
    "ad_enum": "Active Directory enumeration",
    "asrep_roast": "AS-REP roast",
    "bloodhound": "BloodHound collection",
    "adcs_audit": "AD Certificate Services audit",
    "ticket_risk": "Kerberos ticket risk",
    "web_advanced": "Web: JWT / GraphQL / DOM-XSS / IDOR",
    "web_fuzz": "Web fuzzing",
    "web_appscan": "Web application scan",
    "web_security": "Web security (headers / cookies / CSP)",
    "compliance": "Compliance",
    "takeover": "Subdomain takeover",
    "cloud_assets": "Cloud assets",
    "db_fingerprint": "Databases",
    "container_scan": "Containers / Kubernetes",
    "snmp_inventory": "SNMP inventory",
    "smtp_audit": "SMTP audit",
    "ics": "ICS / OT",
    "credentialed": "Credentialed SSH scan",
    "winrm_credentialed": "Credentialed WinRM scan",
    "honeypot_indicators": "Honeypot indicators",
    "os_fingerprints": "OS fingerprints",
    "subdomain_enum": "Subdomain enumeration",
}

# Per-port intel blobs (Port fields) rendered in each port's detail block.
PORT_INTEL_FIELDS: list[tuple[str, str]] = [
    ("tls_info", "TLS"),
    ("http_info", "HTTP"),
    ("http_audit_info", "HTTP audit"),
    ("ssh_info", "SSH"),
    ("smb_info", "SMB"),
    ("service_intel", "Service intel"),
    ("crawl_info", "Web crawl"),
]

# Values under keys like these are replaced in reports (reports get shared;
# the full value stays in the scan JSON).
_SECRET_KEY_RE = re.compile(
    r"(passw|secret|token|api[_-]?key|private[_-]?key|nthash|lmhash|hashcat|"
    r"authorization)", re.IGNORECASE)

MAX_DEPTH = 6
MAX_ITEMS = 50
MAX_STR = 600


# ── shared helpers ────────────────────────────────────────────────────────
def scan_dict(scan: Any) -> dict:
    """Plain dict view of a ScanResult (or an already-loaded JSON dict)."""
    if hasattr(scan, "to_dict"):
        scan = scan.to_dict()
    return scan if isinstance(scan, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def fmt_num(value: Any, digits: int = 1, default: str = "?") -> str:
    v = num(value)
    return f"{v:.{digits}f}" if v is not None else default


def clip(value: Any, n: int = MAX_STR) -> str:
    s = "" if value is None else str(value)
    return s if len(s) <= n else s[:n] + "…"


def is_open(port: Any) -> bool:
    return isinstance(port, dict) and (port.get("state") or "open") == "open"


def proto(port: dict) -> str:
    return str(port.get("protocol") or "tcp").lower()


def port_sort_key(port: dict) -> tuple:
    n = port.get("number")
    return (proto(port), n if isinstance(n, int) else 0)


def safe_href(url: Any) -> Optional[str]:
    """The URL if it is a plain http(s) URL, else None (no javascript:, data:…)."""
    if not isinstance(url, str):
        return None
    url = url.strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url) or any(c in url for c in "<>\"'`"):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return url


def is_secret_key(key: Any) -> bool:
    return bool(_SECRET_KEY_RE.search(str(key)))


def redact(key: Any, value: Any) -> bool:
    """True when a string value under this key should be hidden in reports."""
    return key is not None and isinstance(value, str) and bool(value) and is_secret_key(key)


def hosts_of(sd: dict) -> list[dict]:
    hosts = [h for h in as_list(sd.get("hosts")) if isinstance(h, dict)]
    return sorted(hosts, key=host_sort_key)


def host_open_ports(h: dict) -> list[dict]:
    return sorted((p for p in as_list(h.get("ports")) if is_open(p)), key=port_sort_key)


def host_is_interesting(h: dict) -> bool:
    return bool(host_open_ports(h)) or bool(as_dict(h.get("udp_services")))


def summarize(sd: dict) -> dict:
    sev_counts: Counter[str] = Counter()
    hosts_with_findings = 0
    open_tcp = open_udp = hidden = kev = exploits = 0
    hosts = hosts_of(sd)
    up = 0
    for h in hosts:
        if h.get("is_up", True) is not False:
            up += 1
        host_has_cve = False
        for p in as_list(h.get("ports")):
            if not is_open(p):
                if isinstance(p, dict):
                    hidden += 1
                continue
            if proto(p) == "udp":
                open_udp += 1
            else:
                open_tcp += 1
            exploits += len(as_list(p.get("exploits")))
            for c in as_list(p.get("cves")):
                if not isinstance(c, dict):
                    continue
                sev_counts[str(c.get("severity") or "UNKNOWN").upper()] += 1
                if c.get("in_kev"):
                    kev += 1
                host_has_cve = True
        if host_has_cve:
            hosts_with_findings += 1
    return {
        "sev_counts": sev_counts,
        "hosts_with_findings": hosts_with_findings,
        "total_open_ports": open_tcp + open_udp,
        "open_tcp": open_tcp,
        "open_udp": open_udp,
        "hidden_ports": hidden,
        "kev": kev,
        "exploits": exploits,
        "hosts": len(hosts),
        "hosts_up": up,
    }


def extra_sections(sd: dict) -> list[tuple[str, str, Any]]:
    """(key, title, value) for every non-empty extra_findings entry."""
    out = []
    for key, value in as_dict(sd.get("extra_findings")).items():
        if value in (None, {}, [], ""):
            continue
        out.append((str(key), EXTRA_TITLES.get(key, str(key).replace("_", " ").capitalize()),
                    value))
    return out


def context_sections(sd: dict) -> list[tuple[str, Any]]:
    out = []
    for key, title in (("dns_info", "DNS"), ("osint_info", "OSINT"),
                       ("netfabric_info", "Network fabric (DHCP / traceroute)")):
        if sd.get(key):
            out.append((title, sd[key]))
    return out


def notices_of(sd: dict) -> list[dict]:
    return [n for n in as_list(sd.get("notices")) if isinstance(n, dict)]


# ── HTML rendering ────────────────────────────────────────────────────────
def _esc(s) -> str:
    return html.escape(str(s), quote=True) if s is not None else ""


def _sev_pill(sev: Any, score: Any) -> str:
    sev = str(sev or "UNKNOWN").upper()
    color = _SEVERITY_COLORS.get(sev, "#8e8e93")
    return (f'<span class="pill" style="background:{color}">'
            f'{_esc(sev)} {fmt_num(score)}</span>')


def _ip_sort_key(host) -> tuple:  # kept for backwards compatibility
    return host_sort_key(host)


def _is_scalar(v: Any) -> bool:
    return v is None or isinstance(v, (str, int, float, bool))


def render_value_html(value: Any, depth: int = 0, key: Any = None) -> str:
    """Generic, escaped HTML for any JSON-ish value (bounded size)."""
    if redact(key, value):
        return '<span class="dim">[redacted — see scan JSON]</span>'
    if value is None or value == "" or value == [] or value == {}:
        return '<span class="dim">—</span>'
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return _esc(value)
    if isinstance(value, str):
        href = safe_href(value) if str(key).lower() in ("url", "href", "link", "location") else None
        if href:
            return (f'<a href="{_esc(href)}" rel="noopener noreferrer" target="_blank">'
                    f'{_esc(clip(value))}</a>')
        return _esc(clip(value))
    if depth >= MAX_DEPTH:
        try:
            return f"<code>{_esc(clip(json.dumps(value, default=str), 300))}</code>"
        except (TypeError, ValueError):
            return _esc(clip(value, 300))
    if isinstance(value, dict):
        items = list(value.items())
        rows = "".join(
            f"<dt>{_esc(clip(k, 120))}</dt><dd>{render_value_html(v, depth + 1, k)}</dd>"
            for k, v in items[:MAX_ITEMS])
        more = (f'<dt class="dim">…</dt><dd class="dim">{len(items) - MAX_ITEMS} more</dd>'
                if len(items) > MAX_ITEMS else "")
        return f'<dl class="kv">{rows}{more}</dl>'
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        if all(_is_scalar(v) for v in items):
            shown = ", ".join(render_value_html(v, depth + 1, key) for v in items[:MAX_ITEMS])
            more = f' <span class="dim">(+{len(items) - MAX_ITEMS} more)</span>' \
                if len(items) > MAX_ITEMS else ""
            return shown + more
        lis = "".join(f"<li>{render_value_html(v, depth + 1)}</li>" for v in items[:MAX_ITEMS])
        more = (f'<li class="more">+{len(items) - MAX_ITEMS} more</li>'
                if len(items) > MAX_ITEMS else "")
        return f'<ol class="items">{lis}{more}</ol>'
    return _esc(clip(value))


def _count_label(value: Any) -> str:
    if isinstance(value, (list, dict)):
        return f"{len(value)} entr{'y' if len(value) == 1 else 'ies'}"
    return ""


def _port_row(p: dict) -> str:
    cves = [c for c in as_list(p.get("cves")) if isinstance(c, dict)]
    cves.sort(key=lambda c: (not c.get("in_kev"), -(num(c.get("epss_score")) or 0),
                             -(num(c.get("cvss")) or 0)))
    if cves:
        cve_items = "".join(
            f'<li>{_sev_pill(c.get("severity"), c.get("cvss"))} '
            f'<code>{_esc(c.get("id"))}</code>'
            + (' <span class="kev">KEV</span>' if c.get("in_kev") else "")
            + (f' <span class="dim">EPSS {fmt_num(c.get("epss_score"), 2)}</span>'
               if num(c.get("epss_score")) else "")
            + f' <span class="cve-summary">{_esc(clip(c.get("summary"), 200))}</span></li>'
            for c in cves[:10])
        more = (f'<li class="more">+{len(cves) - 10} more</li>' if len(cves) > 10 else "")
        cve_html = f'<ul class="cves">{cve_items}{more}</ul>'
    else:
        cve_html = '<span class="dim">—</span>'

    exploit_html = ""
    exploits = [e for e in as_list(p.get("exploits")) if isinstance(e, dict)]
    if exploits:
        items = []
        for ex in exploits[:10]:
            label = f"EDB-{_esc(ex.get('edb_id'))}" if ex.get("edb_id") else "exploit"
            href = safe_href(ex.get("url"))
            link = (f'<a href="{_esc(href)}" target="_blank" rel="noopener noreferrer">{label}</a>'
                    if href else label)
            meta = " · ".join(_esc(x) for x in (ex.get("type"), ex.get("platform")) if x)
            items.append(f'<li class="exploit">{link} '
                         f'<span class="exploit-title">{_esc(clip(ex.get("title"), 120))}</span>'
                         + (f' <span class="dim">({meta})</span>' if meta else "") + "</li>")
        more = (f'<li class="more">+{len(exploits) - 10} more</li>'
                if len(exploits) > 10 else "")
        exploit_html = f'<ul class="exploits">{"".join(items)}{more}</ul>'

    product = " ".join(str(x) for x in (p.get("product_name"), p.get("product_version")) if x)
    product_str = f' <span class="product">{_esc(product)}</span>' if product else ""
    guess = ' <span class="dim">(port-number guess)</span>' if p.get("iana_guess") else ""
    banner_str = (f'<div class="banner">{_esc(clip(p.get("banner"), 400))}</div>'
                  if p.get("banner") else "")
    tech = [str(t) for t in as_list(p.get("tech_stack")) if t]
    tech_str = (f'<div class="tech">{_esc(clip(", ".join(tech), 300))}</div>' if tech else "")

    intel_parts = []
    for field, title in PORT_INTEL_FIELDS:
        val = p.get(field)
        if val not in (None, {}, [], ""):
            intel_parts.append((title, val))
    intel_html = ""
    if intel_parts:
        blocks = "".join(f'<div class="intel-block"><h4>{_esc(t)}</h4>'
                         f'{render_value_html(v)}</div>' for t, v in intel_parts)
        names = " · ".join(_esc(t) for t, _ in intel_parts)
        intel_html = (f'<tr class="intel"><td></td><td colspan="2"><details>'
                      f'<summary>Service intel: {names}</summary>{blocks}</details></td></tr>')

    num_s = p.get("number") if isinstance(p.get("number"), int) else _esc(p.get("number"))
    return (f'<tr><td class="port-num">{num_s}/{_esc(proto(p))}</td>'
            f'<td>{_esc(p.get("service") or "-")}{guess}{product_str}{banner_str}{tech_str}</td>'
            f'<td>{cve_html}{exploit_html}</td></tr>{intel_html}')


def _host_section(h: dict) -> str:
    ports = host_open_ports(h)
    hidden = sum(1 for p in as_list(h.get("ports")) if isinstance(p, dict) and not is_open(p))
    meta = [
        f'<span>{_esc(h.get("hostname") or "(no hostname)")}</span>',
        f'<span>MAC: {_esc(h.get("mac") or "-")}</span>',
        f'<span>Vendor: {_esc(h.get("vendor") or "-")}</span>',
    ]
    oh = as_dict(h.get("os_hint"))
    if oh:
        meta.append(f'<span>OS: {_esc(oh.get("os_family") or "?")}'
                    f' (TTL {_esc(h.get("ttl") if h.get("ttl") is not None else "?")})</span>')
    tcp = sum(1 for p in ports if proto(p) != "udp")
    udp = len(ports) - tcp
    meta.append(f'<span>open: {tcp} TCP / {udp} UDP</span>')
    if hidden:
        meta.append(f'<span class="dim">{hidden} closed/filtered not shown</span>')
    rows = "".join(_port_row(p) for p in ports) or \
        '<tr><td colspan="3" class="dim">no open ports</td></tr>'
    udp_intel = as_dict(h.get("udp_services"))
    udp_html = ""
    if udp_intel:
        udp_html = (f'<div class="host-extra"><details open><summary>UDP / external intel: '
                    f'{_esc(", ".join(str(k) for k in udp_intel))}</summary>'
                    f'{render_value_html(udp_intel)}</details></div>')
    return (f'<section class="host"><header><h2>{_esc(h.get("ip"))}</h2>'
            f'<div class="meta">{"".join(meta)}</div></header>{udp_html}'
            f'<table class="ports"><thead><tr><th>Port</th><th>Service / banner</th>'
            f'<th>Vulnerabilities</th></tr></thead><tbody>{rows}</tbody></table></section>')


def render_report(scan) -> str:
    """Return a self-contained HTML document as a string."""
    sd = scan_dict(scan)
    s = summarize(sd)
    sev_counts = s["sev_counts"]

    pill_row = "".join(
        f'<div class="stat" style="border-color:{_SEVERITY_COLORS.get(sev, "#444")}">'
        f'<div class="stat-num">{sev_counts.get(sev, 0)}</div>'
        f'<div class="stat-label">{_esc(sev)}</div></div>'
        for sev in _SEVERITY_ORDER if sev_counts.get(sev, 0) or sev in ("CRITICAL", "HIGH", "MEDIUM"))
    if s["kev"]:
        pill_row += (f'<div class="stat" style="border-color:#ff3b30"><div class="stat-num">'
                     f'{s["kev"]}</div><div class="stat-label">CISA KEV</div></div>')

    notices = notices_of(sd)
    notice_html = ""
    if notices:
        items = "".join(
            f'<li class="notice {_esc(str(n.get("level") or "warning").lower())}">'
            f'<b>{_esc(str(n.get("level") or "warning").upper())}</b> '
            f'[{_esc(n.get("source"))}] {_esc(clip(n.get("message"), 500))}'
            + (f' <span class="dim">(×{_esc(n.get("count"))})</span>'
               if isinstance(n.get("count"), int) and n.get("count") > 1 else "")
            + (f' <span class="dim">targets: {_esc(clip(", ".join(map(str, as_list(n.get("targets")))), 300))}</span>'
               if as_list(n.get("targets")) else "")
            + "</li>" for n in notices)
        notice_html = (f'<section class="block notices"><h2>Notices — this result may be '
                       f'incomplete</h2><ul>{items}</ul></section>')

    hosts = hosts_of(sd)
    host_html = "\n".join(_host_section(h) for h in hosts if host_is_interesting(h))
    quiet = [h for h in hosts if not host_is_interesting(h)]
    quiet_html = ""
    if quiet:
        names = ", ".join(
            _esc(h.get("ip")) + (f" ({_esc(h.get('hostname'))})" if h.get("hostname") else "")
            for h in quiet[:500])
        more = f" … and {len(quiet) - 500} more" if len(quiet) > 500 else ""
        quiet_html = (f'<section class="block"><h2>Hosts with no open ports '
                      f'({len(quiet)})</h2><p class="dim">{names}{more}</p></section>')

    ctx_html = "".join(
        f'<section class="block"><h2>{_esc(title)}</h2>{render_value_html(val)}</section>'
        for title, val in context_sections(sd))
    extra_html = "".join(
        f'<section class="block extra" id="extra-{_esc(key)}"><h2>{_esc(title)} '
        f'<span class="dim">{_esc(_count_label(val))}</span></h2>'
        f'{render_value_html(val, key=key)}</section>'
        for key, title, val in extra_sections(sd))

    style = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { font-family: -apple-system, "Segoe UI", "Helvetica Neue", sans-serif;
       background:#0d1117; color:#e6edf3; margin:0; padding:24px; }
header.global { display:flex; justify-content:space-between; align-items:end;
       border-bottom:1px solid #30363d; padding-bottom:16px; margin-bottom:24px; gap:16px; }
header.global h1 { margin:0; font-size:28px; }
header.global .meta { color:#8b949e; font-size:13px; }
.stats { display:flex; gap:12px; margin:24px 0; flex-wrap:wrap; }
.stat { border:2px solid #30363d; border-radius:12px; padding:14px 22px;
        min-width:110px; text-align:center; background:#161b22; }
.stat-num { font-size:32px; font-weight:700; }
.stat-label { font-size:11px; letter-spacing:1px; color:#8b949e; }
section.host, section.block { background:#161b22; border:1px solid #30363d; border-radius:10px;
               margin-bottom:18px; overflow:hidden; }
section.block { padding:14px 18px; }
section.block h2 { margin:0 0 10px 0; font-size:17px; }
section.notices { border-color:#9e6a03; }
li.notice { padding:3px 0; font-size:13px; list-style:none; }
li.notice.error b { color:#ff7b72; } li.notice.warning b { color:#d29922; }
li.notice.info b { color:#58a6ff; }
section.host header { padding:14px 18px; border-bottom:1px solid #30363d; background:#0d1117; }
section.host h2 { margin:0 0 4px 0; font-family:"SF Mono", Consolas, monospace; word-break:break-all; }
section.host .meta { display:flex; gap:18px; font-size:12px; color:#8b949e; flex-wrap:wrap; }
.host-extra { padding:8px 18px; border-bottom:1px solid #21262d; font-size:12px; }
table.ports { width:100%; border-collapse:collapse; }
table.ports th, table.ports td { padding:8px 14px; vertical-align:top;
                                 border-bottom:1px solid #21262d; text-align:left;
                                 font-size:13px; }
table.ports th { background:#0d1117; color:#8b949e; font-weight:600;
                 text-transform:uppercase; font-size:11px; letter-spacing:1px; }
tr.intel td { border-top:none; padding-top:0; }
.port-num { font-family:"SF Mono", Consolas, monospace; color:#58a6ff; white-space:nowrap; }
.product { font-family:"SF Mono", Consolas, monospace; color:#d29922;
           font-size:12px; margin-left:6px; }
.banner, .tech { font-family:"SF Mono", Consolas, monospace; color:#7d8590; font-size:11px;
          margin-top:4px; word-break:break-all; white-space:pre-wrap; }
ul.cves { list-style:none; padding:0; margin:0; }
ul.cves li { padding:3px 0; font-size:12px; }
ul.cves code, dl.kv code { background:#0d1117; padding:1px 6px; border-radius:3px;
               color:#79c0ff; font-family:"SF Mono", Consolas, monospace; }
.kev { color:#ff3b30; font-weight:700; font-size:11px; }
.cve-summary { color:#8b949e; font-size:11px; margin-left:6px; }
ul.exploits { list-style:none; padding:0; margin:8px 0 0 0;
              border-top:1px solid #21262d; padding-top:6px; }
ul.exploits li.exploit { padding:2px 0; font-size:12px; }
ul.exploits a { color:#d29922; text-decoration:none; font-weight:600;
                font-family:"SF Mono", Consolas, monospace; }
.exploit-title { color:#e6edf3; margin-left:6px; }
details summary { cursor:pointer; color:#58a6ff; font-size:12px; }
.intel-block h4 { margin:8px 0 2px 0; font-size:12px; color:#d29922; }
dl.kv { display:grid; grid-template-columns:minmax(90px, max-content) 1fr; gap:2px 12px;
        margin:4px 0; font-size:12px; }
dl.kv dt { color:#8b949e; word-break:break-all; }
dl.kv dd { margin:0; word-break:break-word; }
ol.items { margin:2px 0; padding-left:20px; font-size:12px; }
a { color:#58a6ff; }
.more { color:#8b949e; font-style:italic; }
.pill { display:inline-block; padding:1px 8px; border-radius:10px; font-size:10px;
        font-weight:700; color:#000; min-width:64px; text-align:center; }
.dim { color:#6e7681; }
footer { color:#6e7681; font-size:11px; margin-top:32px; text-align:center; }
"""

    duration = num(sd.get("duration_s"))
    meta = " · ".join([
        f'target: <code>{_esc(sd.get("target") or "?")}</code>',
        f'started: {_esc(sd.get("started_at") or "?")}',
        f'duration: {f"{duration:.2f}s" if duration is not None else "?"}',
        f'hosts: {s["hosts_up"]} up / {s["hosts"]}',
        f'open ports: {s["open_tcp"]} TCP, {s["open_udp"]} UDP',
        f'hosts w/ findings: {s["hosts_with_findings"]}',
    ])
    body = (
        f'<header class="global"><div><h1>Explotica scan report</h1>'
        f'<div class="meta">{meta}</div></div>'
        f'<div class="meta">explotica v{_esc(sd.get("scanner_version") or "?")}</div></header>'
        f'<div class="stats">{pill_row}</div>'
        f'{notice_html}'
        + host_html + quiet_html + ctx_html + extra_html +
        '<footer>generated by explotica · do what is right, scan what you own</footer>'
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'style-src \'unsafe-inline\'; img-src data:">'
        '<meta name="referrer" content="no-referrer">'
        f'<title>Explotica · {_esc(sd.get("target") or "scan")}</title>'
        f'<style>{style}</style></head><body>{body}</body></html>'
    )


def write_report(scan, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_report(scan), encoding="utf-8")
    return p
