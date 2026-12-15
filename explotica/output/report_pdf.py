"""PDF + Markdown report writers.

PDF: reuses the HTML report and converts it via weasyprint.
Markdown: GitHub-flavored markdown suitable for pasting into issues / PRs.

Markdown is rendered by viewers that pass raw HTML through and autolink, so
every untrusted value goes through md_text(): newlines collapsed (a banner
can't start a new block), HTML special characters entity-escaped (no raw
<script>), Markdown punctuation backslash-escaped, and only http(s) URLs
become links. Coverage matches the HTML report: TCP + UDP services, per-port
intel, host UDP intel, DNS / OSINT / netfabric, notices and every
extra_findings section.
"""

from __future__ import annotations

import html
import json
import logging
import re
from pathlib import Path
from typing import Any, Optional

from .report import (
    PORT_INTEL_FIELDS, as_dict, as_list, clip, context_sections, extra_sections,
    fmt_num, host_is_interesting, host_open_ports, hosts_of, is_open, notices_of,
    num, proto, redact, safe_href, scan_dict, summarize,
)

log = logging.getLogger(__name__)

_WEASY_ERROR: Optional[str] = None
_WEASY_CHECKED = False


def weasyprint_status() -> tuple[bool, Optional[str]]:
    """(usable, reason-if-not). weasyprint raises OSError on Windows when its
    GTK/Pango libraries are missing — that must not crash the caller."""
    global _WEASY_CHECKED, _WEASY_ERROR
    if not _WEASY_CHECKED:
        try:
            import weasyprint  # noqa: F401
            _WEASY_ERROR = None
        except ImportError:
            _WEASY_ERROR = "weasyprint is not installed (pip install weasyprint)"
        except Exception as e:  # noqa: BLE001 — OSError: missing native libs
            _WEASY_ERROR = (f"weasyprint is installed but unusable: {e} "
                            "(on Windows it needs the GTK runtime)")
        _WEASY_CHECKED = True
    return _WEASY_ERROR is None, _WEASY_ERROR


def weasyprint_available() -> bool:
    return weasyprint_status()[0]


class PDFReportError(RuntimeError):
    """Raised by write_pdf_report(..., raise_errors=True) with the reason."""


# ── PDF (HTML → PDF via weasyprint) ───────────────────────────────────────
def write_pdf_report(scan_result, output_path: str | Path,
                     html_string: Optional[str] = None, *,
                     raise_errors: bool = False) -> Optional[Path]:
    """Render the scan as a PDF. Returns the path, or None on failure
    (raise_errors=True raises PDFReportError with the reason instead)."""
    def fail(reason: str) -> None:
        log.warning("PDF not written: %s", reason)
        if raise_errors:
            raise PDFReportError(reason)

    ok, reason = weasyprint_status()
    if not ok:
        fail(reason or "weasyprint unavailable")
        return None

    if html_string is None:
        from .report import render_report
        html_string = render_report(scan_result)

    out_path = Path(output_path)
    try:
        from weasyprint import CSS, HTML
        out_path.parent.mkdir(parents=True, exist_ok=True)
        pdf_css = CSS(string="""
            @page { size: A4; margin: 1cm; }
            body { font-size: 10pt; }
            section.host { page-break-inside: avoid; }
        """)
        HTML(string=html_string).write_pdf(str(out_path), stylesheets=[pdf_css])
    except Exception as e:  # noqa: BLE001
        fail(f"PDF generation failed: {e}")
        return None
    log.info("PDF written: %s", out_path)
    return out_path


# ── Markdown escaping ─────────────────────────────────────────────────────
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f  ]+")
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]|~#!])")


def md_text(value: Any, limit: int = 300) -> str:
    """Untrusted value → inline-safe Markdown text (one line, no HTML)."""
    if value is None:
        return ""
    s = _CTRL_RE.sub(" ", clip(value, limit)).strip()
    s = html.escape(s, quote=False)           # & < >  (no raw HTML / autolinks)
    return _MD_SPECIAL_RE.sub(r"\\\1", s)


def md_link(label: Any, url: Any) -> str:
    """[label](url) for http(s) URLs only; plain escaped text otherwise."""
    href = safe_href(url)
    if not href:
        return md_text(label)
    for ch, rep in (("(", "%28"), (")", "%29"), (" ", "%20"), ("[", "%5B"), ("]", "%5D")):
        href = href.replace(ch, rep)
    return f"[{md_text(label)}]({href})"


def _scalar(v: Any) -> bool:
    return v is None or isinstance(v, (str, int, float, bool))


def _md_scalar(v: Any, key: Any = None) -> str:
    if redact(key, v):
        return "\\[redacted — see scan JSON\\]"
    if v is None or v == "":
        return "—"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (int, float)):
        return md_text(v)
    if str(key).lower() in ("url", "href", "link", "location") and safe_href(v):
        return md_link(v, v)
    return md_text(v)


def md_value_lines(value: Any, indent: int = 0, depth: int = 0, key: Any = None,
                   *, max_items: int = 40, max_depth: int = 5) -> list[str]:
    """Generic nested-bullet Markdown for any JSON-ish value (bounded)."""
    pad = "  " * indent
    if _scalar(value):
        return [f"{pad}- {_md_scalar(value, key)}"]
    if depth >= max_depth:
        try:
            text = json.dumps(value, default=str)
        except (TypeError, ValueError):
            text = str(value)
        return [f"{pad}- {md_text(text, 200)}"]
    lines: list[str] = []
    if isinstance(value, dict):
        items = list(value.items())
        for k, v in items[:max_items]:
            if _scalar(v):
                lines.append(f"{pad}- **{md_text(k, 80)}:** {_md_scalar(v, k)}")
            elif not v:
                lines.append(f"{pad}- **{md_text(k, 80)}:** —")
            elif isinstance(v, list) and all(_scalar(x) for x in v):
                shown = ", ".join(_md_scalar(x, k) for x in v[:max_items])
                more = f" (+{len(v) - max_items} more)" if len(v) > max_items else ""
                lines.append(f"{pad}- **{md_text(k, 80)}:** {shown}{more}")
            else:
                lines.append(f"{pad}- **{md_text(k, 80)}:**")
                lines.extend(md_value_lines(v, indent + 1, depth + 1, k,
                                            max_items=max_items, max_depth=max_depth))
        if len(items) > max_items:
            lines.append(f"{pad}- … {len(items) - max_items} more")
        return lines
    items = list(value) if isinstance(value, (list, tuple, set)) else [value]
    for i, v in enumerate(items[:max_items], 1):
        if _scalar(v):
            lines.append(f"{pad}- {_md_scalar(v, key)}")
        elif isinstance(v, dict) and v and all(_scalar(x) for x in v.values()):
            lines.append(f"{pad}- " + "; ".join(
                f"**{md_text(k, 60)}:** {_md_scalar(x, k)}" for k, x in list(v.items())[:12]))
        else:
            lines.append(f"{pad}- item {i}:")
            lines.extend(md_value_lines(v, indent + 1, depth + 1, key,
                                        max_items=max_items, max_depth=max_depth))
    if len(items) > max_items:
        lines.append(f"{pad}- … {len(items) - max_items} more")
    return lines


# ── Markdown (GitHub-flavored) ────────────────────────────────────────────
def render_markdown_report(scan_result) -> str:
    """Build a GFM markdown report suitable for GitHub issues / PRs / wikis."""
    sd = scan_dict(scan_result)
    s = summarize(sd)
    out: list[str] = []
    out.append(f"# Explotica scan report — {md_text(sd.get('target') or '?')}")
    out.append("")
    out.append(f"- **Started:** {md_text(sd.get('started_at') or '?')}")
    dur = num(sd.get("duration_s"))
    out.append(f"- **Duration:** {f'{dur:.1f}s' if dur is not None else '?'}")
    out.append(f"- **Hosts:** {s['hosts_up']} up / {s['hosts']}")
    out.append(f"- **Open ports:** {s['open_tcp']} TCP, {s['open_udp']} UDP")
    out.append(f"- **Scanner:** explotica v{md_text(sd.get('scanner_version') or '?')}")
    sev = s["sev_counts"]
    parts = [f"{sev.get(k, 0)} {k.lower()}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
             if sev.get(k, 0)]
    out.append(f"- **CVE summary:** {', '.join(parts) if parts else 'none matched'}")
    if s["kev"]:
        out.append(f"- ⚠️ **{s['kev']} CVE(s) on CISA KEV (actively exploited)**")
    out.append("")

    notices = notices_of(sd)
    if notices:
        out.append("## ⚠️ Notices — this result may be incomplete")
        out.append("")
        for n in notices:
            count = n.get("count")
            extra = f" (×{count})" if isinstance(count, int) and count > 1 else ""
            out.append(f"- **{md_text(str(n.get('level') or 'warning').upper(), 10)}** "
                       f"\\[{md_text(n.get('source'), 60)}\\] {md_text(n.get('message'), 400)}{extra}")
        out.append("")

    # Prioritized findings
    try:
        from ..vulns.prioritize import score_scan_result
        prio = score_scan_result(sd)
        top = as_list(as_dict(prio).get("top_priorities"))
        if top:
            out.append("## 🔴 Top priorities")
            out.append("")
            out.append("| Score | Host | CVE | Bucket | Reasons |")
            out.append("|------:|------|-----|--------|---------|")
            for tp in top:
                if not isinstance(tp, dict):
                    continue
                reasons = "; ".join(str(r) for r in as_list(tp.get("reasons")))
                out.append(f"| {fmt_num(tp.get('score'), 0)} | {md_text(tp.get('host_ip') or '?')} "
                           f"| {md_text(tp.get('cve_id') or '?')} | {md_text(tp.get('bucket'))} | "
                           f"{md_text(reasons, 160)} |")
            out.append("")
    except Exception as e:  # noqa: BLE001
        log.debug("prioritize for markdown report failed: %s", e)

    # Per-host details
    hosts = hosts_of(sd)
    out.append("## Hosts")
    out.append("")
    for h in hosts:
        if not host_is_interesting(h):
            continue
        title = f"### {md_text(h.get('ip'), 100)}"
        if h.get("hostname"):
            title += f" ({md_text(h.get('hostname'), 120)})"
        out.append(title)
        if h.get("mac"):
            out.append(f"- **MAC:** {md_text(h.get('mac'))} vendor: {md_text(h.get('vendor') or '-')}")
        oh = as_dict(h.get("os_hint"))
        if oh:
            out.append(f"- **OS:** {md_text(oh.get('os_family') or '?')} "
                       f"(TTL={md_text(h.get('ttl') if h.get('ttl') is not None else '?')})")
        hidden = sum(1 for p in as_list(h.get("ports")) if isinstance(p, dict) and not is_open(p))
        if hidden:
            out.append(f"- {hidden} closed/filtered port(s) not shown")
        udp_intel = as_dict(h.get("udp_services"))
        if udp_intel:
            out.append("- **UDP / external intel:**")
            out.extend(md_value_lines(udp_intel, indent=1, max_items=20, max_depth=4))
        out.append("")

        for p in host_open_ports(h):
            line = f"#### {md_text(p.get('number'))}/{md_text(proto(p))}"
            if p.get("service"):
                line += f" {md_text(p.get('service'), 60)}"
                if p.get("iana_guess"):
                    line += " (port-number guess)"
            product = " ".join(str(x) for x in (p.get("product_name"), p.get("product_version")) if x)
            if product:
                line += f" — {md_text(product, 120)}"
            out.append(line)
            if p.get("banner"):
                out.append(f"- banner: {md_text(p.get('banner'), 200)}")
            tech = [str(t) for t in as_list(p.get("tech_stack")) if t]
            if tech:
                out.append(f"- tech: {md_text(', '.join(tech), 200)}")
            cves = sorted(
                (c for c in as_list(p.get("cves")) if isinstance(c, dict)),
                key=lambda c: (not c.get("in_kev"), -(num(c.get("epss_score")) or 0),
                               -(num(c.get("cvss")) or 0)))
            if cves:
                out.append("- CVEs:")
                for c in cves[:5]:
                    marker = " 🔥KEV" if c.get("in_kev") else ""
                    out.append(f"  - {md_text(c.get('id'), 40)} "
                               f"({md_text(c.get('severity') or 'UNKNOWN', 16)}/"
                               f"{fmt_num(c.get('cvss'))}){marker}")
                if len(cves) > 5:
                    out.append(f"  - … and {len(cves) - 5} more")
            exploits = [e for e in as_list(p.get("exploits")) if isinstance(e, dict)]
            if exploits:
                out.append("- 💥 exploits:")
                for ex in exploits[:3]:
                    label = f"EDB-{ex.get('edb_id') or '?'}"
                    out.append(f"  - {md_link(label, ex.get('url'))} — "
                               f"{md_text(ex.get('title'), 80)}")
            for field, ftitle in PORT_INTEL_FIELDS:
                val = p.get(field)
                if val in (None, {}, [], ""):
                    continue
                out.append(f"- **{ftitle}:**")
                out.extend(md_value_lines(val, indent=1, max_items=15, max_depth=3))
            out.append("")

    quiet = [h for h in hosts if not host_is_interesting(h)]
    if quiet:
        out.append(f"### Hosts with no open ports ({len(quiet)})")
        out.append("")
        out.append("- " + ", ".join(md_text(h.get("ip"), 100) for h in quiet[:500])
                   + (f" … and {len(quiet) - 500} more" if len(quiet) > 500 else ""))
        out.append("")

    for title, val in context_sections(sd):
        out.append(f"## {md_text(title)}")
        out.append("")
        out.extend(md_value_lines(val))
        out.append("")

    sections = extra_sections(sd)
    if sections:
        out.append("## Additional findings")
        out.append("")
        for key, title, val in sections:
            out.append(f"### {md_text(title)}")
            out.append("")
            out.extend(md_value_lines(val, key=key))
            out.append("")

    out.append("---")
    out.append("*Generated by [Explotica](https://github.com/PrinceDayani/Explotica) "
               "— do what is right, scan what you own.*")
    return "\n".join(out)


def write_markdown_report(scan_result, output_path: str | Path) -> Path:
    """Write a Markdown report to disk and return the path."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown_report(scan_result), encoding="utf-8")
    log.info("Markdown written: %s", out)
    return out
