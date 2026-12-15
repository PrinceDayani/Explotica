"""Reports must render a hostile / incomplete scan safely and completely.

Covers: HTML + Markdown injection (markup, <script>, javascript: URLs,
newline break-outs), IPv6 + unresolved-name hosts (sort must not crash),
UDP-only hosts, None fields, closed ports not counted as open, notices,
per-port intel, dns/osint/netfabric and every extra_findings section.
"""

from __future__ import annotations

import copy
import re

import pytest

from explotica.core.models import ScanResult
from explotica.output import report as R
from explotica.output import report_pdf as RP

XSS = "<script>alert(1)</script>"


def hostile_scan() -> dict:
    return {
        "target": f"10.0.0.0/24 {XSS}",
        "started_at": None,
        "finished_at": None,
        "duration_s": None,
        "scanner_version": None,
        "hosts": [
            {"ip": "fe80::1", "hostname": f"evil[/red]{XSS}", "mac": None, "vendor": None,
             "ports": [
                 {"number": 80, "protocol": "tcp", "state": "open",
                  "service": "http", "banner": f"Apache\n# Injected heading\n{XSS}|x|",
                  "product_name": None, "product_version": None,
                  "cves": [{"id": "CVE-2021-0001", "severity": None, "cvss": None,
                            "summary": None, "in_kev": True}],
                  "exploits": [{"title": None, "edb_id": "1", "url": "javascript:alert(1)"},
                               {"title": "ok", "edb_id": "2",
                                "url": "https://www.exploit-db.com/exploits/2"}],
                  "tls_info": {"protocols": ["TLSv1.0"], "weak": True,
                               "cert": {"subject": XSS}},
                  "http_info": {"title": XSS, "headers": {"Server": "[bold]x[/bold]"}},
                  "ssh_info": None,
                  "crawl_info": {"pages_crawled": ["http://a/1", "javascript:alert(2)"],
                                 "url": "javascript:alert(3)"},
                  "service_intel": {"kind": "rdp", "ntlm": {"domain": "CORP"}},
                  "http_audit_info": {"methods": ["PUT", "DELETE"]}},
                 {"number": 22, "protocol": "tcp", "state": "closed"},
                 {"number": 23, "protocol": "tcp", "state": "filtered"},
             ]},
            {"ip": "printer.local", "ports": []},           # unresolved name (-Pn)
            {"ip": "10.0.0.9",                              # UDP-only host
             "udp_services": {"snmp": {"sysDescr": f"HP {XSS}"}},
             "ports": [{"number": 161, "protocol": "udp", "state": "open",
                        "service": "snmp", "banner": None}]},
            {"ip": "10.0.0.2", "ports": [{"number": 53, "protocol": "udp", "state": "open"},
                                         {"number": 53, "protocol": "tcp", "state": "open"}]},
            {"ip": "10.0.0.3", "is_up": True, "ports": []},
        ],
        "dns_info": {"subdomains_found": [{"name": f"a.{XSS}.com"}]},
        "osint_info": {"asn": "AS1", "rdap": {"name": XSS}},
        "netfabric_info": {"hops": ["10.0.0.1"]},
        "extra_findings": {
            "ad_enum": {"dcs": [{"target": "dc1", "port": 389}], "users_found": ["bob"]},
            "asrep_roast": {"asrep_hashes": [{"username": "svc",
                                              "hashcat_format": "$krb5asrep$23$svc@CORP:abcd"}]},
            "bloodhound": {"error": None, "users": 12},
            "adcs_audit": {"vulnerable_templates": [{"name": "ESC1-template", "esc": "ESC1"}]},
            "ticket_risk": {"findings": []},
            "web_advanced": {"10.0.0.5": [{"vuln": "DOM XSS", "evidence": XSS}]},
            "default_creds": {"10.0.0.5": [{"service": "ftp", "credentials": "admin:admin"}]},
            "verified_cves": {"10.0.0.5": [{"cve": "CVE-2014-0160", "name": "Heartbleed"}]},
            "compliance": {"framework": "CIS", "results": [{"id": "1.1", "evidence": XSS}]},
            "takeover": [{"subdomain": "x.example.com", "service": "github"}],
            "cloud_assets": [{"provider": "aws", "url": "javascript:alert(4)"}],
            "db_fingerprint": {"10.0.0.5": {"mysql": {"version": "5.7", "password": "hunter2"}}},
            "container_scan": {"docker": {"exposed": True}},
            "brand_new_module": {"finding": "something new"},
            "empty_one": {},
        },
        "notices": [{"level": "error", "source": "nvd",
                     "message": f"rate limited {XSS}", "count": 3, "targets": ["10.0.0.5"]}],
    }


@pytest.fixture(params=["dict", "model"])
def scan(request):
    data = hostile_scan()
    if request.param == "model":
        return ScanResult.from_dict(data)
    return data


# ── HTML ──────────────────────────────────────────────────────────────────
def test_html_renders_without_raw_script_or_js_links(scan):
    out = R.render_report(scan)
    assert "<script" not in out.lower()
    assert "javascript:" not in re.findall(r'href="([^"]*)"', out.lower()).__str__()
    assert 'href="https://www.exploit-db.com/exploits/2"' in out
    assert "&lt;script&gt;" in out                         # shown, escaped


def test_html_counts_only_open_ports_and_includes_udp(scan):
    out = R.render_report(scan)
    s = R.summarize(R.scan_dict(scan))
    assert s["open_tcp"] == 2 and s["open_udp"] == 2       # tcp 80+53; udp 161+53
    assert s["hidden_ports"] == 2
    assert "161/udp" in out and "53/udp" in out and "53/tcp" in out
    assert "22/tcp" not in out                             # closed port not listed
    assert "10.0.0.9" in out                               # UDP-only host present


def test_html_includes_intel_extras_context_and_notices(scan):
    out = R.render_report(scan)
    for needle in ("TLSv1.0", "Service intel", "Web crawl", "HTTP audit", "CORP",
                   "Notices", "rate limited", "DNS", "OSINT", "Network fabric",
                   "Active Directory enumeration", "AS-REP roast", "BloodHound",
                   "AD Certificate Services", "Kerberos ticket risk",
                   "Web: JWT / GraphQL", "Default credentials", "admin:admin",
                   "Verified CVEs", "Heartbleed", "Compliance", "Subdomain takeover",
                   "Cloud assets", "Databases", "Containers", "Brand new module",
                   "something new", "printer.local", "10.0.0.3"):
        assert needle in out, needle
    assert "hunter2" not in out and "$krb5asrep$23$svc" not in out   # secrets redacted
    assert "Empty one" not in out


def test_html_ipv6_host_sorted_without_crash():
    data = hostile_scan()
    data["hosts"].append({"ip": "2001:db8::5", "ports": [{"number": 1, "state": "open"}]})
    out = R.render_report(data)
    assert out.index("10.0.0.2") < out.index("fe80::1")    # IPv4 before IPv6


def test_report_writer_handles_all_none(tmp_path):
    bare = ScanResult(target=None, started_at=None, finished_at=None, duration_s=None,
                      scanner_version="x")
    p = R.write_report(bare, tmp_path / "r.html")
    assert p.exists()
    assert RP.render_markdown_report(bare)


# ── Markdown ──────────────────────────────────────────────────────────────
def test_markdown_escapes_html_and_markdown(scan):
    md = RP.render_markdown_report(scan)
    assert "<script" not in md.lower()
    assert "](javascript" not in md.lower()
    assert "\n# Injected heading" not in md                  # no newline break-out
    for line in md.splitlines():
        assert not line.startswith("# Injected")
    assert "[EDB-2](https://www.exploit-db.com/exploits/2)" in md
    assert "EDB-1" in md and "](javascript:" not in md


def test_markdown_table_cells_cannot_break_columns():
    assert "|" not in RP.md_text("a|b").replace("\\|", "")
    assert "\n" not in RP.md_text("a\nb\r\nc")


def test_markdown_includes_udp_intel_extras_and_notices(scan):
    md = RP.render_markdown_report(scan)
    for needle in ("161/udp", "53/udp", "UDP / external intel", "TLS", "Web crawl",
                   "Notices", "rate limited", "Additional findings",
                   "Active Directory enumeration", "AS\\-REP roast".replace("\\", ""),
                   "Default credentials", "admin:admin", "Brand new module",
                   "DNS", "OSINT", "Network fabric", "Hosts with no open ports"):
        assert needle.replace("\\", "") in md.replace("\\", ""), needle
    assert "hunter2" not in md and "$krb5asrep$23$svc" not in md
    assert "Open ports:** 2 TCP, 2 UDP" in md


def test_md_link_only_http():
    assert RP.md_link("x", "javascript:alert(1)") == "x"
    assert RP.md_link("x", "data:text/html,1") == "x"
    assert RP.md_link("x", "https://a.example/p(1)") == "[x](https://a.example/p%281%29)"


def test_safe_href():
    assert R.safe_href("https://a.example/x") == "https://a.example/x"
    for bad in ("javascript:alert(1)", " javascript:alert(1)", "JaVaScRiPt:x",
                "data:text/html,x", "http://a b", 'http://a"onmouseover=x', None, 5,
                "//evil.example", "http:///nohost"):
        assert R.safe_href(bad) is None, bad


# ── PDF ───────────────────────────────────────────────────────────────────
def test_pdf_reports_reason_instead_of_crashing(monkeypatch, tmp_path):
    monkeypatch.setattr(RP, "weasyprint_status",
                        lambda: (False, "weasyprint is installed but unusable: OSError"))
    assert RP.write_pdf_report(hostile_scan(), tmp_path / "r.pdf") is None
    with pytest.raises(RP.PDFReportError, match="unusable"):
        RP.write_pdf_report(hostile_scan(), tmp_path / "r.pdf", raise_errors=True)


def test_weasyprint_status_survives_oserror(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name == "weasyprint":
            raise OSError("cannot load library 'gobject-2.0-0'")
        return real_import(name, *a, **k)

    monkeypatch.setattr(RP, "_WEASY_CHECKED", False)
    monkeypatch.setattr(builtins, "__import__", fake_import)
    ok, reason = RP.weasyprint_status()
    assert ok is False and "gobject" in reason
    monkeypatch.setattr(RP, "_WEASY_CHECKED", False)


def test_input_not_mutated():
    data = hostile_scan()
    snapshot = copy.deepcopy(data)
    R.render_report(data)
    RP.render_markdown_report(data)
    assert data == snapshot
