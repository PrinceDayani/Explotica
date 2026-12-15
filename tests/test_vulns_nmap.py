"""nmap wrapper: vuln-script parsing, partial XML, per-host budget (D14/D15/C5).

No nmap binary is executed — subprocess.run is monkeypatched.
"""

from __future__ import annotations

import subprocess
from xml.sax.saxutils import quoteattr

import pytest

from explotica.core import notices
from explotica.core.models import CVE, Host, Port
from explotica.vulns import nmap_wrap

MS17_OUTPUT = """
  VULNERABLE:
  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)
    State: VULNERABLE
    IDs:  CVE:CVE-2017-0143
    Risk factor: HIGH
      A critical remote code execution vulnerability exists in Microsoft SMBv1
       servers (ms17-010).
    Disclosure date: 2017-03-14
    References:
      https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-0143
      https://technet.microsoft.com/en-us/library/security/ms17-010.aspx
"""

HEARTBLEED_OUTPUT = """
  VULNERABLE:
  The Heartbleed Bug is a serious vulnerability in the popular OpenSSL library.
    State: VULNERABLE
    Risk factor: High
    IDs:  CVE:CVE-2014-0160
    References:
      https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-0160
"""

NOT_VULN_OUTPUT = """
  NOT VULNERABLE:
  Apache byterange filter DoS
    State: NOT VULNERABLE
    IDs:  CVE:CVE-2011-3192
    References:
      https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-3192
"""

VULNERS_OUTPUT = """
  cpe:/a:openbsd:openssh:8.2p1:
    \tCVE-2020-15778\t6.8\thttps://vulners.com/cve/CVE-2020-15778
    \tPRION:CVE-2020-15778\t6.8\thttps://vulners.com/prion/PRION:CVE-2020-15778
    \tCVE-2021-28041\t4.6\thttps://vulners.com/cve/CVE-2021-28041
"""


def _script(sid: str, output: str) -> str:
    return f"<script id={quoteattr(sid)} output={quoteattr(output)}/>"


def _host_xml(ip: str, ports: list[tuple[int, str, str]]) -> str:
    body = ""
    for num, state, scripts in ports:
        body += (f'<port protocol="tcp" portid="{num}"><state state="{state}"/>'
                 f'<service name="svc" product="OpenSSH" version="8.2p1"/>'
                 f"{scripts}</port>")
    return (f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            f"<ports>{body}</ports></host>")


def _doc(*hosts: str) -> str:
    return ('<?xml version="1.0"?><nmaprun scanner="nmap">' + "".join(hosts)
            + "<runstats/></nmaprun>")


@pytest.fixture(autouse=True)
def _clean_notices():
    notices.reset()
    yield
    notices.reset()


def test_smb_vuln_and_ssl_heartbleed_parsed_with_cve_prefix():
    xml = _doc(_host_xml("10.0.0.5", [
        (445, "open", _script("smb-vuln-ms17-010", MS17_OUTPUT)),
        (443, "open", _script("ssl-heartbleed", HEARTBLEED_OUTPUT)
         + _script("http-vuln-cve2011-3192", NOT_VULN_OUTPUT)),
    ]))
    res = nmap_wrap._parse_xml_multi(xml)["10.0.0.5"]
    ms = res[445]["cves"]
    assert [c["id"] for c in ms] == ["CVE-2017-0143"]
    assert ms[0]["severity"] == "HIGH"
    ids_443 = [c["id"] for c in res[443]["cves"]]
    assert ids_443 == ["CVE-2014-0160"]                 # NOT VULNERABLE ignored


def test_vulners_cves_deduped_and_scored():
    xml = _doc(_host_xml("10.0.0.6", [
        (22, "open", _script("vulners", VULNERS_OUTPUT)
         + _script("vulners", VULNERS_OUTPUT)),
    ]))
    cves = nmap_wrap._parse_xml_multi(xml)["10.0.0.6"][22]["cves"]
    assert sorted(c["id"] for c in cves) == ["CVE-2020-15778", "CVE-2021-28041"]
    by = {c["id"]: c for c in cves}
    assert by["CVE-2020-15778"]["cvss"] == 6.8
    assert by["CVE-2020-15778"]["severity"] == "MEDIUM"


def test_partial_xml_salvages_finished_hosts():
    full = _doc(_host_xml("10.0.0.7", [(445, "open",
                                        _script("smb-vuln-ms17-010", MS17_OUTPUT))]),
                _host_xml("10.0.0.8", [(22, "open", "")]))
    truncated = full[: full.index("<host>", full.index("10.0.0.7")) + 40]
    out, seen, complete = nmap_wrap._parse_xml_multi_ex(truncated)
    assert complete is False
    assert seen == {"10.0.0.7"}
    assert out["10.0.0.7"][445]["cves"][0]["id"] == "CVE-2017-0143"


def test_timeout_keeps_partial_results_and_uses_per_host_budget(monkeypatch):
    partial = _doc(_host_xml("10.0.0.7", [(445, "open",
                                          _script("smb-vuln-ms17-010",
                                                  MS17_OUTPUT))]))
    partial = partial[: partial.index("<runstats/>")]       # killed mid-run
    calls = {}

    def fake_run(cmd, capture_output, text, timeout):
        calls["cmd"] = cmd
        calls["timeout"] = timeout
        raise subprocess.TimeoutExpired(cmd, timeout, output=partial.encode())

    monkeypatch.setattr(nmap_wrap, "nmap_available", lambda: True)
    monkeypatch.setattr(nmap_wrap.subprocess, "run", fake_run)
    res = nmap_wrap.run_nmap_multi(["10.0.0.7", "10.0.0.8"], [445, 22],
                                   timeout=100)
    assert calls["timeout"] == 100 * 2 + 30                  # per-host budget
    i = calls["cmd"].index("--host-timeout")
    assert calls["cmd"][i + 1] == "100s"
    assert res["10.0.0.7"][445]["cves"][0]["id"] == "CVE-2017-0143"
    msgs = [n for n in notices.peek() if n["source"] == "nmap"]
    assert any("timed out" in n["message"] for n in msgs)
    assert any("10.0.0.8" in n.get("targets", []) for n in msgs)


def test_only_open_ports_passed_and_merged(monkeypatch):
    seen = {}

    def fake_multi(ips, ports, timeout=240):
        seen["ips"], seen["ports"] = list(ips), sorted(ports)
        return {"10.0.0.9": {
            22: {"product": "OpenSSH", "version": "8.2p1",
                 "cves": [{"id": "CVE-2020-15778", "cvss": 6.8,
                           "severity": "MEDIUM", "summary": "x"}]},
            80: {"product": "Apache httpd", "version": "2.4.41",
                 "cves": [{"id": "CVE-2021-41773", "cvss": 7.5,
                           "severity": "HIGH", "summary": "x"}]}}}

    monkeypatch.setattr(nmap_wrap, "run_nmap_multi", fake_multi)
    h = Host(ip="10.0.0.9", ports=[
        Port(22, state="open", cves=[CVE(id="CVE-2020-15778", epss_score=0.4,
                                         in_kev=True)]),
        Port(80, state="closed"),
        Port(443, state="filtered"),
    ])
    nmap_wrap.enrich_hosts_with_nmap([h], timeout=60)
    assert seen["ports"] == [22]
    p22, p80 = h.ports[0], h.ports[1]
    assert len(p22.cves) == 1 and p22.cves[0].in_kev    # dedupe keeps EPSS/KEV
    assert p80.cves == [] and p80.product_name is None  # closed port untouched


def test_single_host_enrich_filters_closed_ports(monkeypatch):
    seen = {}

    def fake_run_nmap(ip, ports, timeout=180):
        seen["ports"] = sorted(ports)
        return {}

    monkeypatch.setattr(nmap_wrap, "run_nmap", fake_run_nmap)
    nmap_wrap.enrich_host_with_nmap("10.0.0.10", [
        Port(22, state="open"), Port(23, state="closed"),
        Port(25, state="filtered")])
    assert seen["ports"] == [22]


def test_missing_nmap_binary_is_noticed(monkeypatch):
    monkeypatch.setattr(nmap_wrap, "nmap_available", lambda: False)
    assert nmap_wrap.run_nmap_multi(["10.0.0.1"], [22]) == {}
    assert any(n["source"] == "nmap" and n["level"] == "error"
               for n in notices.peek())


def test_host_timedout_attribute_is_noticed():
    xml = _doc(_host_xml("10.0.0.11", [(22, "open", "")]).replace(
        "<host>", '<host timedout="true">'))
    nmap_wrap._parse_xml_multi(xml)
    assert any("10.0.0.11" in n.get("targets", []) for n in notices.peek()
               if n["source"] == "nmap")
