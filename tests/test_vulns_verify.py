"""Verification-probe verdicts: no CRITICAL claims on weak evidence, and a
probe that fails is reported instead of read as "not vulnerable"
(audit D9-reporting, D11, D17, A6). No traffic leaves the process: sockets
and HTTP fetches are monkeypatched."""

from __future__ import annotations

import pytest

from explotica.core import notices
from explotica.vulns import verify_probes as v1
from explotica.vulns import verify_probes_v2 as v2


@pytest.fixture(autouse=True)
def _clean_notices():
    notices.reset()
    yield
    notices.reset()


# ── D11: BlueKeep affected range ─────────────────────────────────────────
@pytest.mark.parametrize("os_ver,flagged", [
    ("5.1 build 2600", True), ("5.2 build 3790", True),
    ("6.0 build 6002", True), ("6.1 build 7601", True),
    ("6.2 build 9200", False), ("6.3 build 9600", False),
    ("10.0 build 17763", False),
])
def test_bluekeep_version_range(monkeypatch, os_ver, flagged):
    import explotica.fingerprint.service_probes_v2 as sp
    monkeypatch.setattr(sp, "probe_rdp_ntlm",
                        lambda h, p, timeout=5.0: {"os_version": os_ver})
    r = v1.check_bluekeep("192.0.2.1", 3389, timeout=0.1)
    assert (r is not None) == flagged
    if r:
        assert r["status"] == "potentially_vulnerable"


def test_bluekeep_legacy_stack_is_only_possible(monkeypatch):
    import explotica.fingerprint.service_probes_v2 as sp
    monkeypatch.setattr(sp, "probe_rdp_ntlm",
                        lambda h, p, timeout=5.0: {"legacy_rdp": True})
    r = v1.check_bluekeep("192.0.2.1", 3389, timeout=0.1)
    assert r["status"] == "possible" and r["severity"] != "CRITICAL"


# ── D9 (reporting): an SMBv1 answer is not a confirmed MS17-010 ──────────
class _FakeSock:
    def __init__(self, reply: bytes):
        self.reply = reply

    def settimeout(self, t):
        pass

    def sendall(self, data):
        pass

    def recv(self, n):
        return self.reply

    def close(self):
        pass


def test_retired_probes_are_reported_not_silently_skipped():
    """Heartbleed / MS17-010 probes were retired (D8/D9): a host exposing
    their ports gets an info notice pointing at nmap, never silence."""
    notices.reset()
    assert not hasattr(v1, "check_heartbleed")
    assert not hasattr(v1, "check_eternalblue")
    assert all(p not in v1.PORT_PROBES for p in (445, 8443))
    scan = {"hosts": [{"ip": "192.0.2.9", "ports": [
        {"number": 445, "state": "open"}, {"number": 8443, "state": "closed"}]}]}
    v1._note_retired_checks(scan)
    got = [n for n in notices.drain() if n["source"] == "verify_cves"]
    assert len(got) == 1 and "CVE-2017-0144" in got[0]["message"]
    assert "smb-vuln-ms17-010" in got[0]["message"] and got[0]["level"] == "info"


# ── A6: probe crashes are surfaced ───────────────────────────────────────
def test_probe_exception_becomes_notice(monkeypatch):
    def boom(host, port, timeout=5.0):
        raise ValueError("bad packet")

    monkeypatch.setattr(v1, "PORT_PROBES", {443: [boom]})
    assert v1.verify_host("192.0.2.1", [443], timeout=0.1) == []
    got = [n for n in notices.peek() if n["source"] == "verify_cves"]
    assert got and got[0]["level"] == "error"
    assert "192.0.2.1:443" in got[0]["targets"]


def test_verify_scan_skips_closed_ports(monkeypatch):
    seen = []
    monkeypatch.setattr(v1, "verify_host",
                        lambda ip, ports, timeout=5.0: seen.append(ports) or [])
    v1.verify_scan({"hosts": [{"ip": "192.0.2.1", "ports": [
        {"number": 443, "state": "open"}, {"number": 445, "state": "closed"},
        {"number": 3389, "state": "filtered"}]}]})
    assert seen == [[443]]


def test_v2_probe_exception_becomes_notice(monkeypatch):
    def boom(host, port, timeout=4.0):
        raise RuntimeError("parser bug")

    monkeypatch.setattr(v2, "PORT_PROBES_V2", {80: [boom]})
    assert v2.verify_host_v2("192.0.2.1", [80], timeout=0.1) == []
    assert any(n["source"] == "verify_cves_v2" for n in notices.peek())


# ── D17: weak evidence never yields CRITICAL / vulnerable ────────────────
def _fake_get(responses):
    def fake(host, port, path, **kw):
        r = responses.get(path)
        if r is None:
            return None
        status, headers, body = r
        h = v2._Headers()
        for k, v in headers.items():
            h[k] = v
        return status, h, body
    return fake


def test_headers_are_case_insensitive():
    h = v2._Headers()
    h["x-feserver"] = "EXCH01"
    assert "X-FEServer" in h and h.get("X-FESERVER") == "EXCH01"


def test_proxylogon_header_is_detection_only(monkeypatch):
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/owa/auth/Current/themes/resources/logon.css":
            (200, {"x-feserver": "EXCH01"}, b"")}))
    r = v2.check_proxylogon("192.0.2.1", 443)
    assert r["status"] == "potentially_vulnerable"
    assert r["severity"] != "CRITICAL" and r["confidence"] == "unconfirmed"


def test_vcenter_requires_product_evidence(monkeypatch):
    path = "/ui/vropspluginui/rest/services/uploadova"
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/": (200, {}, b"<html>nginx default page</html>"),
        path: (405, {}, b"")}))
    assert v2.check_vcenter("192.0.2.1", 443) is None
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/": (200, {}, b"<title>VMware vSphere</title>"),
        path: (405, {}, b"")}))
    r = v2.check_vcenter("192.0.2.1", 443)
    assert r["status"] == "potentially_vulnerable" and r["severity"] == "MEDIUM"


def test_spring_word_is_not_evidence(monkeypatch):
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/": (200, {}, b"<p>Spring sale! 20% off</p>")}))
    assert v2.check_spring4shell("192.0.2.1", 8080) is None
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/": (500, {}, b"<h1>Whitelabel Error Page</h1>")}))
    r = v2.check_spring4shell("192.0.2.1", 8080)
    assert r["status"] == "potentially_vulnerable" and r["severity"] == "MEDIUM"


def test_confluence_patched_version_not_flagged(monkeypatch):
    page = b'<meta name="ajs-version-number" content="7.18.1">'
    monkeypatch.setattr(v2, "_http_get", _fake_get({"/": (200, {}, page)}))
    assert v2.check_confluence_ognl("192.0.2.1", 8090) is None
    page = b'<meta name="ajs-version-number" content="7.13.6">'
    monkeypatch.setattr(v2, "_http_get", _fake_get({"/": (200, {}, page)}))
    r = v2.check_confluence_ognl("192.0.2.1", 8090)
    assert r["version"] == "7.13.6" and r["confidence"] == "version-matched"
    # A page that merely mentions the word isn't Confluence.
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/": (200, {}, b"We migrated off Confluence last year")}))
    assert v2.check_confluence_ognl("192.0.2.1", 8090) is None


def test_gitlab_word_is_not_evidence(monkeypatch):
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/help": (200, {}, b"see our gitlab mirror")}))
    assert v2.check_gitlab("192.0.2.1", 80) is None
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/help": (200, {"X-GitLab-Meta": "{}"}, b"")}))
    assert v2.check_gitlab("192.0.2.1", 80)["status"] == "potentially_vulnerable"


def test_jenkins_header_case_insensitive(monkeypatch):
    monkeypatch.setattr(v2, "_http_get", _fake_get({
        "/manage": (403, {"x-jenkins": "2.401"}, b"")}))
    assert v2.check_jenkins("192.0.2.1", 8080)["version"] == "2.401"
