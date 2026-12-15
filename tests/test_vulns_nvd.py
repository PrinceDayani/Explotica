"""NVD client: failures must never look like "no CVEs" (audit D7 / A6 / D6 / D23).

All HTTP is faked by monkeypatching nvd._get_conn — nothing leaves the host.
"""

from __future__ import annotations

import json

import pytest

from explotica.core import notices
from explotica.vulns import nvd


class _Resp:
    def __init__(self, status: int, body: bytes = b"", headers=None):
        self.status = status
        self._body = body
        self._headers = headers or {}

    def read(self) -> bytes:
        return self._body

    def getheader(self, name, default=None):
        return self._headers.get(name, default)


class _FakeConn:
    """Replays a scripted list of responses; records requested paths."""

    def __init__(self, script):
        self.script = list(script)
        self.paths: list[str] = []

    def request(self, method, path, headers=None):
        self.paths.append(path)

    def getresponse(self):
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        pass


def _vuln(cve_id: str, score: float = 7.5, key: str = "cvssMetricV31",
          sev: str = "HIGH") -> dict:
    return {"cve": {"id": cve_id,
                    "descriptions": [{"lang": "en", "value": "desc"}],
                    "metrics": {key: [{"type": "Primary",
                                       "source": "nvd@nist.gov",
                                       "cvssData": {"baseScore": score,
                                                    "baseSeverity": sev}}]}}}


def _page(vulns, total, start=0) -> _Resp:
    return _Resp(200, json.dumps({"totalResults": total, "startIndex": start,
                                  "resultsPerPage": len(vulns),
                                  "vulnerabilities": vulns}).encode())


@pytest.fixture
def fake_nvd(monkeypatch, tmp_path):
    notices.reset()
    nvd._inflight.clear()
    monkeypatch.setattr(nvd, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(nvd, "_acquire_quota_slot", lambda: None)
    monkeypatch.setattr(nvd, "_release_quota_slot", lambda: None)
    monkeypatch.setattr(nvd, "_retry_delay", lambda *a, **k: 0.0)
    state = {"conn": None}

    def install(script):
        state["conn"] = _FakeConn(script)
        monkeypatch.setattr(nvd, "_get_conn", lambda: state["conn"])
        return state["conn"]

    yield install
    nvd._inflight.clear()
    notices.reset()


def test_rate_limit_failure_is_marked_noticed_and_not_cached(fake_nvd, tmp_path):
    conn = fake_nvd([_Resp(403)] * nvd._MAX_ATTEMPTS)
    res = nvd.lookup_cves("openbsd", "openssh", "8.2p1")
    assert res == [] and res.ok is False
    assert "403" in (res.error or "")
    assert len(conn.paths) == nvd._MAX_ATTEMPTS          # 403 was retried
    got = [n for n in notices.peek() if n["source"] == "nvd"]
    assert got and got[0]["level"] == "error"
    assert "NOT a 'no CVEs' result" in got[0]["message"]
    # Not cached in-process or on disk: the next call queries NVD again.
    assert not list(tmp_path.glob("*.json"))
    conn2 = fake_nvd([_page([_vuln("CVE-2020-15778")], 1)])
    res2 = nvd.lookup_cves("openbsd", "openssh", "8.2p1")
    assert res2.ok and [c.id for c in res2] == ["CVE-2020-15778"]
    assert len(conn2.paths) == 1


def test_429_then_success(fake_nvd):
    fake_nvd([_Resp(429, headers={"Retry-After": "1"}),
              _page([_vuln("CVE-2021-1")], 1)])
    res = nvd.lookup_cves("nginx", "nginx", "1.18.0")
    assert res.ok and [c.id for c in res] == ["CVE-2021-1"]
    assert not notices.peek()


def test_network_errors_are_failures(fake_nvd):
    fake_nvd([OSError("connection reset")] * nvd._MAX_ATTEMPTS)
    res = nvd.lookup_cves("nginx", "nginx", "1.18.0")
    assert res.ok is False and res == []
    assert any(n["source"] == "nvd" for n in notices.peek())


def test_pagination_follows_start_index(fake_nvd, tmp_path):
    conn = fake_nvd([_page([_vuln("CVE-2020-0001"), _vuln("CVE-2020-0002")], 3),
                     _page([_vuln("CVE-2020-0003")], 3, start=2)])
    res = nvd.lookup_cves("apache", "http_server", "2.4.49")
    assert res.ok
    assert {c.id for c in res} == {"CVE-2020-0001", "CVE-2020-0002",
                                   "CVE-2020-0003"}
    assert "startIndex=2" in conn.paths[1]
    assert list(tmp_path.glob("*.json"))          # complete → cached


def test_partial_pagination_is_failure_and_not_cached(fake_nvd, tmp_path):
    fake_nvd([_page([_vuln("CVE-2020-0001")], 2)]
             + [_Resp(503)] * nvd._MAX_ATTEMPTS)
    res = nvd.lookup_cves("apache", "http_server", "2.4.49")
    assert res.ok is False
    assert [c.id for c in res] == ["CVE-2020-0001"]   # partial data kept
    assert not list(tmp_path.glob("*.json"))
    assert any(n["source"] == "nvd" for n in notices.peek())


def test_success_with_zero_results_is_ok(fake_nvd):
    fake_nvd([_page([], 0)])
    res = nvd.lookup_cves("vsftpd_project", "vsftpd", "3.0.5")
    assert res == [] and res.ok is True
    assert not notices.peek()


def test_openssh_cpe_splits_update():
    assert nvd.split_version_update("openbsd", "openssh", "8.2p1") == ("8.2", "p1")
    cpe = nvd._build_cpe("openbsd", "openssh", *nvd.split_version_update(
        "openbsd", "openssh", "8.2p1"))
    assert cpe == "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"
    assert nvd.split_version_update("proftpd", "proftpd", "1.3.5b") == ("1.3.5", "b")
    # OpenSSL keeps the letter in the version field.
    assert nvd.split_version_update("openssl", "openssl", "1.0.1f") == ("1.0.1f", "*")


def test_lookup_uses_split_cpe(fake_nvd):
    conn = fake_nvd([_page([], 0)])
    nvd.lookup_cves("openbsd", "openssh", "8.2p1")
    assert "openssh%3A8.2%3Ap1" in conn.paths[0]


def test_cvss_v4_only_and_primary_preference():
    data = {"vulnerabilities": [
        _vuln("CVE-2024-0001", 9.3, key="cvssMetricV40", sev="CRITICAL"),
        {"cve": {"id": "CVE-2024-0002", "metrics": {"cvssMetricV31": [
            {"type": "Secondary", "source": "cna@example",
             "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            {"type": "Primary", "source": "nvd@nist.gov",
             "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}},
        {"cve": {"id": "CVE-2024-0003", "metrics": {"cvssMetricV2": [
            {"type": "Primary", "baseSeverity": "MEDIUM",
             "cvssData": {"baseScore": 5.0}}]}}},
    ]}
    by_id = {c.id: c for c in nvd._parse_vulns(data)}
    assert by_id["CVE-2024-0001"].severity == "CRITICAL"
    assert by_id["CVE-2024-0001"].cvss == 9.3
    assert by_id["CVE-2024-0002"].cvss == 7.5          # NVD primary, not CNA
    assert by_id["CVE-2024-0002"].severity == "HIGH"
    assert by_id["CVE-2024-0003"].severity == "MEDIUM"


def test_incomplete_legacy_cache_is_refetched(fake_nvd, tmp_path):
    cpe = nvd._build_cpe("nginx", "nginx", "1.18.0")
    nvd._write_cache(cpe, {"totalResults": 2,
                           "vulnerabilities": [_vuln("CVE-2021-0001")]})
    conn = fake_nvd([_page([_vuln("CVE-2021-0001"), _vuln("CVE-2021-0002")], 2)])
    res = nvd.lookup_cves("nginx", "nginx", "1.18.0")
    assert len(conn.paths) == 1 and len(res) == 2 and res.ok
