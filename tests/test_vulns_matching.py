"""Banner→product matching, CVE merging, prioritisation, KEV/EPSS failure
handling and searchsploit query terms (audit D5, D7-merge, D18, D22, D23).
Everything network-facing is monkeypatched."""

from __future__ import annotations

import pytest

from explotica.core import notices
from explotica.core.models import CVE, Port
from explotica.vulns import epss_kev, prioritize, searchsploit_wrap, vulnscan
from explotica.vulns.nvd import CVELookupResult


@pytest.fixture(autouse=True)
def _clean_notices():
    notices.reset()
    yield
    notices.reset()


# ── D5: MariaDB vs MySQL ─────────────────────────────────────────────────
@pytest.mark.parametrize("banner,expected", [
    ("5.5.5-10.6.12-MariaDB-log", ("mariadb", "mariadb", "10.6.12")),
    ("MariaDB 10.6.12", ("mariadb", "mariadb", "10.6.12")),
    ("MariaDB 10.6.12 (5.5.5-10.6.12-MariaDB-log)",
     ("mariadb", "mariadb", "10.6.12")),
    ("10.11.2-MariaDB-1:10.11.2+maria~ubu2204", ("mariadb", "mariadb", "10.11.2")),
    ("MySQL/MariaDB v5.5.5-10.6.12-MariaDB-log", ("mariadb", "mariadb", "10.6.12")),
    ("MySQL 8.0.33", ("oracle", "mysql", "8.0.33")),
    ("MySQL 5.7.42-log", ("oracle", "mysql", "5.7.42")),
    ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", ("openbsd", "openssh", "8.2p1")),
])
def test_parse_banner_products(banner, expected):
    assert vulnscan.parse_banner(banner) == expected


def test_mysql_pattern_never_matches_mariadb():
    for b in ("5.5.5-10.6.12-MariaDB", "MySQL protocol, MariaDB 10.5.1"):
        r = vulnscan.parse_banner(b)
        assert r is not None and r[1] == "mariadb"


# ── vulnscan merges instead of overwriting ───────────────────────────────
def test_enrich_port_merges_and_keeps_existing(monkeypatch):
    existing = CVE(id="CVE-2020-15778", severity="UNKNOWN", source="nmap",
                   epss_score=0.42, epss_percentile=0.9, in_kev=True)
    p = Port(22, banner="SSH-2.0-OpenSSH_8.2p1", cves=[existing])
    nvd_result = CVELookupResult([
        CVE(id="CVE-2020-15778", severity="HIGH", cvss=7.8, source="NVD"),
        CVE(id="CVE-2021-41617", severity="HIGH", cvss=7.0, source="NVD"),
    ])
    monkeypatch.setattr(vulnscan, "lookup_cves", lambda v, pr, ver: nvd_result)
    vulnscan.enrich_port("10.0.0.1", p)
    ids = [c.id for c in p.cves]
    assert sorted(ids) == ["CVE-2020-15778", "CVE-2021-41617"]
    kept = next(c for c in p.cves if c.id == "CVE-2020-15778")
    assert kept is existing
    assert kept.in_kev and kept.epss_score == 0.42      # EPSS/KEV preserved
    assert kept.cvss == 7.8 and kept.severity == "HIGH"  # gaps filled
    new = next(c for c in p.cves if c.id == "CVE-2021-41617")
    assert new is not nvd_result[1]                     # copied, not shared


def test_enrich_port_failed_lookup_keeps_cves(monkeypatch):
    p = Port(22, banner="SSH-2.0-OpenSSH_8.2p1",
             cves=[CVE(id="CVE-2020-15778", source="nmap")])
    monkeypatch.setattr(vulnscan, "lookup_cves", lambda *a: CVELookupResult(
        [], ok=False, error="HTTP 403 (rate-limited) after 4 attempts"))
    vulnscan.enrich_port("10.0.0.1", p)
    assert [c.id for c in p.cves] == ["CVE-2020-15778"]


def test_enrich_port_uses_probe_product_when_banner_unparsed(monkeypatch):
    calls = []
    monkeypatch.setattr(vulnscan, "lookup_cves",
                        lambda v, pr, ver: calls.append((v, pr, ver)) or
                        CVELookupResult())
    p = Port(3306, banner="unmask: binary handshake", product_vendor="mariadb",
             product_name="mariadb", product_version="10.6.12")
    vulnscan.enrich_port("10.0.0.1", p)
    assert calls == [("mariadb", "mariadb", "10.6.12")]


# ── D18: prioritisation ──────────────────────────────────────────────────
def test_missing_epss_does_not_sink_critical_cvss():
    r = prioritize.score_cve(cvss=10.0, epss=None)
    assert r["bucket"] == "CRITICAL"
    assert "EPSS" in r["missing_signals"]
    assert prioritize.score_cve(cvss=7.5)["bucket"] == "HIGH"


def test_known_low_epss_still_lowers_priority():
    assert prioritize.score_cve(cvss=9.8, epss=0.01)["score"] < \
        prioritize.score_cve(cvss=9.8)["score"]


def test_no_signals_scores_zero():
    r = prioritize.score_cve()
    assert r["score"] == 0 and r["bucket"] == "INFO"


def test_exploit_boosts_only_linked_cve():
    port = {"number": 80, "service": "http",
            "cves": [{"id": "CVE-2021-41773", "cvss": 7.5},
                     {"id": "CVE-2019-0211", "cvss": 7.5}],
            "exploits": [{"title": "Apache 2.4.49 - Path Traversal",
                          "cves": ["CVE-2021-41773"]},
                         {"title": "Apache - some unrelated PoC"}]}
    by = {s["cve_id"]: s for s in prioritize.score_port(port)}
    assert "ExploitAvail" in by["CVE-2021-41773"]["signals"]
    assert "ExploitAvail" not in by["CVE-2019-0211"]["signals"]
    assert by["CVE-2021-41773"]["score"] > by["CVE-2019-0211"]["score"]
    assert by["CVE-2019-0211"]["unlinked_exploits"] == 1


# ── D23: KEV / EPSS failures ─────────────────────────────────────────────
@pytest.fixture
def kev_env(monkeypatch, tmp_path):
    monkeypatch.setattr(epss_kev, "_kev_set", None)
    monkeypatch.setattr(epss_kev, "KEV_CACHE", tmp_path / "kev.json")
    monkeypatch.setattr(epss_kev, "EPSS_CACHE", tmp_path)
    return tmp_path


def test_kev_download_failure_is_unknown_and_retried(monkeypatch, kev_env):
    calls = []
    monkeypatch.setattr(epss_kev, "_fetch_url",
                        lambda url, timeout=30.0: calls.append(url) or None)
    assert epss_kev.load_kev_catalog() is None
    assert epss_kev.load_kev_catalog() is None
    assert len(calls) == 2                               # failure not memoised
    got = [n for n in notices.peek() if n["source"] == "epss_kev"]
    assert got and got[0]["level"] == "error"
    # A later success is used.
    payload = b'{"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}'
    monkeypatch.setattr(epss_kev, "_fetch_url", lambda url, timeout=30.0: payload)
    assert epss_kev.load_kev_catalog() == {"CVE-2021-44228"}


def test_kev_stale_cache_used_on_failure(monkeypatch, kev_env):
    import os
    import time
    epss_kev.KEV_CACHE.write_bytes(
        b'{"vulnerabilities": [{"cveID": "CVE-2017-0144"}]}')
    old = time.time() - 3 * 86400
    os.utime(epss_kev.KEV_CACHE, (old, old))
    monkeypatch.setattr(epss_kev, "_fetch_url", lambda url, timeout=30.0: None)
    assert epss_kev.load_kev_catalog() == {"CVE-2017-0144"}
    assert any(n["level"] == "warning" for n in notices.peek())


def test_epss_failure_leaves_scores_unknown(monkeypatch, kev_env):
    monkeypatch.setattr(epss_kev, "_fetch_url", lambda url, timeout=30.0: None)
    cves = [CVE(id="CVE-2021-44228", cvss=10.0)]
    epss_kev.enrich_cves_with_epss_kev(cves)
    assert cves[0].epss_score is None and cves[0].in_kev is False
    msgs = " ".join(n["message"] for n in notices.peek())
    assert "EPSS" in msgs and "KEV" in msgs


# ── D22: searchsploit query terms ────────────────────────────────────────
@pytest.mark.parametrize("product,version,query", [
    ("openssh", "8.2p1", "OpenSSH 8.2"),
    ("http_server", "2.4.49", "Apache 2.4.49"),
    ("apache httpd", "2.4.41 Ubuntu", "Apache 2.4.41"),
    ("internet_information_services", "10.0", "IIS 10.0"),
    ("filezilla_server", None, "FileZilla Server"),
])
def test_searchsploit_terms(product, version, query):
    assert searchsploit_wrap.search_terms(product, version) == query
