"""Monitoring daemon diff/alert correctness (audit G1-G6)."""

from __future__ import annotations

import argparse
import json

import pytest

from explotica.runtime import daemon as d


def _scan(ports=None, cves=None, notices=None, **extra):
    """ports: {(ip, port, state)}; cves: {(ip, port, cve)}."""
    hosts: dict[str, dict] = {}
    for ip, port, state in ports or []:
        h = hosts.setdefault(ip, {"ip": ip, "ports": []})
        h["ports"].append({"number": port, "protocol": "tcp", "state": state,
                           "service": "svc", "cves": []})
    for ip, port, cve in cves or []:
        h = hosts.setdefault(ip, {"ip": ip, "ports": []})
        p = next((p for p in h["ports"] if p["number"] == port), None)
        if p is None:
            p = {"number": port, "protocol": "tcp", "state": "open", "cves": []}
            h["ports"].append(p)
        p["cves"].append({"id": cve, "severity": "HIGH", "cvss": 8.0})
    return {"target": "t", "started_at": "s", "finished_at": "f",
            "hosts": list(hosts.values()), "notices": notices or [], **extra}


@pytest.fixture
def db(tmp_path):
    c = d._conn(tmp_path / "m.db")
    yield c
    c.close()


def _diff(db, *scans):
    sid = None
    for s in scans:
        sid = d._persist_scan(db, s, "x.json")
    return d._diff_scans(db, "t", sid)


def test_first_scan_is_a_baseline_not_no_change(db):
    diff = _diff(db, _scan([("10.0.0.1", 22, "open")]))
    assert diff["first_scan"]
    assert "baseline" in d.format_diff_text("t", diff)


def test_closed_to_open_is_a_new_port_and_closed_ports_never_alert(db):
    diff = _diff(db, _scan([("10.0.0.1", 443, "closed")]),
                 _scan([("10.0.0.1", 443, "open"), ("10.0.0.1", 81, "closed")]))
    assert [(p["host_ip"], p["port"]) for p in diff["new_ports"]] == [("10.0.0.1", 443)]


def test_open_to_closed_is_gone(db):
    diff = _diff(db, _scan([("10.0.0.1", 22, "open")]),
                 _scan([("10.0.0.1", 22, "closed")]))
    assert [p["port"] for p in diff["gone_ports"]] == [22]


def test_same_cve_on_a_new_host_is_new(db):
    a = _scan(cves=[("10.0.0.1", 80, "CVE-2021-44228")])
    b = _scan(cves=[("10.0.0.1", 80, "CVE-2021-44228"), ("10.0.0.2", 80, "CVE-2021-44228")])
    diff = _diff(db, a, b)
    assert [(c["host_ip"], c["cve_id"]) for c in diff["new_cves"]] == \
        [("10.0.0.2", "CVE-2021-44228")]


def test_resolved_cves_are_tracked(db):
    diff = _diff(db, _scan(cves=[("10.0.0.1", 80, "CVE-1")]),
                 _scan([("10.0.0.1", 80, "open")]))
    assert [c["cve_id"] for c in diff["resolved_cves"]] == ["CVE-1"]


def test_degraded_scan_reports_no_removals(db):
    err = [{"level": "error", "source": "vuln_scan", "message": "NVD 429"}]
    diff = _diff(db, _scan(cves=[("10.0.0.1", 80, "CVE-1")]),
                 _scan([("10.0.0.1", 80, "open")], notices=err))
    assert diff["degraded"] and diff["resolved_cves"] == [] and diff["gone_ports"] == []


@pytest.mark.parametrize("scan,rc,bad", [
    ({"in_progress": True, "hosts": []}, 0, True),
    ({"hosts": [], "notices": [{"source": "shutdown", "level": "error"}]}, 130, True),
    ({"hosts": []}, 2, True),
    ({"hosts": []}, 0, False),
    ({"hosts": [], "notices": [{"level": "error", "source": "nvd"}]}, 1, False),
])
def test_partial_or_crashed_scans_are_rejected(scan, rc, bad):
    assert bool(d.scan_problem(scan, rc)) is bad


def test_failed_alert_is_retried_until_delivered(db, monkeypatch):
    calls = []

    def flaky(url, payload):
        calls.append(url)
        if len(calls) == 1:
            raise OSError("down")
        return True
    monkeypatch.setattr(d, "_post_json", flaky)
    d.queue_alert(db, "webhook", {"x": 1})
    assert d.deliver_pending(db, None, "https://hooks.example/secret") == 1
    assert d.deliver_pending(db, None, "https://hooks.example/secret") == 0
    assert len(calls) == 2


@pytest.mark.parametrize("text,secs", [("3600", 3600), ("90s", 90), ("30m", 1800),
                                       ("6h", 21600), ("1d", 86400)])
def test_interval_accepts_suffixes(text, secs):
    assert d.parse_interval(text) == secs


@pytest.mark.parametrize("bad", ["6x", "", "10"])
def test_interval_rejects_garbage_and_tiny(bad):
    with pytest.raises(argparse.ArgumentTypeError):
        d.parse_interval(bad)


def test_scan_args_respect_quotes():
    assert d.split_scan_args('--ad-creds "CORP\\svc acct:pw x" -p 22') == \
        ["--ad-creds", "CORP\\svc acct:pw x", "-p", "22"]


def test_secrets_are_redacted_from_logged_commands():
    red = d.redact_args(["t", "--ssh-creds", "root:hunter2", "--kube-token=abc", "-p", "22"])
    assert "hunter2" not in " ".join(red) and "abc" not in " ".join(red)
    assert red[-2:] == ["-p", "22"]


def test_ipv6_target_makes_a_valid_filename():
    assert ":" not in d.safe_filename("2001:db8::1") and d.safe_filename("a/b") == "a_b"


def test_webhook_url_is_not_logged():
    assert "secret" not in d._redact_url("https://hooks.slack.com/services/secret")


def test_active_scan_args_need_authorization(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda *a: "no")
    assert d.main(["--target", "10.0.0.1", "--scan-args=--web-fuzz"]) == 1


def test_failure_streak_alerts_on_first_and_every_nth(monkeypatch, tmp_path):
    md = d.MonitorDaemon("t", 60, [], tmp_path, tmp_path / "m.db")
    emitted = []
    monkeypatch.setattr(md, "_emit", lambda payload, text: emitted.append(payload))
    for _ in range(d.FAILURE_REALERT_EVERY):
        md._on_failure("boom")
    assert [e["consecutive_failures"] for e in emitted] == [1, d.FAILURE_REALERT_EVERY]


def test_cycle_ingests_good_scan_and_skips_bad(monkeypatch, tmp_path):
    md = d.MonitorDaemon("t", 60, [], tmp_path, tmp_path / "m.db")
    monkeypatch.setattr(d, "run_one_scan",
                        lambda *a, **k: (None, "x.json", "scan was interrupted"))
    failures = []
    monkeypatch.setattr(md, "_on_failure", failures.append)
    md._cycle()
    assert failures == ["scan was interrupted"]
    monkeypatch.setattr(d, "run_one_scan",
                        lambda *a, **k: (_scan([("10.0.0.1", 22, "open")]), "x.json", None))
    printed = []
    monkeypatch.setattr(md, "_emit", lambda p, t: printed.append(t))
    md._cycle()
    assert printed and "baseline" in printed[0]
    assert json.loads(json.dumps(printed))  # serializable
