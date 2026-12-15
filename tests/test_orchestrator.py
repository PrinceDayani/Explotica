"""Integration tests for scanner.run_scan + CLI wiring (audit B5/B8/C1-C3/
C9/C10/C16/C18/H1).

The real orchestrator runs; only the network primitives (discovery, port
scan, banner grab, reverse DNS) are stubbed, so no packets leave the box.
"""

from __future__ import annotations

import signal
import threading
import time

import pytest

from explotica import scanner
from explotica.cli import (_check_prerequisites, _exit_code, _scan_kwargs,
                           active_checks_for_argv, apply_presets, build_parser)
from explotica.core.models import Host, Port, ScanResult
from explotica.safety_kit import safety, shutdown
from explotica.safety_kit.safety import (ACTIVE_CHECKS, CONFIG_OPTIONS,
                                         INTRUSIVE_CHECKS, PASSIVE_CHECKS,
                                         SafeMode, Scope)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    """Fresh shutdown token, no scope, safe-mode off; stub the network."""
    shutdown.reset()
    safety.set_active_scope(None)
    safety.set_safe_mode(SafeMode.disabled())

    def fake_ports(host, ports, timeout, **kw):
        host.ports = [Port(number=80, state="open", service="http"),
                      Port(number=81, state="closed")]
        return host

    monkeypatch.setattr(scanner, "_enrich", lambda h: h)
    monkeypatch.setattr(scanner, "_scan_host_ports", fake_ports)
    monkeypatch.setattr(scanner, "_grab_host_banners", lambda h, *a, **k: h)
    yield
    shutdown.reset()
    safety.set_active_scope(None)
    safety.set_safe_mode(SafeMode.disabled())


def _hosts(n: int) -> list[Host]:
    return [Host(ip=f"10.0.0.{i}") for i in range(1, n + 1)]


def _discover_stub(monkeypatch, hosts):
    monkeypatch.setattr(scanner, "_discover", lambda *a, **k: list(hosts))


# ── cancellation (B8) ───────────────────────────────────────────────────
def test_shutdown_cancels_queued_hosts_and_later_phases(monkeypatch):
    _discover_stub(monkeypatch, _hosts(40))
    ran = []
    lock = threading.Lock()

    def slow_ports(host, ports, timeout, **kw):
        with lock:
            ran.append(host.ip)
            if len(ran) == 2:
                shutdown.get_token().request("test")
        time.sleep(0.05)
        host.ports = [Port(number=80, state="open")]
        return host

    monkeypatch.setattr(scanner, "_scan_host_ports", slow_ports)
    phases = []
    monkeypatch.setattr(scanner, "vuln_enrich_host", lambda h: phases.append("nvd"))
    r = scanner.run_scan("10.0.0.0/24", ports=[80], host_workers=2, vuln_scan=True)
    assert len(ran) < 10, f"queued hosts kept running after Ctrl+C: {len(ran)}"
    assert phases == [], "post-host phases must be skipped after shutdown"
    shut = [n for n in r.notices if n["source"] == "shutdown"]
    assert shut and "vuln_scan" in shut[0]["message"]
    assert _exit_code(r, True) == 130


def test_scan_session_restores_previous_handler():
    def mine(signum, frame):
        pass
    old = signal.signal(signal.SIGINT, mine)
    try:
        shutdown.get_token().request("stale")
        with shutdown.scan_session() as token:
            assert not token.is_set(), "token must be fresh per scan"
            assert signal.getsignal(signal.SIGINT) is not mine
        assert signal.getsignal(signal.SIGINT) is mine
    finally:
        signal.signal(signal.SIGINT, old)


# ── scope (B1/B2) ───────────────────────────────────────────────────────
def test_out_of_scope_hosts_are_never_probed(monkeypatch):
    _discover_stub(monkeypatch, [Host(ip="10.0.0.5"), Host(ip="8.8.8.8")])
    safety.set_active_scope(Scope.from_target("10.0.0.0/24"))
    r = scanner.run_scan("10.0.0.0/24", ports=[80])
    assert [h.ip for h in r.hosts] == ["10.0.0.5"]
    assert any(n["source"] == "scope" and "8.8.8.8" in n.get("targets", [])
               for n in r.notices)


@pytest.mark.parametrize("bad", ["10.0.0.0/33", "a b!c", "300.0.0.0/8"])
def test_scope_fails_closed(bad):
    with pytest.raises(ValueError):
        Scope.from_target(bad)


@pytest.mark.parametrize("target,inside,outside", [
    ("2001:db8::/64", "2001:db8::5", "8.8.8.8"),
    ("10.0.0.0/24 10.0.1.0/24", "10.0.1.7", "10.0.2.1"),
    ("https://example.com/app", "api.example.com", "evil.com"),
])
def test_scope_parses_real_world_targets(target, inside, outside):
    s = Scope.from_target(target)
    assert s.permits(inside) and not s.permits(outside)


# ── safe-mode (B3) ──────────────────────────────────────────────────────
def test_safe_mode_blocks_intrusive_modules_in_run_scan(monkeypatch):
    _discover_stub(monkeypatch, _hosts(1))
    safety.set_safe_mode(SafeMode.safe_all())
    called = []
    import explotica.specialized.ics as ics
    monkeypatch.setattr(ics, "probe_ics_host", lambda *a, **k: called.append("ics"))
    r = scanner.run_scan("10.0.0.1", ports=[80], ics_check=True, verify_cve_probes=True)
    assert called == []
    sources = {n["message"] for n in r.notices if n["source"] == "safe-mode"}
    assert any("ics" in m for m in sources) and any("verify_cves" in m for m in sources)


def test_safe_mode_cannot_be_undone_by_presets():
    checks = active_checks_for_argv(["10.0.0.1", "--all-the-things", "--safe-mode"])
    assert checks and not any(c.startswith("INTRUSIVE") for c in checks)


def test_every_cli_option_is_classified_exactly_once():
    dests = {a.dest for a in build_parser()._actions}
    tables = [set(PASSIVE_CHECKS), set(ACTIVE_CHECKS), set(INTRUSIVE_CHECKS),
              set(CONFIG_OPTIONS)]
    for d in dests:
        n = sum(d in t for t in tables)
        assert n == 1, (f"--{d.replace('_', '-')} must be in exactly one of "
                        f"PASSIVE/ACTIVE/INTRUSIVE_CHECKS or CONFIG_OPTIONS "
                        f"(found in {n})")


# ── presets (C11/C15) ───────────────────────────────────────────────────
def test_presets_never_override_explicit_values():
    args = build_parser().parse_args(
        ["x", "--full-coverage", "--port-timeout", "3", "--workers", "4", "-p", "top100"])
    apply_presets(args)
    assert (args.port_timeout, args.workers, args.ports) == (3.0, 4, "top100")
    args = build_parser().parse_args(["x", "--turbo"])
    apply_presets(args)
    assert (args.workers, args.port_timeout) == (384, 0.08)


def test_all_the_things_is_a_superset_of_full_coverage():
    full = set(active_checks_for_argv(["x", "--full-coverage"]))
    allt = set(active_checks_for_argv(["x", "--all-the-things"]))
    assert full < allt


def test_full_coverage_defaults_ports_to_top1000():
    args = build_parser().parse_args(["x", "--full-coverage"])
    apply_presets(args)
    assert args.ports == "top1000"


def test_prerequisite_combinations_are_errors():
    p = build_parser()
    assert _check_prerequisites(p.parse_args(["x", "--bloodhound"]))
    assert _check_prerequisites(p.parse_args(["x", "--ssh-key", "k"]))
    assert _check_prerequisites(p.parse_args(["x", "--asrep-roast"]))
    assert _check_prerequisites(p.parse_args(["x"])) is None


def test_consumers_enable_their_producers():
    args = build_parser().parse_args(["x", "--idor-test", "--web-security"])
    apply_presets(args)
    assert args.web_crawl and args.rich_intel


# ── kwargs parity across branches (C1) ──────────────────────────────────
def test_scan_kwargs_cover_every_run_scan_parameter():
    import inspect
    args = build_parser().parse_args(["x"])
    apply_presets(args)
    kw = _scan_kwargs(args, None, None, None, [80])
    params = set(inspect.signature(scanner.run_scan).parameters)
    # Only the orchestration-internal parameters may be absent.
    missing = params - set(kw) - {"target", "discover_timeout", "checkpoint_path",
                                  "existing_hosts", "ports_known", "completed_ips"}
    assert not missing, f"--auto / --from-json would drop: {sorted(missing)}"


# ── re-analysis + resume (C2/C9) ────────────────────────────────────────
def test_reanalysis_runs_modules_without_port_scanning(monkeypatch):
    scanned = []
    monkeypatch.setattr(scanner, "_scan_host_ports",
                        lambda h, *a, **k: scanned.append(h.ip))
    monkeypatch.setattr(scanner, "_discover", lambda *a, **k: pytest.fail("rediscovered"))
    called = []
    import explotica.vulns.prioritize as pr
    monkeypatch.setattr(pr, "score_scan_result", lambda d: called.append(1) or {"ok": 1})
    hosts = [Host(ip="10.0.0.9", ports=[Port(number=443, state="open")])]
    r = scanner.run_scan("10.0.0.0/24", existing_hosts=hosts, ports_known=True,
                         prioritize_scores=True)
    assert scanned == [] and called == [1]
    assert r.extra_findings["prioritization"] == {"ok": 1}


def test_resume_skips_completed_hosts(monkeypatch):
    scanned = []

    def ports(h, *a, **k):
        scanned.append(h.ip)
        h.ports = [Port(number=22, state="open")]
        return h
    monkeypatch.setattr(scanner, "_scan_host_ports", ports)
    hosts = [Host(ip="10.0.0.1", ports=[Port(number=80, state="open")]),
             Host(ip="10.0.0.2")]
    r = scanner.run_scan("10.0.0.0/24", ports=[22], existing_hosts=hosts,
                         completed_ips={"10.0.0.1"})
    assert scanned == ["10.0.0.2"]
    assert r.hosts[0].ports[0].number == 80


def test_checkpoint_is_resumable(monkeypatch, tmp_path):
    _discover_stub(monkeypatch, _hosts(3))
    path = tmp_path / "c.json"
    shutdown.get_token()  # fresh
    r = scanner.run_scan("10.0.0.0/24", ports=[80], checkpoint_path=str(path),
                         checkpoint_every_n=1)
    from explotica.safety_kit.checkpoint import Checkpoint
    data = Checkpoint.load(path)
    assert sorted(data["completed_ips"]) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert ScanResult.from_dict(data).hosts  # loads without KeyError
    assert r.hosts


# ── phase wiring (C3/C10/C18/A6) ────────────────────────────────────────
def test_idor_receives_crawled_urls(monkeypatch):
    seen = {}

    def fake_cluster(ip, ports_tls, discovered_urls=None, **kw):
        seen["urls"] = discovered_urls
        return {}
    import explotica.active.web_cluster as wc
    monkeypatch.setattr(wc, "run_web_cluster", fake_cluster)
    p = Port(number=80, state="open", service="http",
             crawl_info={"pages_crawled": [{"url": "http://10.0.0.1/a?id=5"}],
                         "api_endpoints_found": ["/api/users/7"]})
    scanner.run_scan("10.0.0.1", existing_hosts=[Host(ip="10.0.0.1", ports=[p])],
                     ports_known=True, idor_passive=True)
    assert "http://10.0.0.1/a?id=5" in seen["urls"]
    assert "http://10.0.0.1:80/api/users/7" in seen["urls"]


def test_udp_runs_on_hosts_without_open_tcp(monkeypatch):
    _discover_stub(monkeypatch, _hosts(1))
    monkeypatch.setattr(scanner, "_scan_host_ports",
                        lambda h, *a, **k: setattr(h, "ports", []) or h)
    udp = []
    monkeypatch.setattr(scanner, "_udp_probe_host", lambda h, **k: udp.append(h.ip))
    scanner.run_scan("10.0.0.1", ports=[80], udp_probe=True)
    assert udp == ["10.0.0.1"]


@pytest.mark.parametrize("target,expected", [
    ("example.com", True), ("10.0.0.5", False), ("2001:db8::1", False),
    ("10.0.0.0/24", False), ("localhost", False), ("a.example.co.uk", True),
])
def test_domain_target_detection(target, expected):
    assert scanner._is_domain_target(target) is expected


def test_failed_phase_becomes_error_notice_and_nonzero_exit(monkeypatch):
    _discover_stub(monkeypatch, _hosts(1))
    import explotica.vulns.prioritize as pr

    def boom(d):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(pr, "score_scan_result", boom)
    r = scanner.run_scan("10.0.0.1", ports=[80], prioritize_scores=True)
    assert any(n["level"] == "error" and n["source"] == "prioritize" for n in r.notices)
    assert _exit_code(r, True) == 1


def test_progress_counts_open_ports_only(monkeypatch):
    _discover_stub(monkeypatch, _hosts(1))
    msgs = []
    scanner.run_scan("10.0.0.1", ports=[80, 81], progress=msgs.append)
    assert any("— 1 open port(s)" in m for m in msgs)


# ── secrets off the command line (B11) ──────────────────────────────────
def test_secret_options_read_from_environment(monkeypatch):
    from explotica.cli import resolve_secret_args
    monkeypatch.setenv("X_SSH", "root:pw with space")
    args = build_parser().parse_args(["x", "--ssh-creds", "env:X_SSH"])
    assert resolve_secret_args(args) is None and args.ssh_creds == "root:pw with space"
    args = build_parser().parse_args(["x", "--kube-token", "env:NOPE_UNSET_123"])
    assert "NOPE_UNSET_123" in resolve_secret_args(args)


# ── TLS-proven ports still get analysed (C8) ────────────────────────────
def test_tls_service_on_web_port_is_https():
    from explotica.core.port_classifier import is_http, is_https
    p = Port(number=443, state="open", service="tls")
    assert is_https(p) and not is_http(p)
    assert not is_https(Port(number=993, state="open", service="tls"))


def test_rich_intel_scans_tls_on_non_web_ports(monkeypatch):
    calls = []
    monkeypatch.setattr(scanner, "scan_tls", lambda ip, port, timeout: calls.append(port) or {"ok": 1})
    h = Host(ip="10.0.0.1", ports=[Port(number=993, state="open", service="imaps"),
                                  Port(number=636, state="open", service="ldaps")])
    scanner._rich_intel_host(h)
    assert sorted(calls) == [636, 993] and h.ports[0].tls_info == {"ok": 1}


def test_embedded_second_ctrl_c_raises_instead_of_exiting():
    """Shell scans run in-process: a forced stop must not kill the REPL."""
    import os
    handler_ref = {}
    with shutdown.scan_session(hard_exit=False):
        h = signal.getsignal(signal.SIGINT)
        handler_ref["h"] = h
        shutdown.get_token().request("first")
        with pytest.raises(KeyboardInterrupt):
            h(signal.SIGINT, None)
    assert os.getpid()  # still alive
