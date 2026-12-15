"""TUI logic that doesn't need Textual: worker pool, argv building, secret
handling, scan load/merge, text sanitizing, action-config validation.

The worker-pool tests run a fake child (tests/test_tui_fakes.py) — never a
real scan.
"""

from __future__ import annotations

import json
import time

import pytest

from explotica.ui import tui, tui_config
from explotica.ui.tui import ScanProcess, WorkerPool

from .test_tui_fakes import make_spawner, sample_scan, write_fake_child


# ── sanitizing / markup safety ───────────────────────────────────────────
def test_sanitize_strips_control_sequences_but_keeps_brackets():
    s = tui.sanitize("Server: [Apache]\x1b[31mred\x07‮", single_line=True)
    assert "[Apache]" in s
    assert "\x1b" not in s and "\x07" not in s and "‮" not in s


def test_detail_text_keeps_bracketed_banner_and_hides_closed_ports():
    host = sample_scan()["hosts"][1]
    text = tui.host_detail_text(host).plain
    assert "Server: [Apache]" in text
    assert "evil[/]host[b]x" in text
    assert "53/udp" in text and "80/tcp" in text
    assert "53/tcp" not in text            # closed
    assert "CVE-0000-0001" not in text     # on a filtered port
    assert "2 closed/filtered not shown" in text


def test_counts_use_open_ports_and_keep_tcp_udp_distinct():
    host = sample_scan()["hosts"][1]
    assert {tui.port_label(p) for p in tui.open_ports(host)} == {"80/tcp",
                                                                 "53/udp"}
    assert tui.severity_of_host(host) == "critical"
    c = tui.scan_counts(sample_scan())
    assert c["open_ports"] == 3 and c["critical"] == 1 and c["high"] == 0


def test_host_filter_is_shared_by_table_and_select_all():
    h = sample_scan()["hosts"][1]
    assert tui.host_matches(h, "cve-2021")
    assert tui.host_matches(h, "EVIL")
    assert not tui.host_matches(h, "cve-0000")   # filtered port: not shown


# ── secrets ──────────────────────────────────────────────────────────────
def test_redact_argv_masks_every_secret_form():
    argv = ["10.0.0.1", "--ssh-creds", "root:hunter22", "--kube-token=abc.def",
            "--db-creds", "mysql:u:pw1,pg:a:pw2", "--snmp-community", "s3cret",
            "--web-login-creds", "bob:pw9"]
    shown = " ".join(tui.redact_argv(argv))
    for secret in ("hunter22", "abc.def", "pw1", "pw2", "s3cret", "pw9"):
        assert secret not in shown
    assert "root:***" in shown and "mysql:u:***" in shown


def test_externalize_moves_secrets_to_env():
    argv, env = tui.externalize_secrets(
        ["10.0.0.1", "--ssh-creds", "root:hunter22", "--ad-creds=a:b:c",
         "--winrm-creds", "env:ALREADY"])
    joined = " ".join(argv)
    assert "hunter22" not in joined and "a:b:c" not in joined
    assert "--ssh-creds env:EXPLOTICA_SECRET_SSH_CREDS" in joined
    assert "--winrm-creds env:ALREADY" in joined
    assert env == {"EXPLOTICA_SECRET_SSH_CREDS": "root:hunter22",
                   "EXPLOTICA_SECRET_AD_CREDS": "a:b:c"}
    # env refs are shown as-is (they are not secrets)
    assert "env:EXPLOTICA_SECRET_SSH_CREDS" in tui.display_command(argv)


def test_job_details_scrub_secrets_from_output():
    p = ScanProcess.new("10.0.0.1", "ssh", ["10.0.0.1", "--ssh-creds",
                                             "root:hunter22"])
    p.externalize_secrets()
    p.stderr_full = "auth failed for root:hunter22 (password hunter22)"
    p.error = "login hunter22 rejected"
    text = tui.job_details_text(p).plain
    assert "hunter22" not in text
    assert "env:EXPLOTICA_SECRET_SSH_CREDS" in text


# ── scan load / merge ────────────────────────────────────────────────────
def test_load_scan_file_errors_are_readable(tmp_path):
    with pytest.raises(tui.ScanLoadError, match="not found"):
        tui.load_scan_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text('{"hosts": [', encoding="utf-8")
    with pytest.raises(tui.ScanLoadError, match="not valid JSON"):
        tui.load_scan_file(bad)
    other = tmp_path / "other.json"
    other.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(tui.ScanLoadError, match="not an Explotica scan"):
        tui.load_scan_file(other)
    noip = tmp_path / "noip.json"
    noip.write_text('{"hosts": [{"ports": []}]}', encoding="utf-8")
    with pytest.raises(tui.ScanLoadError, match="no 'ip'"):
        tui.load_scan_file(noip)


def test_normalize_dedupes_hosts_and_fills_defaults():
    data = tui.normalize_scan({"hosts": [{"ip": "1.1.1.1"}, {"ip": "1.1.1.1"},
                                         {"ip": 7}], "notices": "x"})
    assert [h["ip"] for h in data["hosts"]] == ["1.1.1.1", "7"]
    assert data["target"] == "?" and data["notices"] == []


def test_merge_keeps_extra_findings_and_notices():
    cur = tui.normalize_scan(sample_scan())
    new = {"hosts": [{"ip": "10.0.0.5", "ports": [
               {"number": 8443, "protocol": "tcp", "state": "open"}]}],
           "extra_findings": {"verify": [{"cve": "X"}]},
           "notices": [{"level": "warning", "source": "verify",
                        "message": "probe crashed", "count": 1}],
           "osint_info": {"asn": 1}}
    summary = tui.merge_scan(cur, new)
    assert summary["hosts_updated"] == 1 and summary["findings"] == ["verify"]
    host = next(h for h in cur["hosts"] if h["ip"] == "10.0.0.5")
    # narrower rescan doesn't erase ports it didn't look at
    assert {tui.port_label(p) for p in host["ports"]} >= {"80/tcp", "8443/tcp",
                                                          "53/udp"}
    assert "compliance" in cur["extra_findings"]
    assert "verify" in cur["extra_findings"]
    assert any(n["source"] == "verify" for n in cur["notices"])
    assert cur["osint_info"] == {"asn": 1}


def test_three_way_merge_never_overwrites_newer_data_with_stale_snapshot():
    cur = tui.normalize_scan(sample_scan())
    base = json.loads(json.dumps(cur))          # what job A was given
    # meanwhile job B updated the IPv6 host
    tui.merge_scan(cur, {"hosts": [{"ip": "fe80::1", "hostname": "newer"}]})
    # job A returns the IPv6 host unchanged + a new finding
    a_out = json.loads(json.dumps(base))
    a_out["extra_findings"]["prioritized"] = [1]
    tui.merge_scan(cur, a_out, base=base)
    v6 = next(h for h in cur["hosts"] if h["ip"] == "fe80::1")
    assert v6["hostname"] == "newer"
    assert cur["extra_findings"]["prioritized"] == [1]


def test_write_json_atomic_roundtrip(tmp_path):
    p = tui.write_json_atomic(tmp_path / "sub" / "x.json", {"hosts": []})
    assert json.loads(p.read_text(encoding="utf-8")) == {"hosts": []}
    assert [f.name for f in p.parent.iterdir()] == ["x.json"]


# ── Setup screen builder / validator ─────────────────────────────────────
def _form(**kw):
    form = {"target_type": "rb-cidr", "target": "10.0.0.0/24",
            "ports": "rb-top100", "custom_ports": "", "speed": "rb-normal",
            "profile": "rb-discover", "checked": set(), "values": {}}
    form.update(kw)
    return form


def test_setup_rejects_empty_and_invalid_targets_and_ports():
    assert any("empty" in e for e in tui.validate_setup(_form(target="")))
    assert any("Target" in e for e in tui.validate_setup(_form(target="10.0.0.0/33")))
    assert any("Target" in e for e in tui.validate_setup(_form(target="-x")))
    errs = tui.validate_setup(_form(ports="rb-custom", custom_ports="80,,443"))
    assert any("Custom ports" in e for e in errs)
    assert tui.validate_setup(_form(target_type="rb-auto", target="")) == []
    assert tui.validate_setup(_form(target="fe80::/64")) == []


def test_setup_flags_dependencies_are_validated():
    errs = tui.validate_setup(_form(profile="rb-custom-profile",
                                    checked={"cb-bloodhound"}))
    assert any("AD domain" in e for e in errs)
    errs = tui.validate_setup(_form(values={"ssh-creds": "rootonly"}))
    assert any("SSH" in e for e in errs)
    errs = tui.validate_setup(_form(values={"web-login": "http://x/login"}))
    assert any("web-appscan" in e for e in errs)


def test_setup_argv_honours_outputs_and_safe_mode():
    argv = tui.build_setup_argv(
        _form(checked={"cb-safe-mode", "cb-no-ping"},
              values={"compliance": "cis, pci"}),
        json_out="scans/a.json", html_out="scans/a.html")
    assert argv[0] == "10.0.0.0/24"
    assert argv[argv.index("--json") + 1] == "scans/a.json"
    assert argv[argv.index("--report-html") + 1] == "scans/a.html"
    assert "--safe-mode" in argv and "--no-ping" in argv
    assert argv[argv.index("--compliance") + 1] == "cis,pci"
    from explotica.cli import build_parser
    build_parser().parse_args(argv)


def test_check_child_argv_refuses_interactive_and_targetless():
    with pytest.raises(ValueError, match="no target"):
        tui.check_child_argv(["--ports", "top100"])
    with pytest.raises(ValueError, match="terminal"):
        tui.check_child_argv(["10.0.0.1", "--shell"])
    with pytest.raises(ValueError):
        tui.check_child_argv(["10.0.0.1", "--no-such-flag"])
    with pytest.raises(ValueError):
        tui.check_child_argv(["--help"])
    assert tui.check_child_argv(["10.0.0.1", "--ports", "top100"]) == []
    checks = tui.check_child_argv(["10.0.0.1", "--check-default-creds"])
    assert any("LOCKOUT" in c for c in checks)


# ── tui_config normalization (E21: string flags) ─────────────────────────
def test_string_flags_are_split_not_exploded():
    act, err = tui_config.normalize_action(
        {"key": "z", "label": "Z", "flags": "--ports top100 --vuln-scan"})
    assert err is None and act["flags"] == ["--ports", "top100", "--vuln-scan"]
    assert tui_config.normalize_action({"key": "zz", "flags": []})[1]
    assert tui_config.normalize_action({"key": "q", "flags": 5})[1]
    assert tui_config.normalize_action({"key": "x", "flags": None})[0]["flags"] is None


def test_load_actions_checked_reports_bad_entries(tmp_path, monkeypatch):
    cfg = tmp_path / "actions.json"
    cfg.write_text(json.dumps({"host_actions": [
        {"key": "a", "flags": ["--ports", "top100"]},
        {"key": "a", "flags": ["--deep"]},
        {"key": "", "flags": ["--deep"]},
        {"key": "s", "flags": "--ports top100 --vuln-scan"},
    ]}), encoding="utf-8")
    monkeypatch.setenv("EXPLOTICA_TUI_CONFIG", str(cfg))
    actions, warnings = tui_config.load_actions_checked()
    assert [a["key"] for a in actions] == ["a", "s"]
    assert len(warnings) == 2


def test_default_presets_parse_with_the_real_cli():
    for raw in tui_config.DEFAULT_HOST_ACTIONS:
        act, err = tui_config.normalize_action(raw)
        assert err is None, err
        if act["flags"] is None:
            continue
        flags = ["corp.local" if f.startswith("{prompt:") else f
                 for f in act["flags"] if f != "--from-json-merge"]
        base = (["--from-json", "x.json"] if "--from-json-merge" in act["flags"]
                else ["10.0.0.1"])
        tui.check_child_argv(base + flags)


# ── worker pool (fake child) ─────────────────────────────────────────────
def _wait(pred, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def spawner(tmp_path):
    return make_spawner(write_fake_child(tmp_path))


def _pool(spawner, **kw):
    done: list = []
    pool = WorkerPool(on_complete=lambda p, d: done.append((p, d)),
                      spawner=spawner, stop_grace_s=1.0, **kw)
    return pool, done


def test_pool_success_reads_json_and_deletes_temp_files(spawner, tmp_path):
    pool, done = _pool(spawner)
    out = tmp_path / "out.json"
    p = pool.start("10.0.0.9", "test", ["10.0.0.9", "--json", str(out)],
                   json_out=str(out), temp_files=[str(out)])
    assert _wait(lambda: done)
    proc, data = done[0]
    assert proc is p and p.status == "done" and p.exit_code == 0
    assert data["hosts"][0]["ip"] == "10.0.0.9"
    assert not out.exists()


def test_pool_nonzero_exit_is_a_failure_never_success(spawner, tmp_path):
    pool, done = _pool(spawner)
    out = tmp_path / "out.json"
    pool.start("fail.example", "test", ["fail.example", "--json", str(out)],
               json_out=str(out))
    assert _wait(lambda: done)
    proc, data = done[0]
    assert proc.status == "failed" and data is None
    assert proc.exit_code == 2 and "boom" in proc.error


def test_pool_exit_1_with_results_is_incomplete_not_success(spawner, tmp_path):
    pool, done = _pool(spawner)
    out = tmp_path / "out.json"
    pool.start("partial.example", "test",
               ["partial.example", "--json", str(out)], json_out=str(out))
    assert _wait(lambda: done)
    proc, data = done[0]
    assert proc.status == "incomplete" and proc.exit_code == 1
    assert data is not None and data["hosts"][0]["ip"] == "partial.example"


def test_pool_ignores_a_stale_json_left_from_an_older_scan(spawner, tmp_path):
    import os
    out = tmp_path / "old.json"
    out.write_text(json.dumps({"target": "old", "hosts": []}), encoding="utf-8")
    old = time.time() - 3600
    os.utime(out, (old, old))
    pool, done = _pool(spawner)
    pool.start("fail.example", "test", ["fail.example", "--json", str(out)],
               json_out=str(out))
    assert _wait(lambda: done)
    proc, data = done[0]
    assert proc.status == "failed" and data is None


def test_pool_stop_terminates_child(spawner, tmp_path):
    pool, done = _pool(spawner)
    p = pool.start("sleep.example", "test", ["sleep.example"])
    assert _wait(lambda: p.status == "running")
    assert pool.stop(p.id)
    assert _wait(lambda: done, timeout=15)
    assert p.status == "stopped" and not p.active
    assert pool.running() == []


def test_pool_queue_respects_concurrency_and_stop_all(spawner):
    pool, done = _pool(spawner, max_concurrent=1)
    a = pool.start("sleep.example", "a", ["sleep.example"])
    b = pool.start("sleep.example", "b", ["sleep.example"])
    assert _wait(lambda: a.status == "running")
    time.sleep(0.5)
    assert b.status == "queued"
    assert pool.stop_all(wait=True, timeout=15) == 2
    assert a.status == "stopped" and b.status == "stopped"


def test_pool_passes_secrets_via_env_not_argv(spawner, tmp_path, monkeypatch):
    rec = tmp_path / "rec.jsonl"
    monkeypatch.setenv("FAKE_RECORD", str(rec))
    pool, done = _pool(spawner)
    out = tmp_path / "o.json"
    p = ScanProcess.new("10.0.0.9", "ssh", ["10.0.0.9", "--ssh-creds",
                                             "root:hunter22", "--json",
                                             str(out)], json_out=str(out))
    p.externalize_secrets()
    pool.submit(p)
    assert _wait(lambda: done)
    row = json.loads(rec.read_text(encoding="utf-8").splitlines()[0])
    assert "hunter22" not in " ".join(row["argv"])
    assert row["env"]["EXPLOTICA_SECRET_SSH_CREDS"] == "root:hunter22"
