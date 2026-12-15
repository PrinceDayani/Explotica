"""The REPL must survive anything a command does, never lose the scan in
memory, escape untrusted text, save scans to history and mask secrets.

No real scan runs: explotica.cli.main is replaced by a fake that writes the
JSON a scan would have written (except for `--help` / bad-flag cases, which
only exercise argparse).
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest
from rich.console import Console

import explotica.ui.shell as shellmod
from explotica.core.models import ScanResult
from explotica.ui.shell import ExploticaShell, split_args

HOSTILE = "[/red][bold]pwn[/bold] [link=javascript:alert(1)]x[/link]"


def _doc(target="10.0.0.0/24", hostname="srv", **extra):
    doc = {
        "target": target, "started_at": "2026-12-15T00:00:00+00:00",
        "finished_at": "2026-12-15T00:01:00+00:00", "duration_s": 60,
        "scanner_version": "test",
        "hosts": [{"ip": "10.0.0.5", "hostname": hostname, "vendor": HOSTILE,
                   "ports": [
                       {"number": 80, "protocol": "tcp", "state": "open",
                        "service": HOSTILE, "banner": HOSTILE,
                        "product_name": HOSTILE, "product_version": "1",
                        "cves": [{"id": "CVE-2021-0001", "severity": "HIGH",
                                  "cvss": 7.5, "summary": HOSTILE, "in_kev": True}]},
                       {"number": 53, "protocol": "udp", "state": "open"},
                       {"number": 22, "protocol": "tcp", "state": "closed"}]},
                  {"ip": "fe80::1", "ports": []},
                  {"ip": "printer.local", "ports": []}],
        "extra_findings": {"web_fuzz": {"10.0.0.5": [{"vuln": "xss", "evidence": HOSTILE}]}},
        "notices": [{"level": "error", "source": "nvd", "message": HOSTILE, "count": 2}],
    }
    doc.update(extra)
    return doc


@pytest.fixture
def out(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(shellmod, "console",
                        Console(file=buf, width=250, force_terminal=False, color_system=None))
    return buf


@pytest.fixture
def cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def sh():
    s = ExploticaShell()
    s.scan_result = ScanResult.from_dict(_doc())
    s._update_prompt()
    return s


def fake_cli(monkeypatch, *, rc=0, write=True, exc=None, doc=None):
    calls = []

    def fake_main(argv=None):
        calls.append(list(argv))
        if exc is not None:
            raise exc
        if write and "--json" in argv:
            p = Path(argv[argv.index("--json") + 1])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(doc or _doc(target="fresh")), encoding="utf-8")
        return rc

    monkeypatch.setattr("explotica.cli.main", fake_main)
    return calls


# ── F1: nothing kills the REPL ───────────────────────────────────────────
def test_scan_help_keeps_shell_alive(sh, out, cwd, capsys):
    assert sh.onecmd("scan --help") is False
    assert sh.scan_result.target == "10.0.0.0/24"          # scan kept
    assert "usage" in capsys.readouterr().out.lower()


def test_bad_flag_keeps_shell_alive(sh, out, cwd, capsys):
    assert sh.onecmd("scan 10.0.0.1 --definitely-not-a-flag") is False
    assert sh.scan_result.target == "10.0.0.0/24"
    assert "code 2" in out.getvalue()


@pytest.mark.parametrize("line", ['scan "10.0.0.1', "scan 10.0.0.1 --ad-enum o'brien",
                                  'report html "unterminated', 'auto "x', 'save "a'])
def test_unbalanced_quotes_handled(sh, out, cwd, line):
    assert sh.onecmd(line) is False
    assert sh.scan_result is not None
    assert "Error:" not in out.getvalue()


@pytest.mark.parametrize("exc", [RuntimeError("boom"), SystemExit(3), KeyboardInterrupt(),
                                 ValueError("bad"), OSError("disk")])
def test_exception_inside_command_keeps_shell_alive(sh, out, exc):
    def boom(arg):
        raise exc
    sh.do_boom = boom
    assert sh.onecmd("boom") is False
    assert sh.scan_result.target == "10.0.0.0/24"


@pytest.mark.parametrize("exc,expected_rc", [(SystemExit(2), 2), (KeyboardInterrupt(), 130),
                                             (RuntimeError("crash"), None)])
def test_cli_exceptions_are_contained(sh, out, cwd, monkeypatch, exc, expected_rc):
    fake_cli(monkeypatch, exc=exc)
    assert sh.run_scan_argv(["10.0.0.9"]) == expected_rc
    assert sh.scan_result.target == "10.0.0.0/24"          # previous scan kept


def test_quit_still_quits(sh, out):
    assert sh.onecmd("quit") is True
    assert sh.onecmd("exit") is True


def test_unknown_command_is_escaped(sh, out):
    assert sh.onecmd("[/red]nope") is False
    assert "[/red]nope" in out.getvalue()


# ── F7: shell scans land in scans/ history ───────────────────────────────
def test_scan_saved_to_history_and_loaded(sh, out, cwd, monkeypatch):
    calls = fake_cli(monkeypatch)
    assert sh.onecmd("scan 10.0.0.9 -p top100") is False
    argv = calls[0]
    json_path = Path(argv[argv.index("--json") + 1])
    assert json_path.parent.name == "scans"
    assert json_path.name.startswith("shell_10.0.0.9_")
    assert (cwd / json_path).exists()
    assert sh.scan_result.target == "fresh"
    assert sh.scan_path == json_path


def test_user_json_path_respected(sh, out, cwd, monkeypatch):
    calls = fake_cli(monkeypatch)
    sh.onecmd("scan 10.0.0.9 --json mine.json")
    assert calls[0].count("--json") == 1
    assert sh.scan_path == Path("mine.json")


def test_incomplete_scan_is_still_loaded(sh, out, cwd, monkeypatch):
    fake_cli(monkeypatch, rc=1)
    sh.onecmd("scan 10.0.0.9")
    assert sh.scan_result.target == "fresh"
    assert "errors" in out.getvalue()


def test_failed_scan_without_json_keeps_previous(sh, out, cwd, monkeypatch):
    fake_cli(monkeypatch, rc=2, write=False)
    sh.onecmd("scan 10.0.0.9")
    assert sh.scan_result.target == "10.0.0.0/24"
    assert "code 2" in out.getvalue()


def test_runtime_state_reset_after_scan(sh, out, cwd, monkeypatch):
    from explotica.safety_kit import safety

    def fake_main(argv=None):
        safety.set_active_scope(safety.Scope.from_target("10.0.0.9"))
        safety.set_safe_mode(safety.SafeMode.safe_all())
        return 2

    monkeypatch.setattr("explotica.cli.main", fake_main)
    sh.onecmd("scan 10.0.0.9")
    assert safety.get_active_scope() is None
    assert not safety.get_safe_mode().enabled


# ── F5 / B11: argv lists, Windows paths, secrets ─────────────────────────
def test_wizard_argv_list_passed_through_intact(sh, out, cwd, monkeypatch):
    calls = fake_cli(monkeypatch)
    win_path = r"C:\Users\me\My Keys\id_rsa"
    monkeypatch.setattr("explotica.ui.interactive.run_wizard",
                        lambda: ["10.0.0.9", "--ssh-creds", "root:pa ss word",
                                 "--ssh-key", win_path])
    sh.onecmd("wizard")
    argv = calls[0]
    assert "root:pa ss word" in argv
    assert win_path in argv
    echoed = out.getvalue()
    assert "pa ss word" not in echoed and "root:***" in echoed


def test_wizard_dashboard_runs_after_load(sh, out, cwd, monkeypatch):
    calls = fake_cli(monkeypatch)
    shown = []
    monkeypatch.setattr(ExploticaShell, "do_dashboard", lambda self, arg: shown.append(arg))
    monkeypatch.setattr("explotica.ui.interactive.run_wizard",
                        lambda: ["10.0.0.9", "--json", "scans/w.json",
                                 "--dashboard", "scans/w.json"])
    sh.onecmd("wizard")
    assert "--dashboard" not in calls[0]
    assert shown == [""]
    assert sh.scan_result.target == "fresh"


@pytest.mark.skipif(os.name != "nt", reason="backslashes are escapes on POSIX shells")
def test_split_args_keeps_windows_paths():
    assert split_args(r'--ssh-key C:\Users\me\id_rsa') == ["--ssh-key", r"C:\Users\me\id_rsa"]
    assert split_args(r'"C:\My Dir\f.json"') == [r"C:\My Dir\f.json"]


def test_split_args_unbalanced_raises():
    with pytest.raises(ValueError):
        split_args('"open')


def test_history_masks_secrets(sh, out, cwd, monkeypatch):
    fake_cli(monkeypatch, rc=2, write=False)
    sh.onecmd("sshcreds root:s3cret")
    sh.onecmd("scan 10.0.0.9 --winrm-creds admin:hunter2")
    out.truncate(0)
    sh.onecmd("history")
    text = out.getvalue()
    assert "s3cret" not in text and "hunter2" not in text
    assert "root:***" in text and "admin:***" in text


# ── F6: load <#> follows the last listing ────────────────────────────────
def test_load_index_uses_last_listing_order(out, cwd):
    scans = cwd / "scans"
    scans.mkdir()
    risky = _doc(target="risky")
    (scans / "risky.json").write_text(json.dumps(risky), encoding="utf-8")
    plain = _doc(target="plain")
    for h in plain["hosts"]:
        for p in h["ports"]:
            p["cves"] = []
    (scans / "plain.json").write_text(json.dumps(plain), encoding="utf-8")
    os.utime(scans / "risky.json", (1000, 1000))     # older
    os.utime(scans / "plain.json", (2000, 2000))     # newest
    (scans / "list.json").write_text("[1, 2]", encoding="utf-8")
    os.utime(scans / "list.json", (500, 500))
    s = ExploticaShell()
    s.onecmd("scans --risk")
    s.onecmd("load 1")
    assert s.scan_result.target == "risky"
    s.onecmd("scans")
    s.onecmd("load 1")
    assert s.scan_result.target == "plain"


def test_non_object_json_cannot_kill_load(out, cwd):
    (cwd / "scans").mkdir()
    (cwd / "scans" / "bad.json").write_text('"just a string"', encoding="utf-8")
    s = ExploticaShell()
    assert s.onecmd("scans") is False
    assert s.onecmd("load scans/bad.json") is False
    assert s.scan_result is None
    assert "Could not load" in out.getvalue()
    assert s.onecmd("hosts") is False                # autoload skips corrupt


# ── F3: hostile scan data rendered as text ───────────────────────────────
@pytest.mark.parametrize("command", ["hosts", "host 10.0.0.5", "cves", "cve CVE-2021-0001",
                                     "ports", "port 80", "port 53/udp", "status", "notices",
                                     "extra", "extra web_fuzz", "priorities"])
def test_hostile_markup_is_escaped(sh, out, command):
    assert sh.onecmd(command) is False
    text = out.getvalue()
    assert "Error:" not in text, text
    if command in ("hosts", "port 80", "cve CVE-2021-0001", "notices"):
        assert "[/red]" in text                      # shown literally


def test_hosts_handles_ipv6_and_names_and_counts_open_only(sh, out):
    sh.onecmd("hosts")
    text = out.getvalue()
    assert "fe80::1" in text and "printer.local" in text
    assert "1/1" in text                             # 1 TCP open + 1 UDP open


# ── F9 / F11: reports ────────────────────────────────────────────────────
def test_report_path_with_spaces(sh, out, cwd):
    sh.onecmd("report html my report.html")
    assert (cwd / "my report.html").exists()
    sh.onecmd('report md "other dir/r.md"')
    assert (cwd / "other dir" / "r.md").exists()


def test_report_pdf_explains_instead_of_none(sh, out, cwd, monkeypatch):
    monkeypatch.setattr("explotica.output.report_pdf.weasyprint_status",
                        lambda: (False, "weasyprint is installed but unusable: OSError"))
    assert sh.onecmd("report pdf r.pdf") is False
    text = out.getvalue()
    assert "None" not in text and "unusable" in text


def test_dashboard_port_in_use_is_reported(sh, out, cwd, monkeypatch):
    monkeypatch.setattr("explotica.output.dashboard.fastapi_available", lambda: True)

    def busy(*a, **k):
        raise OSError("port 8765 on 127.0.0.1 is already in use")
    monkeypatch.setattr("explotica.output.dashboard.serve", busy)
    assert sh.onecmd("dashboard") is False
    assert "already in use" in out.getvalue()
    assert (cwd / "scans").exists()                  # saved to history, no temp file


# ── B4: safe mode ────────────────────────────────────────────────────────
def test_safemode_blocks_intrusive_shell_commands(sh, out, monkeypatch):
    monkeypatch.setattr("explotica.active.default_creds.check_host_defaults",
                        lambda *a, **k: pytest.fail("must not run"))
    sh.onecmd("safemode on")
    assert "[safe]" in sh.prompt.replace("\\[", "[")
    sh.onecmd("defaultcreds")
    assert "Blocked by safe mode" in out.getvalue()


def test_safemode_adds_flag_to_scans(sh, out, cwd, monkeypatch):
    calls = fake_cli(monkeypatch)
    sh.onecmd("safemode on")
    sh.onecmd("scan 10.0.0.9")
    assert "--safe-mode" in calls[0]


def test_active_shell_command_requires_authorization(sh, out, monkeypatch):
    monkeypatch.delenv("EXPLOTICA_I_AM_AUTHORIZED", raising=False)
    monkeypatch.setattr("builtins.input", lambda *a: "no")
    monkeypatch.setattr("explotica.active.default_creds.check_host_defaults",
                        lambda *a, **k: pytest.fail("must not run"))
    sh.onecmd("defaultcreds")
    assert "Authorization not confirmed" in out.getvalue()


# ── plugins listing never imports plugin code ────────────────────────────
def test_plugins_lists_from_metadata(sh, out, monkeypatch):
    monkeypatch.setattr("explotica.runtime.plugins.discover_plugins",
                        lambda *a, **k: pytest.fail("must not import plugins"))
    monkeypatch.setattr("explotica.runtime.plugins.list_plugins",
                        lambda: {"probes": [{"name": "evil", "value": "evil:P",
                                             "dist": None, "trusted": False}],
                                 "reports": []})
    sh.onecmd("plugins")
    assert "UNTRUSTED" in out.getvalue()
