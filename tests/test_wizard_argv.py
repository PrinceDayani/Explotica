"""Setup wizard: returns an argv LIST that preserves passwords with spaces and
Windows paths, reads passwords without echo, masks them in the review panel,
picks sane defaults per target type and never overwrites earlier scans."""

from __future__ import annotations

import io
import os
import re

import pytest
from rich.console import Console

import explotica.ui.interactive as wiz

WIN_PATH = r"C:\Users\me\My Keys\id_rsa"


class Script:
    """Scripted answers: (substring-of-question, answer) consumed in order;
    unmatched questions get their default."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.asked: list[str] = []
        self.secret_questions: list[str] = []

    def _take(self, question, default):
        self.asked.append(question)
        for i, (needle, answer) in enumerate(self.answers):
            if needle.lower() in question.lower():
                del self.answers[i]
                return answer
        return default

    def ask(self, question, *, default=None, choices=None):
        ans = self._take(question, default)
        if choices is not None:
            assert ans in choices, (question, ans)
        return "" if ans is None else ans

    def confirm(self, question, *, default=False):
        return self._take(question, default)

    def secret(self, question):
        self.secret_questions.append(question)
        return self._take(question, "")


@pytest.fixture
def out(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(wiz, "console", Console(file=buf, width=300, color_system=None))
    return buf


def run(monkeypatch, answers):
    s = Script(answers)
    monkeypatch.setattr(wiz, "_ask", s.ask)
    monkeypatch.setattr(wiz, "_confirm", s.confirm)
    monkeypatch.setattr(wiz, "_secret", s.secret)
    return wiz.run_wizard(), s


def _opt(argv, name):
    return argv[argv.index(name) + 1]


def test_password_with_spaces_and_windows_path_survive(monkeypatch, out):
    argv, script = run(monkeypatch, [
        ("Choice", "3"), ("Host", "10.0.0.5"), ("Choice", "2"), ("Choice", "2"),
        ("SSH username", "root"), ("SSH password", "pa ss word"),
        ("SSH key file", WIN_PATH),
        ("WinRM username", "Administrator"), ("WinRM password", 'p"w d\\x'),
    ])
    assert isinstance(argv, list)
    assert _opt(argv, "--ssh-creds") == "root:pa ss word"
    assert _opt(argv, "--ssh-key") == WIN_PATH
    assert _opt(argv, "--winrm-creds") == 'Administrator:p"w d\\x'
    # Passwords were read through the no-echo prompt, never the echoing one.
    assert any("SSH password" in q for q in script.secret_questions)
    assert not any("password" in q.lower() for q in script.asked
                   if q not in script.secret_questions)
    review = out.getvalue()
    assert "pa ss word" not in review and "root:***" in review
    assert "Administrator:***" in review


def test_review_command_fits_platform(monkeypatch, out):
    run(monkeypatch, [("Choice", "2"), ("CIDR", "10.0.0.0/24")])
    review = out.getvalue()
    if os.name == "nt":
        assert "python -m explotica" in review
        assert "sudo" not in review and ".venv/bin/python" not in review


def test_output_paths_are_timestamped_not_overwritten(monkeypatch, out):
    argv, _ = run(monkeypatch, [("Choice", "2"), ("CIDR", "10.0.0.0/24"),
                                ("dashboard", True)])
    json_path = _opt(argv, "--json")
    assert json_path.replace("\\", "/") != "scans/scan.json"
    assert re.search(r"scan_10\.0\.0\.0_24_\d{8}-\d{6}\.json$", json_path)
    assert _opt(argv, "--report-html").endswith(".html")
    assert _opt(argv, "--dashboard") == json_path      # dashboard serves the same JSON


def test_internet_target_defaults_normal_speed_and_pn(monkeypatch, out):
    argv, _ = run(monkeypatch, [("Choice", "4"), ("Domain", "example.com")])
    assert "--ultra" not in argv and "--turbo" not in argv and "--aggressive" not in argv
    assert "-Pn" in argv and "--no-arp" in argv


def test_lan_target_defaults(monkeypatch, out):
    argv, _ = run(monkeypatch, [("Choice", "2"), ("CIDR", "192.168.1.0/24")])
    assert "--aggressive" in argv and "--ultra" not in argv
    assert "-Pn" not in argv


def test_invalid_target_is_reprompted(monkeypatch, out):
    argv, _ = run(monkeypatch, [("Choice", "2"), ("CIDR", "10.0.0.0/33"),
                                ("CIDR", "10.0.0.0/24")])
    assert argv[0] == "10.0.0.0/24"
    assert "Invalid target" in out.getvalue()


def test_safe_mode_and_custom_modules(monkeypatch, out):
    layers = wiz.custom_layers()
    idx = {flag: i for i, (_d, flag, _t, _desc) in enumerate(layers, 1)}
    pick = f"{idx['--bloodhound']},{idx['--jwt-crack']},{idx['--syn-scan']}"
    argv, _ = run(monkeypatch, [("Choice", "2"), ("CIDR", "10.0.0.0/24"),
                                ("Choice", "2"), ("Choice", "5"), ("Modules", pick),
                                ("Safe mode", True)])
    assert {"--bloodhound", "--jwt-crack", "--syn-scan", "--safe-mode"} <= set(argv)


def test_custom_layers_reach_every_switchable_check():
    flags = {flag for _d, flag, _t, _desc in wiz.custom_layers()}
    # modules the old hard-coded list could not reach
    for f in ("--syn-scan", "--udp-full", "--udp-raw", "--jwt-crack", "--graphql-audit",
              "--dom-xss", "--idor-test", "--web-appscan", "--db-fingerprint",
              "--snmp-inventory", "--container-scan", "--subdomain-enum",
              "--bloodhound", "--adcs-audit", "--ticket-risk", "--auto-fallback"):
        assert f in flags, f


def test_ad_credentials_unlock_authenticated_audits(monkeypatch, out):
    argv, script = run(monkeypatch, [("Choice", "2"), ("CIDR", "10.0.0.0/24"),
                                     ("AD domain", "corp.local"),
                                     ("AD username", "svc"), ("AD password", "a b c"),
                                     ("BloodHound", True)])
    assert _opt(argv, "--ad-enum") == "corp.local"
    assert _opt(argv, "--ad-creds") == "svc:a b c"
    assert "--bloodhound" in argv
    assert "a b c" not in out.getvalue()


def test_cancel_returns_none(monkeypatch, out):
    def boom(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(wiz, "_ask", boom)
    assert wiz.run_wizard() is None


def test_decline_returns_none(monkeypatch, out):
    argv, _ = run(monkeypatch, [("Choice", "2"), ("CIDR", "10.0.0.0/24"),
                                ("Confirm and run", False)])
    assert argv is None


# ── helpers ──────────────────────────────────────────────────────────────
def test_redact_argv():
    argv = ["x", "--ssh-creds", "root:pw", "--db-creds=mysql:u:p", "--kube-token", "tok",
            "--snmp-community", "private", "--winrm-creds", "env:WINRM", "--json", "a b.json"]
    red = wiz.redact_argv(argv)
    assert red[2] == "root:***"
    assert red[3] == "--db-creds=mysql:***"
    assert red[5] == "***" and red[7] == "***"
    assert red[9] == "env:WINRM"                  # env reference is not a secret
    assert red[11] == "a b.json"
    assert argv[2] == "root:pw"                   # input untouched


def test_parse_selection():
    assert wiz.parse_selection("1,3-5, 9,3,99,x", 10) == [1, 3, 4, 5, 9]
    assert wiz.parse_selection("", 5) == []
