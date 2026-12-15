"""Tests for the dashboard scan-launcher (no fastapi/uvicorn required).

Focus: the security-sensitive surface — target validation (argparse-flag and
shell-metacharacter injection guards, size caps), the profile allowlist,
server-side argv construction (which the browser must never be able to
override), strict boolean parsing, and the trimmed browser view.
"""


import pytest

from explotica.output import dashboard as d


# ── target validation ────────────────────────────────────────────────────
@pytest.mark.parametrize("target", [
    "192.168.1.1",
    "192.168.1.0/24",
    "10.0.0.0/16",            # exactly the cap
    "example.com",
    "sub.example.com",
    "host-1.internal",
    "2001:db8::1",
    "fe80::1",
    "2001:db8::/120",
])
def test_valid_targets_pass(target):
    assert d.validate_target(target) is None


@pytest.mark.parametrize("target", [
    "",                       # empty
    "-rf",                    # leading dash → argparse flag injection
    "--full-coverage",        # flag injection
    "1.2.3.4 8.8.8.8",        # whitespace (two args)
    "1.2.3.4; rm -rf /",      # shell metacharacters
    "$(whoami)",              # command substitution
    "a`id`b",                 # backtick
    "host|nc",                # pipe
    "a" * 300,                # too long
    "10.0.0.0/8",             # 16.7M addresses — over the cap
    "0.0.0.0/0",              # the whole internet
    "::/0",                   # IPv6 everything
    "2001:db8::/64",          # 2^64 addresses
    "10.0.0.0/33",            # unparseable prefix → would widen scope
    "a/b/c",                  # junk
])
def test_invalid_targets_rejected(target):
    assert d.validate_target(target) is not None


def test_oversized_target_message_mentions_cap():
    msg = d.validate_target("10.0.0.0/8")
    assert "65,536" in msg


# ── profile allowlist ─────────────────────────────────────────────────────
def test_profiles_are_known_and_safe():
    # Every profile must exist with label/desc/flags and must NOT enable the
    # opt-in destructive super-preset from the web surface.
    assert set(d.PROFILES) >= {"discovery", "quick", "standard", "web", "full"}
    for key, meta in d.PROFILES.items():
        assert meta["label"] and meta["desc"]
        assert isinstance(meta["flags"], list)
        assert "--all-the-things" not in meta["flags"]


def test_full_profile_is_described_as_intrusive():
    desc = d.PROFILES["full"]["desc"].lower()
    assert "intrusive" in desc and "authorized" in desc


def test_profile_active_checks_follow_cli_classification():
    assert d.profile_active_checks("discovery") == []
    assert d.profile_active_checks("quick") == []
    assert any("deep" in c for c in d.profile_active_checks("standard"))
    full = d.profile_active_checks("full")
    assert any(c.startswith("INTRUSIVE") for c in full)
    # Safe mode switches every intrusive check off.
    safe = d.profile_active_checks("full", safe_mode=True)
    assert safe and not any(c.startswith("INTRUSIVE") for c in safe)


# ── argv construction ─────────────────────────────────────────────────────
@pytest.fixture
def mgr(tmp_path):
    return d.ScanJobManager(tmp_path / "jobs")


def _job(**kw):
    job = {"target": "10.0.0.5", "profile": "quick", "aggressive": False,
           "out": "/tmp/out.json"}
    job.update(kw)
    return job


def test_build_cmd_runs_explotica_with_json_and_target(mgr):
    cmd = mgr._build_cmd(_job())
    assert cmd[1:3] == ["-m", "explotica"]
    assert "10.0.0.5" in cmd
    assert "--json" in cmd and "/tmp/out.json" in cmd
    assert "-p" in cmd and "top100" in cmd and "--vuln-scan" in cmd


def test_yes_only_when_authorized(mgr):
    assert "--yes" not in mgr.build_argv(_job())
    assert "--yes" in mgr.build_argv(_job(profile="standard", authorized=True))
    assert "--yes" not in mgr.build_argv(_job(profile="standard", authorized=False))


def test_target_is_first_and_cannot_become_a_flag(mgr):
    argv = mgr.build_argv(_job(target="10.0.0.5"))
    assert argv[0] == "10.0.0.5"


def test_build_cmd_aggressive_adds_flag_once(mgr):
    cmd = mgr.build_argv(_job(aggressive=True))
    assert cmd.count("--aggressive") == 1


def test_build_cmd_full_profile_does_not_double_aggressive(mgr):
    # --full-coverage already implies aggressive; don't append a second flag.
    cmd = mgr.build_argv(_job(profile="full", aggressive=True))
    assert "--full-coverage" in cmd
    assert "--aggressive" not in cmd


def test_safe_mode_adds_flag(mgr):
    assert "--safe-mode" in mgr.build_argv(_job(safe_mode=True))
    assert "--safe-mode" not in mgr.build_argv(_job())


def test_start_rejects_bad_target(mgr):
    with pytest.raises(ValueError):
        mgr.start("--evil", "quick", False)


def test_start_rejects_oversized_target(mgr):
    with pytest.raises(ValueError):
        mgr.start("0.0.0.0/0", "quick", False)


def test_start_rejects_unknown_profile(mgr):
    with pytest.raises(ValueError):
        mgr.start("10.0.0.1", "no-such-profile", False)


def test_start_requires_authorization_for_active_profile(mgr, monkeypatch):
    monkeypatch.setattr(d, "spawn_scan", lambda *a, **k: pytest.fail("must not spawn"))
    with pytest.raises(d.AuthorizationRequired) as ei:
        mgr.start("10.0.0.1", "standard", False)
    assert ei.value.checks
    with pytest.raises(d.AuthorizationRequired):
        mgr.start("10.0.0.1", "full", False, authorized="true")   # must be a real bool


def test_job_dirs_are_private_per_manager(tmp_path):
    a = d.ScanJobManager(tmp_path / "a")
    b = d.ScanJobManager(tmp_path / "b")
    assert a.out_dir != b.out_dir


# ── strict booleans ───────────────────────────────────────────────────────
@pytest.mark.parametrize("value,expected", [
    (True, True), (False, False), (None, False), ("false", False),
    ("False", False), ("0", False), ("", False), ("no", False), ("off", False),
    ("true", True), ("1", True), ("yes", True), ("on", True), (1, True), (0, False),
])
def test_parse_bool(value, expected):
    assert d.parse_bool(value) is expected


@pytest.mark.parametrize("value", ["maybe", 2, [], {}])
def test_parse_bool_rejects_junk(value):
    with pytest.raises(ValueError):
        d.parse_bool(value, "aggressive")


# ── failure reason ────────────────────────────────────────────────────────
def test_failure_reason_prefers_cli_stdout_over_log_noise():
    out = "Explotica scanning 10.0.0.1\nPermission denied: ARP needs Administrator + Npcap installed.\n"
    err = "WARNING explotica.vulns.nvd: rate limited\n"
    assert "Permission denied" in d.failure_reason(out, err, 1)


def test_failure_reason_uses_traceback_last_line():
    err = 'Traceback (most recent call last):\n  File "x"\nValueError: boom\n'
    assert d.failure_reason("partial output", err, 1) == "ValueError: boom"


def test_failure_reason_when_silent():
    assert "code 2" in d.failure_reason("", "", 2)


# ── trimmed browser view ──────────────────────────────────────────────────
def test_scan_view_trims_secrets_and_closed_ports():
    data = {
        "target": "10.0.0.0/24", "duration_s": None,
        "hosts": [{"ip": "fe80::1", "ports": [
            {"number": 80, "state": "open", "banner": "<script>alert(1)</script>",
             "exploits": [{"title": "x", "url": "javascript:alert(1)"},
                          {"title": "y", "url": "https://www.exploit-db.com/exploits/1"}],
             "cves": [{"id": "CVE-1", "cvss": "9.8"}]},
            {"number": 81, "state": "closed"},
            {"number": 53, "protocol": "udp", "state": "open"}]},
            "garbage"],
        "extra_findings": {"asrep_roast": {"asrep_hashes": [{"hashcat_format": "$krb5asrep$23$x"}]},
                           "default_creds": {"10.0.0.5": [{"credentials": "admin:admin"}]}},
        "notices": [{"level": "error", "source": "nvd", "message": "rate limited"}],
    }
    v = d.scan_view(data)
    text = repr(v)
    assert "$krb5asrep" not in text and "admin:admin" not in text
    assert {x["key"] for x in v["extra_summary"]} == {"asrep_roast", "default_creds"}
    (h,) = v["hosts"]
    assert [p["number"] for p in h["ports"]] == [80, 53]
    assert h["hidden_ports"] == 1
    urls = [e["url"] for e in h["ports"][0]["exploits"]]
    assert urls == [None, "https://www.exploit-db.com/exploits/1"]
    assert h["ports"][0]["cves"][0]["cvss"] == 9.8
    assert v["notices"][0]["level"] == "error"
    assert v["duration_s"] is None


def test_scan_view_rejects_non_object():
    with pytest.raises(ValueError):
        d.scan_view(["not", "a", "scan"])


def test_static_assets_present_and_pinned():
    for name in d._STATIC_FILES:
        assert (d.STATIC_DIR / name).is_file(), name
    page = d.render_page("tok", True)
    assert "unpkg" not in page and "https://" not in page
    assert d.CYTOSCAPE_FILE in page
    assert "<script>" not in page            # no inline script (CSP: 'self')
    js = (d.STATIC_DIR / "dashboard.js").read_text(encoding="utf-8")
    assert "innerHTML" not in js             # scan data only via text nodes
