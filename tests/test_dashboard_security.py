"""HTTP-layer security tests for the dashboard control panel (FastAPI TestClient).

No scan is ever launched: spawn_scan/terminate_scan are replaced with fakes
that emulate a child `python -m explotica` process.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from explotica.output import dashboard as d  # noqa: E402

TOKEN = "test-token-123"
BASE = "http://127.0.0.1:8765"
HOSTILE_SCAN = {
    "target": "10.0.0.0/24", "started_at": "2026-12-15T00:00:00+00:00",
    "finished_at": "2026-12-15T00:01:00+00:00", "duration_s": 60.0,
    "scanner_version": "test",
    "hosts": [{"ip": "10.0.0.5", "hostname": "<img src=x onerror=alert(1)>",
               "ports": [{"number": 21, "state": "open", "service": "ftp",
                          "banner": "<script>alert(1)</script>"},
                         {"number": 22, "state": "closed"}]}],
    "extra_findings": {
        "default_creds": {"10.0.0.5": [{"service": "ftp", "credentials": "admin:admin"}]},
        "asrep_roast": {"asrep_hashes": [{"username": "svc",
                                          "hashcat_format": "$krb5asrep$23$svc@CORP:abcd"}]}},
    "notices": [{"level": "error", "source": "nvd", "message": "rate limited", "count": 2}],
}


class FakeProc:
    """Stands in for the Popen returned by childproc.spawn_scan."""

    def __init__(self, argv, mode):
        self.argv = list(argv)
        self.mode = mode
        self.returncode = None
        self.terminated = threading.Event()
        self.json_out = Path(self.argv[self.argv.index("--json") + 1])

    def poll(self):
        return self.returncode

    def communicate(self, timeout=None):
        mode = self.mode
        if mode == "block":
            self.terminated.wait(10)
            self.returncode = 130
            doc = dict(HOSTILE_SCAN, target="partial", notices=[
                {"level": "warning", "source": "shutdown", "message": "stopped"}])
            self.json_out.write_text(json.dumps(doc), encoding="utf-8")
            return b"partial", b""
        if mode == "fail":
            self.returncode = 1
            return (b"Explotica scanning 10.0.0.9\nPermission denied: ARP needs "
                    b"Administrator + Npcap installed.\n",
                    b"WARNING something noisy\n")
        if mode == "zero_hosts":
            self.returncode = 0
            doc = dict(HOSTILE_SCAN, target="empty-scan", hosts=[], notices=[])
            self.json_out.write_text(json.dumps(doc), encoding="utf-8")
            return b"done", b""
        if mode == "hosts":
            self.returncode = 0
            doc = dict(HOSTILE_SCAN, target="fresh-scan", notices=[])
            self.json_out.write_text(json.dumps(doc), encoding="utf-8")
            return b"done", b""
        raise AssertionError(mode)


@pytest.fixture
def env(tmp_path, monkeypatch):
    scan = tmp_path / "initial.json"
    scan.write_text(json.dumps(HOSTILE_SCAN), encoding="utf-8")
    state = {"mode": "hosts", "spawned": []}

    def fake_spawn(argv, **kw):
        proc = FakeProc(argv, state["mode"])
        state["spawned"].append(proc)
        return proc

    def fake_terminate(proc, grace_s=10.0):
        proc.terminated.set()

    monkeypatch.setattr(d, "spawn_scan", fake_spawn)
    monkeypatch.setattr(d, "terminate_scan", fake_terminate)
    app = d.create_app(str(scan), port=8765, token=TOKEN, job_dir=tmp_path / "jobs")
    client = TestClient(app, base_url=BASE)
    state["app"] = app
    state["client"] = client
    return state


def H(**extra):
    h = {d.TOKEN_HEADER: TOKEN}
    h.update(extra)
    return h


def _launch(client, **body):
    payload = {"target": "10.0.0.9", "profile": "quick"}
    payload.update(body)
    return client.post("/api/scan", json=payload, headers=H())


def _wait_job(app, job_id, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = app.state.manager.get(job_id)
        if job["state"] not in ("queued", "running"):
            return job
        time.sleep(0.02)
    raise AssertionError(f"job {job_id} did not finish: {job}")


# ── DNS rebinding: Host allowlist ─────────────────────────────────────────
@pytest.mark.parametrize("host", ["attacker.example:8765", "attacker.example",
                                  "127.0.0.1:9999", "10.0.0.5:8765", ""])
def test_foreign_host_header_rejected(env, host):
    c = env["client"]
    assert c.get("/", headers={"Host": host}).status_code == 403
    r = c.get("/api/scan", headers=H(Host=host))
    assert r.status_code == 403
    assert "admin:admin" not in r.text


@pytest.mark.parametrize("host", ["127.0.0.1:8765", "localhost:8765", "[::1]:8765"])
def test_loopback_host_headers_allowed(env, host):
    assert env["client"].get("/", headers={"Host": host}).status_code == 200


def test_allow_remote_adds_bind_host():
    hosts = d.allowed_host_headers(9000, "192.168.1.10", allow_remote=True)
    assert "192.168.1.10:9000" in hosts and "127.0.0.1:9000" in hosts
    assert "evil.example:9000" not in hosts
    assert "[fe80::1]:9000" in d.allowed_host_headers(9000, "fe80::1", allow_remote=True)


# ── token ─────────────────────────────────────────────────────────────────
def test_page_embeds_token_and_strict_csp(env):
    r = env["client"].get("/")
    assert r.status_code == 200
    assert f'content="{TOKEN}"' in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unpkg" not in csp
    assert "frame-ancestors 'none'" in csp
    assert r.headers["x-frame-options"] == "DENY"
    assert "unpkg.com" not in r.text and "<script>" not in r.text


@pytest.mark.parametrize("headers", [{}, {d.TOKEN_HEADER: "wrong"}, {d.TOKEN_HEADER: ""}])
def test_api_requires_valid_token(env, headers):
    c = env["client"]
    assert c.get("/api/scan", headers=headers).status_code == 403
    assert c.get("/api/jobs", headers=headers).status_code == 403
    r = c.post("/api/scan", json={"target": "10.0.0.9", "profile": "quick"},
               headers=headers)
    assert r.status_code == 403
    assert env["spawned"] == []


def test_valid_token_reads_trimmed_scan(env):
    r = env["client"].get("/api/scan", headers=H())
    assert r.status_code == 200
    body = r.text
    assert "admin:admin" not in body and "$krb5asrep" not in body
    data = r.json()
    assert [p["number"] for p in data["hosts"][0]["ports"]] == [21]   # closed hidden
    assert data["notices"][0]["source"] == "nvd"
    assert {x["key"] for x in data["extra_summary"]} == {"default_creds", "asrep_roast"}
    assert r.headers["cache-control"] == "no-store"


# ── CSRF / cross-origin ───────────────────────────────────────────────────
@pytest.mark.parametrize("origin", ["https://evil.example", "null",
                                    "http://127.0.0.1:9999", "http://localhost.evil:8765"])
def test_cross_origin_post_rejected(env, origin):
    r = env["client"].post("/api/scan", json={"target": "10.0.0.9", "profile": "quick"},
                           headers=H(Origin=origin))
    assert r.status_code == 403
    assert env["spawned"] == []


def test_cross_site_fetch_metadata_rejected(env):
    r = env["client"].post("/api/scan", json={"target": "10.0.0.9", "profile": "quick"},
                           headers=H(**{"Sec-Fetch-Site": "cross-site"}))
    assert r.status_code == 403
    assert env["spawned"] == []


def test_same_origin_post_accepted(env):
    r = env["client"].post("/api/scan", json={"target": "10.0.0.9", "profile": "quick"},
                           headers=H(Origin=BASE, **{"Sec-Fetch-Site": "same-origin"}))
    assert r.status_code == 200
    _wait_job(env["app"], r.json()["job_id"])


@pytest.mark.parametrize("ctype", [None, "text/plain", "application/x-www-form-urlencoded"])
def test_post_requires_json_content_type(env, ctype):
    headers = H()
    if ctype:
        headers["Content-Type"] = ctype
    r = env["client"].post("/api/scan",
                           content=json.dumps({"target": "10.0.0.9", "profile": "quick"}),
                           headers=headers)
    assert r.status_code == 415
    assert env["spawned"] == []


def test_non_object_body_gives_string_detail(env):
    r = env["client"].post("/api/scan", json=["a", "b"], headers=H())
    assert r.status_code == 400
    assert isinstance(r.json()["detail"], str)


# ── launch validation ─────────────────────────────────────────────────────
@pytest.mark.parametrize("target", ["0.0.0.0/0", "10.0.0.0/8", "::/0", "2001:db8::/64",
                                    "--full-coverage", "1.2.3.4;id"])
def test_oversized_or_bad_target_rejected(env, target):
    r = _launch(env["client"], target=target)
    assert r.status_code == 400
    assert env["spawned"] == []


def test_active_profile_requires_explicit_authorization(env):
    c = env["client"]
    r = _launch(c, profile="standard")
    assert r.status_code == 403
    assert r.json()["active_checks"]
    for bogus in ("true", 1, "yes"):
        assert _launch(c, profile="standard", authorized=bogus).status_code == 403
    assert env["spawned"] == []
    r = _launch(c, profile="standard", authorized=True)
    assert r.status_code == 200
    _wait_job(env["app"], r.json()["job_id"])
    assert "--yes" in env["spawned"][-1].argv


def test_passive_profile_does_not_pass_yes(env):
    r = _launch(env["client"], profile="quick")
    assert r.status_code == 200
    _wait_job(env["app"], r.json()["job_id"])
    assert "--yes" not in env["spawned"][-1].argv


@pytest.mark.parametrize("value,expected", [("false", False), (False, False),
                                            ("true", True), (True, True)])
def test_aggressive_parsed_strictly(env, value, expected):
    r = _launch(env["client"], aggressive=value)
    assert r.status_code == 200
    assert r.json()["job"]["aggressive"] is expected
    _wait_job(env["app"], r.json()["job_id"])
    assert ("--aggressive" in env["spawned"][-1].argv) is expected


def test_aggressive_junk_rejected(env):
    assert _launch(env["client"], aggressive="maybe").status_code == 400


def test_safe_mode_toggle(env):
    r = _launch(env["client"], profile="full", safe_mode=True, authorized=True)
    assert r.status_code == 200
    _wait_job(env["app"], r.json()["job_id"])
    assert "--safe-mode" in env["spawned"][-1].argv


def test_profiles_endpoint_lists_checks(env):
    data = env["client"].get("/api/profiles", headers=H()).json()
    assert data["quick"]["active_checks"] == []
    assert any(c.startswith("INTRUSIVE") for c in data["full"]["active_checks"])
    assert not any(c.startswith("INTRUSIVE") for c in data["full"]["active_checks_safe"])
    assert "flags" not in data["full"]


# ── jobs: cancel, failure reason, view switching ──────────────────────────
def test_cancel_endpoint(env):
    env["mode"] = "block"
    c = env["client"]
    job_id = _launch(c).json()["job_id"]
    # wait until the fake child is running
    deadline = time.time() + 5
    while not env["spawned"] and time.time() < deadline:
        time.sleep(0.01)
    r = c.post(f"/api/jobs/{job_id}/cancel", headers=H())
    assert r.status_code == 200
    job = _wait_job(env["app"], job_id)
    assert job["state"] == "cancelled"
    assert job["has_result"] is True              # partial JSON kept
    assert c.post(f"/api/jobs/{job_id}/cancel", headers=H()).status_code == 409
    assert c.post("/api/jobs/job-999/cancel", headers=H()).status_code == 404
    assert c.post(f"/api/jobs/{job_id}/cancel").status_code == 403   # token required


def test_failed_job_shows_real_reason(env):
    env["mode"] = "fail"
    c = env["client"]
    job_id = _launch(c).json()["job_id"]
    job = _wait_job(env["app"], job_id)
    assert job["state"] == "failed"
    assert "Permission denied" in job["error"]
    assert "Permission denied" in job["tail"] and "stderr" in job["tail"]
    listed = c.get("/api/jobs", headers=H()).json()[0]
    assert "out" not in listed and "proc" not in listed   # no paths leak


def test_zero_host_job_keeps_current_view(env):
    env["mode"] = "zero_hosts"
    c = env["client"]
    job_id = _launch(c).json()["job_id"]
    job = _wait_job(env["app"], job_id)
    assert job["state"] == "done" and job["host_count"] == 0
    assert c.get("/api/scan", headers=H()).json()["target"] == "10.0.0.0/24"
    # the user can still pick it explicitly
    assert c.post(f"/api/jobs/{job_id}/view", headers=H()).status_code == 200
    assert c.get("/api/scan", headers=H()).json()["target"] == "empty-scan"
    assert any(j["current"] for j in c.get("/api/jobs", headers=H()).json())


def test_job_with_hosts_replaces_view(env):
    env["mode"] = "hosts"
    c = env["client"]
    job_id = _launch(c).json()["job_id"]
    _wait_job(env["app"], job_id)
    assert c.get("/api/scan", headers=H()).json()["target"] == "fresh-scan"


def test_viewer_mode_blocks_launch(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "spawn_scan", lambda *a, **k: pytest.fail("must not spawn"))
    app = d.create_app(None, port=8765, token=TOKEN, allow_launch=False,
                       job_dir=tmp_path / "j")
    c = TestClient(app, base_url=BASE)
    r = c.post("/api/scan", json={"target": "10.0.0.9", "profile": "quick"}, headers=H())
    assert r.status_code == 403
    assert 'name="explotica-launch" content="0"' in c.get("/").text


# ── static assets ─────────────────────────────────────────────────────────
def test_static_assets_are_local(env):
    c = env["client"]
    r = c.get(f"/static/{d.CYTOSCAPE_FILE}")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    assert c.get("/static/dashboard.js").status_code == 200
    assert c.get("/static/dashboard.css").status_code == 200
    assert c.get("/static/dashboard.py").status_code == 404
    assert c.get("/static/..%2Fdashboard.py").status_code == 404


def test_health_exposes_no_paths(env):
    r = env["client"].get("/api/health")
    assert r.status_code == 200
    assert "scan_file" not in r.json()
    assert "initial.json" not in r.text


def test_per_server_job_dirs_are_unique():
    a = d.create_app(None, token="a")
    b = d.create_app(None, token="b")
    da, db = a.state.manager.out_dir, b.state.manager.out_dir
    try:
        assert da != db
        assert "explotica_dash_" in da.name
    finally:
        import shutil
        shutil.rmtree(da, ignore_errors=True)
        shutil.rmtree(db, ignore_errors=True)
