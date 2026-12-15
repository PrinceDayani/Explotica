"""Regression tests for the output pipeline (audit A1/A2/A3/C17).

The headline bug: on Windows a piped stdout is cp1252, so every scan launched
by the dashboard/TUI/daemon crashed on the Rich spinner *after* scanning and
before --json was written. These tests drive the real CLI as a child process
with a captured (piped) stdout and NO encoding env — exactly how the
front-ends spawn it — using the offline --from-json path so no packets go out.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from explotica.core.hostkey import host_sort_key, ip_sort_key
from explotica.core import notices
from explotica.core.models import CVE, Host, Port, ScanResult
from explotica.core.stdio import child_env

ROOT = Path(__file__).resolve().parents[1]


def _hostile_scan(tmp_path: Path) -> Path:
    port = Port(number=80, service="http",
                banner="Server: evil[/]→[bold red]X<script>",
                product_name="apache", product_version="2.4.49",
                cves=[CVE(id="CVE-2021-41773", severity="CRITICAL", cvss=9.8)])
    hosts = [Host(ip="10.0.0.5", hostname="h[/]", ports=[port]),
             Host(ip="2001:db8::1"), Host(ip="unresolved.example")]
    r = ScanResult(target="10.0.0.0/24", started_at="s", finished_at="f",
                   duration_s=1.0, hosts=hosts)
    path = tmp_path / "in.json"
    path.write_text(json.dumps(r.to_dict()), encoding="utf-8")
    return path


def _clean_env() -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
    env["PYTHONPATH"] = str(ROOT)
    return env


def test_piped_child_scan_writes_json_without_encoding_env(tmp_path):
    src = _hostile_scan(tmp_path)
    out = tmp_path / "out.json"
    proc = subprocess.run(
        [sys.executable, "-m", "explotica", "--from-json", str(src),
         "--json", str(out), "--yes"],
        capture_output=True, timeout=120, env=_clean_env(), cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")[-800:]
    assert out.exists(), "JSON must be written even when stdout is a pipe"
    data = json.loads(out.read_text(encoding="utf-8"))
    assert {h["ip"] for h in data["hosts"]} >= {"2001:db8::1", "unresolved.example"}


def test_help_survives_a_pipe(tmp_path):
    proc = subprocess.run([sys.executable, "-m", "explotica", "--help"],
                          capture_output=True, timeout=60, env=_clean_env(),
                          cwd=str(tmp_path))
    assert proc.returncode == 0
    assert b"--from-json" in proc.stdout


def test_from_json_shows_cves_without_rerun_flags(tmp_path):
    src = _hostile_scan(tmp_path)
    proc = subprocess.run([sys.executable, "-m", "explotica", "--from-json", str(src)],
                          capture_output=True, timeout=60, env=_clean_env(),
                          cwd=str(tmp_path))
    text = proc.stdout.decode("utf-8", "replace").replace("\n", "").replace("│", "")
    assert "Vulns" in text
    assert "scanning" not in text, "pure file load must not show a scan spinner"


def test_child_env_forces_utf8_without_touching_parent():
    before = dict(os.environ)
    env = child_env({"X_TEST": "1"})
    assert env["PYTHONIOENCODING"] == "utf-8" and env["PYTHONUTF8"] == "1"
    assert env["X_TEST"] == "1"
    assert dict(os.environ) == before


@pytest.mark.parametrize("ips,expected", [
    (["10.0.0.10", "10.0.0.9", "1.2.3.4"], ["1.2.3.4", "10.0.0.9", "10.0.0.10"]),
    (["fe80::1", "10.0.0.1", "name.example", "2001:db8::1"],
     ["10.0.0.1", "2001:db8::1", "fe80::1", "name.example"]),
    (["", "  ", "x"], ["", "  ", "x"]),
])
def test_ip_sort_key_never_raises(ips, expected):
    assert sorted(ips, key=ip_sort_key) == expected


def test_host_sort_key_accepts_objects_and_dicts():
    objs = [Host(ip="fe80::1"), Host(ip="10.0.0.2")]
    assert [h.ip for h in sorted(objs, key=host_sort_key)] == ["10.0.0.2", "fe80::1"]
    dicts = [{"ip": "b"}, {"ip": "10.0.0.1"}]
    assert sorted(dicts, key=host_sort_key)[0]["ip"] == "10.0.0.1"


def test_notices_collapse_and_drain():
    notices.reset()
    notices.add_notice("nvd", "rate limited", "error", target="1.1.1.1")
    notices.add_notice("nvd", "rate limited", "error", target="2.2.2.2")
    notices.add_notice("scope", "skipped", "info")
    got = notices.drain()
    assert len(got) == 2
    assert got[0]["count"] == 2 and got[0]["targets"] == ["1.1.1.1", "2.2.2.2"]
    assert notices.drain() == []


def test_partial_checkpoint_scan_loads():
    r = ScanResult.from_dict({"target": "x", "started_at": "s",
                              "in_progress": True, "hosts": []})
    assert r.finished_at == "s" and r.notices == []


def test_notices_round_trip():
    r = ScanResult(target="t", started_at="s", finished_at="f", duration_s=0,
                   notices=[{"level": "error", "source": "nvd", "message": "m"}])
    assert ScanResult.from_dict(r.to_dict()).notices == r.notices
