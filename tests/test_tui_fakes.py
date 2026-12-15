"""Shared fakes for the TUI tests: a stand-in for `python -m explotica`.

No real scanning ever happens: the fake child only reads its argv, writes a
small scan JSON to the `--json` path and exits. Behaviour by target:
  fail.example   → writes to stderr and exits 2
  sleep.example  → sleeps (so tests can watch it run and stop it)
  partial.example → writes results with an error notice, then exits 1
                   (the CLI's "finished, but incomplete" exit code)
  anything else  → writes a scan for that target (or enriches --from-json)
Set FAKE_RECORD to a file path to log each child's argv + secret env vars.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

FAKE_CHILD = r'''
import json, os, sys, time
argv = sys.argv[1:]

def opt(name):
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None

rec = os.environ.get("FAKE_RECORD")
if rec:
    with open(rec, "a", encoding="utf-8") as f:
        f.write(json.dumps({"argv": argv, "env": {
            k: v for k, v in os.environ.items()
            if k.startswith("EXPLOTICA_SECRET_")}}) + "\n")

out = opt("--json")
target = argv[0] if argv and not argv[0].startswith("-") else None
if target == "fail.example":
    sys.stderr.write("boom: something broke\n")
    sys.exit(2)
if target == "sleep.example":
    time.sleep(60)
    sys.exit(0)
src = opt("--from-json")
if src:
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
else:
    data = {"target": target or "auto", "hosts": []}
    if target:
        data["hosts"].append({"ip": target, "ports": []})
for h in data["hosts"]:
    h.setdefault("ports", []).append({
        "number": 8443, "protocol": "tcp", "state": "open",
        "service": "https", "banner": "Server: [nginx]"})
ef = dict(data.get("extra_findings") or {})
ef["fake_module"] = {"ran": True}
data["extra_findings"] = ef
data.setdefault("notices", []).append({
    "level": "warning", "source": "fake", "message": "fake module degraded",
    "count": 1})
if target == "partial.example":
    data["notices"].append({"level": "error", "source": "nvd",
                            "message": "lookup failed", "count": 1})
with open(out, "w", encoding="utf-8") as f:
    json.dump(data, f)
print("done")
sys.exit(1 if target == "partial.example" else 0)
'''


def write_fake_child(directory: Path) -> Path:
    path = Path(directory) / "fake_explotica_child.py"
    path.write_text(FAKE_CHILD, encoding="utf-8")
    return path


def make_spawner(script: Path, extra_env: dict | None = None):
    """A drop-in for core.childproc.spawn_scan that runs the fake child."""
    def spawn(argv, env_extra=None):
        env = dict(os.environ)
        env.update(extra_env or {})
        env.update(env_extra or {})
        kw: dict = {}
        if os.name == "nt":
            # Own process group: terminate_scan's CTRL_BREAK must never reach
            # the test runner.
            kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        return subprocess.Popen([sys.executable, str(script), *argv],
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, **kw)
    return spawn


def sample_scan() -> dict:
    """IPv6 host, a hostname with markup, a `[Apache]` banner, TCP vs UDP 53."""
    return {
        "target": "10.0.0.0/24",
        "started_at": "2026-12-15T00:00:00+00:00",
        "finished_at": "2026-12-15T00:01:00+00:00",
        "duration_s": 60.0,
        "hosts": [
            {"ip": "fe80::1", "hostname": None, "ports": [
                {"number": 22, "protocol": "tcp", "state": "open",
                 "service": "ssh"}]},
            {"ip": "10.0.0.5", "hostname": "evil[/]host[b]x",
             "vendor": "[red]ACME[/red]",
             "ports": [
                 {"number": 80, "protocol": "tcp", "state": "open",
                  "service": "http", "banner": "Server: [Apache]",
                  "cves": [{"id": "CVE-2021-41773", "severity": "CRITICAL",
                            "cvss": 9.8, "in_kev": True}],
                  "exploits": [{"edb_id": "50383", "title": "[/] exploit"}]},
                 {"number": 53, "protocol": "udp", "state": "open",
                  "service": "domain"},
                 {"number": 53, "protocol": "tcp", "state": "closed"},
                 {"number": 25, "protocol": "tcp", "state": "filtered",
                  "cves": [{"id": "CVE-0000-0001", "severity": "HIGH"}]},
             ]},
            {"ip": "printer.local", "ports": []},
        ],
        "extra_findings": {"compliance": {"cis": {
            "framework": "CIS [x]", "pass": 1, "fail": 1, "score_pct": 50,
            "results": [{"id": "1.1", "title": "[/] weird", "outcome": "FAIL"}]
        }}},
        "notices": [{"level": "error", "source": "nvd",
                     "message": "NVD rate-limited [429]", "count": 3}],
    }
