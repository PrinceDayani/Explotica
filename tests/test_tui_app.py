"""Drive the real Textual app headless (Pilot) — audit H2 / section E.

Child scans are a fake script (tests/test_tui_fakes.py); nothing touches the
network. Each test is a plain function running its own event loop, so no
pytest-asyncio configuration is needed.
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest

pytest.importorskip("textual")

from explotica.ui import tui  # noqa: E402

from .test_tui_fakes import make_spawner, sample_scan, write_fake_child  # noqa: E402

SIZE = (120, 40)


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    # action presets + scans/ live in tmp, never in the user's home / CWD
    monkeypatch.setenv("EXPLOTICA_TUI_CONFIG", str(tmp_path / "actions.json"))
    monkeypatch.chdir(tmp_path)


def _app(tmp_path, data=None, path=None, **kw):
    spawner = make_spawner(write_fake_child(tmp_path))
    app = tui.ExploticaTUI(data, path, spawner=spawner,
                           scans_dir=str(tmp_path / "scans"),
                           stop_grace_s=1.0, **kw)
    toasts: list[tuple[str, str]] = []
    real = app._toast

    def record(text, severity="information", timeout=5.0):
        toasts.append((text, severity))
        real(text, severity, timeout)
    app._toast = record
    return app, toasts


def _plain(widget) -> str:
    visual = widget.render()
    return getattr(visual, "plain", str(visual))


async def _until(pilot, pred, timeout=20.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if pred():
            return True
        await pilot.pause(0.1)
    return False


def _run(coro):
    asyncio.run(coro)


# ── untrusted text, IPv6, action menu, palette, history ──────────────────
def test_hostile_text_ipv6_menu_palette_history(tmp_path):
    scans = tmp_path / "scans"
    scans.mkdir()
    (scans / "weird.json").write_text(json.dumps(
        {"target": "[/]evil[b]", "hosts": []}), encoding="utf-8")
    (scans / "corrupt.json").write_text("{not json", encoding="utf-8")
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            t = app.host_table
            # IPv4 < IPv6 < names — and nothing crashed sorting them (E11)
            assert [str(k.value) for k in t.rows] == ["10.0.0.5", "fe80::1",
                                                       "printer.local"]
            detail = _plain(app.query_one("#detail-body"))
            assert "Server: [Apache]" in detail          # E13
            assert "evil[/]host[b]x" in detail           # E9
            assert "10.0.0.0/24" in app.sub_title        # E16
            assert "[" not in app.sub_title
            # Ports tab: open only, TCP/53 vs UDP/53 distinct (E17)
            keys = {str(k.value) for k in app.port_table.rows}
            assert keys == {"80/tcp", "53/udp", "22/tcp"}
            # notices are visible (Extra tab)
            assert "NVD rate-limited [429]" in _plain(app.query_one("#extra-body"))
            assert "CIS [x]" in _plain(app.query_one("#compliance-body"))

            # Enter on the host table opens the action menu (E8)
            await pilot.press("enter")
            assert isinstance(app.screen, tui.HostActionModal)
            assert "evil[/]host[b]x" in _plain(app.screen.query_one(
                "#action-title"))
            await pilot.press("escape")
            assert not isinstance(app.screen, tui.HostActionModal)

            # IPv6 host + R: no crash (E11)
            await pilot.press("down")
            await pilot.press("R")
            assert isinstance(app.screen, tui.ConfirmModal)
            await pilot.press("n")
            assert app.pool.all_processes() == []

            # palette on ctrl+k (E2/E3): filter + Enter dispatches
            await pilot.press("ctrl+k")
            assert isinstance(app.screen, tui.CommandPaletteModal)
            await pilot.press(*"history")
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, tui.ScanHistoryModal)
            await pilot.press("escape")

            # history with a markup target + a corrupt file (E9/E10)
            await pilot.press("L")
            assert isinstance(app.screen, tui.ScanHistoryModal)
            table = app.screen.query_one("#history-table")
            assert table.row_count == 2
            names = [os.path.basename(p) for p in app.screen._paths]
            await pilot.press(*(["down"] * names.index("corrupt.json")))
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, tui.InfoModal)   # error, no crash
            await pilot.press("escape")
            assert app.scan_data["target"] == "10.0.0.0/24"
            # help opens and lists real keys
            await pilot.press("question_mark")
            assert isinstance(app.screen, tui.HelpModal)
            await pilot.press("escape")
    _run(go())


def test_loading_another_scan_resets_all_state(tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"target": "192.168.9.0/24", "hosts": [
        {"ip": "192.168.9.9", "ports": [{"number": 443, "state": "open"}]}]}),
        encoding="utf-8")
    app, _ = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("space")
            app.per_host_config["10.0.0.5"] = ["--ports", "top100"]
            assert app.selected_hosts
            app._open_scan_path(str(other))                 # E15
            await pilot.pause()
            assert app.selected_hosts == set() and app.per_host_config == {}
            assert app.scan_path == str(other)
            assert "192.168.9.0/24" in app.sub_title
            assert [str(k.value) for k in app.port_table.rows] == ["443/tcp"]
            assert app.cve_table.row_count == 0
            assert "192.168.9.9" in _plain(app.query_one("#detail-body"))
            assert "No compliance" in _plain(app.query_one("#compliance-body"))
            # saving to a bad path is an error toast, not a crash (E10)
            bad = tmp_path / "nope.json"
            bad.mkdir()
            await pilot.press("ctrl+s")
            inp = app.screen.query_one("#cmd-input")
            inp.value = str(bad)
            await pilot.press("enter")
            await pilot.pause()
            assert app.scan_path == str(other)
    _run(go())


# ── no scan file / bad scan file (E20) ───────────────────────────────────
def test_opens_without_a_scan_file(tmp_path):
    app, toasts = _app(tmp_path)

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            assert not app.scan_loaded
            assert "no scan loaded" in app.sub_title
            assert "Scan Setup" in _plain(app.query_one("#detail-body"))
            await pilot.press("v")           # needs a scan → friendly toast
            assert any("No scan loaded" in t for t, _s in toasts)
            await pilot.press("S")
            assert isinstance(app.screen, tui.ScanSetupScreen)
            await pilot.press("escape")
    _run(go())


def test_bad_scan_file_shows_error_screen(tmp_path):
    app, _ = _app(tmp_path, load_error="file not found: missing.json")

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, tui.InfoModal)
            assert "missing.json" in _plain(app.screen.query_one("#info-body")
                                            .query_one("Static"))
    _run(go())


def test_main_without_argument_opens_empty(monkeypatch):
    seen = []
    monkeypatch.setattr(tui, "run", lambda path=None: seen.append(path) or 0)
    assert tui.main([]) == 0 and seen == [None]


def test_run_with_missing_or_corrupt_file_opens_with_error(tmp_path,
                                                           monkeypatch):
    seen = []

    def fake_run(self):
        seen.append((self.scan_loaded, self._load_error))
    monkeypatch.setattr(tui.ExploticaTUI, "run", fake_run)
    assert tui.run(str(tmp_path / "missing.json")) == 0
    corrupt = tmp_path / "c.json"
    corrupt.write_text('{"hosts": [', encoding="utf-8")
    assert tui.run(str(corrupt)) == 0
    assert seen[0][0] is False and "not found" in seen[0][1]
    assert seen[1][0] is False and "not valid JSON" in seen[1][1]


def test_small_80x24_terminal(tmp_path):
    app, _ = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("S")
            box = app.screen.query_one("#setup-box")
            assert box.region.width <= 80
            await pilot.press("escape")
            for key in ("ctrl+k", "L", "question_mark"):
                await pilot.press(key)
                await pilot.pause()
                assert app.screen is not app.screen_stack[0]
                await pilot.press("escape")
            await pilot.press("enter")
            assert isinstance(app.screen, tui.HostActionModal)
            await pilot.press("escape")
    _run(go())


# ── tracker + stop (E1, E12) ─────────────────────────────────────────────
def test_tracker_survives_ticks_and_stop_works(tmp_path):
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            p = app.pool.start("sleep.example", "long job", ["sleep.example"])
            assert await _until(pilot, lambda: p.status == "running")
            for _ in range(4):                     # several 1 s refresh ticks
                await pilot.pause(1.1)
            assert p.id in app.proc_table.rows
            assert "1 running" in _plain(app.query_one("#proc-summary"))
            await pilot.press("x")
            assert isinstance(app.screen, tui.StopScanModal)
            await pilot.press("enter")
            assert await _until(pilot, lambda: p.status == "stopped", 15)
            await pilot.pause(1.1)
            assert "stopped" in _plain(app.query_one("#proc-summary"))
            # quitting with nothing running needs no confirmation
    _run(go())


def test_quit_with_running_scan_asks_first(tmp_path):
    app, _ = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            p = app.pool.start("sleep.example", "long job", ["sleep.example"])
            assert await _until(pilot, lambda: p.status == "running")
            await pilot.press("q")
            assert isinstance(app.screen, tui.ConfirmModal)
            await pilot.press("n")
            assert p.status == "running"
        # leaving run_test unmounts the app → children are stopped (E12)
        assert p.status == "stopped" or not p.active
    _run(go())


# ── authorization + merge + failures (E4/E5/E7/E19) ──────────────────────
def test_intrusive_action_needs_confirmation_then_merges_everything(tmp_path):
    path = tmp_path / "s.json"
    tui.write_json_atomic(path, sample_scan())
    app, toasts = _app(tmp_path, tui.load_scan_file(path), str(path))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("enter")                  # action menu
            await pilot.press("v")                      # verify preset
            await pilot.pause()
            assert isinstance(app.screen, tui.ConfirmModal)
            body = _plain(app.screen.query_one("#confirm-body")
                          .query_one("Static"))
            assert "INTRUSIVE" in body and "10.0.0.5" in body
            assert app.pool.all_processes() == []       # nothing ran yet
            await pilot.press("y")
            procs = app.pool.all_processes()
            assert len(procs) == 1 and "--yes" in procs[0].argv
            assert await _until(pilot, lambda: not procs[0].active)
            await pilot.pause()
            assert procs[0].status == "done", procs[0].error
            host = app._host_by_ip["10.0.0.5"]
            assert any(p.get("number") == 8443 for p in host["ports"])
            assert "fake_module" in app.scan_data["extra_findings"]   # E7
            assert any(n.get("source") == "fake"
                       for n in app.scan_data["notices"])
            saved = json.loads(path.read_text(encoding="utf-8"))
            assert "fake_module" in saved["extra_findings"]
            assert "Server: [nginx]" in _plain(app.query_one("#detail-body"))
    _run(go())


def test_cancelled_confirmation_runs_nothing(tmp_path):
    app, _ = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("D")                      # default creds
            assert isinstance(app.screen, tui.ConfirmModal)
            await pilot.press("enter")                  # focus is on Cancel
            await pilot.pause()
            assert app.pool.all_processes() == []
    _run(go())


def test_failed_child_is_reported_as_failure(tmp_path):
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("s")
            app.screen.query_one("#cmd-input").value = \
                "fail.example --ports top100"
            await pilot.press("enter")
            procs = app.pool.all_processes()
            assert len(procs) == 1 and "--yes" not in procs[0].argv  # passive
            assert await _until(pilot, lambda: not procs[0].active)
            await pilot.pause()
            assert procs[0].status == "failed"
            assert not any(s == "information" and "✓" in t for t, s in toasts)
            assert any(s == "error" and "failed" in t for t, s in toasts)
            assert app.scan_data["target"] == "10.0.0.0/24"    # unchanged
            await pilot.press("E")
            assert isinstance(app.screen, tui.ErrorModal)
            assert "boom" in _plain(app.screen.query_one("#err-text"))
    _run(go())


def test_incomplete_child_results_load_but_never_as_success(tmp_path):
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("s")
            app.screen.query_one("#cmd-input").value = \
                "partial.example --ports top100"
            await pilot.press("enter")
            [p] = app.pool.all_processes()
            assert await _until(pilot, lambda: not p.active)
            await pilot.pause()
            assert p.status == "incomplete"
            assert [h["ip"] for h in app.hosts] == ["partial.example"]
            assert any(s == "warning" and "WITH ERRORS" in t
                       for t, s in toasts)
            assert not any(t.startswith("✓") for t, _s in toasts)
            assert "lookup failed" in _plain(app.query_one("#extra-body"))
    _run(go())


def test_credentials_never_reach_argv_or_screen(tmp_path, monkeypatch):
    rec = tmp_path / "rec.jsonl"
    monkeypatch.setenv("FAKE_RECORD", str(rec))
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("c")                      # SSH creds scan
            inp = app.screen.query_one("#cmd-input")
            assert inp.password                         # B11
            inp.value = "root:hunter22"
            await pilot.press("enter")
            assert isinstance(app.screen, tui.ConfirmModal)
            await pilot.press("y")
            procs = app.pool.all_processes()
            assert await _until(pilot, lambda: not procs[0].active)
            await pilot.pause()
            assert "hunter22" not in " ".join(procs[0].argv)
            row = json.loads(rec.read_text(encoding="utf-8").splitlines()[0])
            assert row["env"] == {"EXPLOTICA_SECRET_SSH_CREDS": "root:hunter22"}
            await pilot.press("E")
            assert "hunter22" not in _plain(app.screen.query_one("#err-text"))
            assert not any("hunter22" in t for t, _s in toasts)
    _run(go())


def test_safe_mode_toggle_adds_flag_and_blocks_intrusive(tmp_path):
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("M")
            assert app.safe_mode and "SAFE MODE" in app.sub_title
            await pilot.press("f")                      # web fuzz: intrusive
            assert any("safe mode" in t for t, _s in toasts)
            assert not isinstance(app.screen, tui.ConfirmModal)
            await pilot.press("p")                      # prioritize: passive
            procs = app.pool.all_processes()
            assert len(procs) == 1 and "--safe-mode" in procs[0].argv
            assert await _until(pilot, lambda: not procs[0].active)
    _run(go())


def test_placeholder_preset_custom_flags_host_config_and_report(tmp_path):
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            # K preset: --from-json-merge + {prompt:domain}
            await pilot.press("enter", "K")
            assert isinstance(app.screen, tui.CommandModal)
            app.screen.query_one("#cmd-input").value = "corp.local"
            await pilot.press("enter")
            assert isinstance(app.screen, tui.ConfirmModal)   # AS-REP
            await pilot.press("y")
            [p] = app.pool.all_processes()
            assert p.argv[0] == "--from-json" and "--from-json-merge" not in p.argv
            i = p.argv.index("--ad-enum")
            assert p.argv[i + 1] == "corp.local" and "--asrep-roast" in p.argv
            assert await _until(pilot, lambda: not p.active)
            await pilot.pause()
            assert p.status == "done", p.error
            assert "fake_module" in app.scan_data["extra_findings"]

            # x = custom flags; a typo is refused before anything starts
            await pilot.press("enter", "x")
            app.screen.query_one("#cmd-input").value = "--ports top100 --nope"
            await pilot.press("enter")
            await pilot.pause()
            assert len(app.pool.all_processes()) == 1
            assert any(s == "error" for _t, s in toasts)

            # g = per-host rescan flags are validated before saving
            await pilot.press("g")
            app.screen.query_one("#cmd-input").value = "--ports 99999"
            await pilot.press("enter")
            assert "10.0.0.5" not in app.per_host_config or \
                app.per_host_config["10.0.0.5"] != ["--ports", "99999"]
            await pilot.press("g")
            app.screen.query_one("#cmd-input").value = "--ports top100"
            await pilot.press("enter")
            assert app.per_host_config["10.0.0.5"] == ["--ports", "top100"]

            # r = report (Markdown, written off the UI thread)
            out = tmp_path / "reports" / "r.md"
            await pilot.press("r")
            app.screen.query_one("#cmd-input").value = f"md {out}"
            await pilot.press("enter")
            assert await _until(pilot, out.exists)
    _run(go())


def test_dashboard_listnet_spider_smtp(tmp_path, monkeypatch):
    import subprocess

    calls = []

    class FakePopen:                    # the dashboard child — never started
        def __init__(self, cmd, **kw):
            calls.append((cmd, kw))
            self.returncode = 3

        def poll(self):
            return 3
    monkeypatch.setattr(tui.subprocess, "Popen", FakePopen)
    from explotica.discovery import enumerate as enum_mod
    monkeypatch.setattr(enum_mod, "list_subnets", lambda *a, **k: object())
    monkeypatch.setattr(enum_mod, "format_summary",
                        lambda net: "Host: [b]lab[/b]\n10.0.0.0/24")
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            # E21: dashboard child is detached from the TUI's terminal
            await pilot.press("d")
            cmd, kw = calls[0]
            assert kw["stdin"] is subprocess.DEVNULL
            assert kw["stdout"] not in (None, subprocess.PIPE)
            assert "--no-launch" in cmd
            assert await _until(pilot, lambda: any(
                "Dashboard exited" in t for t, _s in toasts), 6)

            app.action_listnet()
            assert await _until(pilot, lambda: isinstance(app.screen,
                                                          tui.InfoModal))
            assert "[b]lab[/b]" in _plain(app.screen.query_one("#info-body")
                                          .query_one("Static"))
            await pilot.press("escape")

            app.action_spider()                 # active: asks first
            await pilot.pause()
            app.screen.query_one("#cmd-input").value = "10.0.0.0/24"
            await pilot.press("enter")
            assert isinstance(app.screen, tui.ConfirmModal)
            await pilot.press("n")

            app.action_smtp()                   # intrusive: asks first
            await pilot.pause()
            app.screen.query_one("#cmd-input").value = "mail.example.com:2525"
            await pilot.press("enter")
            assert isinstance(app.screen, tui.ConfirmModal)
            assert "2525" in _plain(app.screen.query_one("#confirm-body")
                                    .query_one("Static"))
            await pilot.press("n")

            await pilot.press("M")              # safe mode blocks SMTP
            app.action_smtp()
            await pilot.pause()
            assert not isinstance(app.screen, tui.CommandModal)
            assert any("blocked by safe mode" in t for t, _s in toasts)
    _run(go())


# ── Scan Setup (E6, E18) ─────────────────────────────────────────────────
def test_setup_validates_previews_and_loads_its_own_output(tmp_path):
    app, toasts = _app(tmp_path, sample_scan(), str(tmp_path / "s.json"))

    async def go():
        async with app.run_test(size=SIZE) as pilot:
            await pilot.press("S")
            scr = app.screen
            assert isinstance(scr, tui.ScanSetupScreen)
            scr.query_one("#target-input").value = "10.0.0.0/33"
            await pilot.pause()
            assert "Target" in _plain(scr.query_one("#setup-errors"))
            await pilot.press("ctrl+r")
            assert app.screen is scr                     # not launched
            scr.query_one("#target-input").value = "127.0.0.1"
            scr.query_one("#ssh-creds").value = "root:hunter22"
            await pilot.pause()
            preview = _plain(scr.query_one("#cmd-preview"))
            assert "127.0.0.1" in preview and "hunter22" not in preview
            assert "--full-coverage" in preview
            scr.query_one("#ssh-creds").value = ""
            # Discovery profile + PDF/MD outputs → passive, no confirmation
            scr.query_one("#rb-discover").value = True
            scr.query_one("#cb-out-md").value = True
            await pilot.pause()
            await pilot.press("ctrl+r")
            await pilot.pause()
            procs = app.pool.all_processes()
            assert len(procs) == 1 and procs[0].kind == "replace"
            out = procs[0].json_out
            assert out.startswith(str(tmp_path / "scans"))
            assert await _until(pilot, lambda: not procs[0].active)
            await pilot.pause()
            assert procs[0].status == "done", procs[0].error
            # results came from the file the child wrote, not the open scan
            assert app.scan_path == out
            assert [h["ip"] for h in app.hosts] == ["127.0.0.1"]
            assert await _until(pilot, lambda: any(
                (tmp_path / "scans").glob("*.md")))
    _run(go())
