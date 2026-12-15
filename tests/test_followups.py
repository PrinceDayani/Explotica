"""Audit follow-ups: dashboard port selection + stoppable network spider."""

from __future__ import annotations

import socket
import threading

import pytest

from explotica.core.models import Host
from explotica.safety_kit import shutdown


# ── dashboard port selection ────────────────────────────────────────────
@pytest.fixture
def busy_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    yield s.getsockname()[1]
    s.close()


def test_free_preferred_port_is_used():
    from explotica.output.dashboard import pick_port
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert pick_port("127.0.0.1", port) == port


def test_busy_default_port_falls_back(busy_port):
    from explotica.output.dashboard import pick_port
    got = pick_port("127.0.0.1", busy_port, fallback=True)
    assert got != busy_port and 0 < got < 65536


def test_busy_explicit_port_is_never_moved(busy_port):
    from explotica.output.dashboard import pick_port
    with pytest.raises(OSError, match="already in use"):
        pick_port("127.0.0.1", busy_port, fallback=False)


def test_port_zero_means_any_free_port():
    from explotica.output.dashboard import pick_port
    assert 0 < pick_port("127.0.0.1", 0, fallback=False) < 65536


# ── network spider cancellation ─────────────────────────────────────────
@pytest.fixture
def fake_net(monkeypatch):
    """Every subnet has a gateway; every router advertises a new subnet."""
    from explotica.discovery import discovery, network_spider as ns
    swept = []

    def arp(cidr, timeout=2.0):
        swept.append(cidr)
        base = cidr.split("/")[0].rsplit(".", 1)[0]
        return [Host(ip=f"{base}.1")]
    counter = iter(range(2, 250))
    monkeypatch.setattr(discovery, "arp_scan", arp)
    monkeypatch.setattr(ns, "snmp_walk_routes", lambda ip, community="public", timeout=4.0:
                        [{"dest": f"10.{next(counter)}.0.0", "mask": "255.255.255.0"}])
    monkeypatch.setattr(ns, "_reachable_subnet", lambda net: True)
    shutdown.reset()
    yield swept
    shutdown.reset()


def test_spider_preset_stop_touches_nothing(fake_net):
    from explotica.discovery.network_spider import spider
    stop = threading.Event()
    stop.set()
    r = spider("10.1.0.0/24", max_depth=5, scope="10.0.0.0/8", stop_event=stop)
    assert r["stopped"] and fake_net == []


def test_spider_stops_mid_crawl(fake_net):
    from explotica.discovery.network_spider import spider
    stop = threading.Event()

    def progress(msg):
        if len(fake_net) >= 2:
            stop.set()
    r = spider("10.1.0.0/24", max_depth=10, scope="10.0.0.0/8",
               stop_event=stop, progress=progress)
    assert r["stopped"] and 2 <= len(fake_net) <= 3


def test_spider_honours_shutdown_token(fake_net):
    from explotica.discovery.network_spider import spider
    shutdown.get_token().request("test")
    r = spider("10.1.0.0/24", max_depth=5, scope="10.0.0.0/8")
    assert r["stopped"] and fake_net == []


# ── TUI: `x` and quit know about the spider ─────────────────────────────
def test_tui_stop_key_and_quit_cover_the_spider(tmp_path, monkeypatch):
    pytest.importorskip("textual")
    import asyncio
    from explotica.ui import tui
    monkeypatch.setenv("EXPLOTICA_TUI_CONFIG", str(tmp_path / "actions.json"))
    monkeypatch.chdir(tmp_path)
    app = tui.ExploticaTUI(None, None, scans_dir=str(tmp_path / "scans"))

    async def go():
        async with app.run_test(size=(120, 40)) as pilot:
            stop = threading.Event()
            app._spider_stop = stop
            assert app.spider_running()
            await app.action_quit()           # must ask, not exit
            await pilot.pause(0.2)
            assert app.is_running and type(app.screen).__name__ == "ConfirmModal"
            app.screen.dismiss(False)
            await pilot.pause(0.1)
            app.action_stop_scan()            # `x` stops the spider
            assert stop.is_set() and not app.spider_running()
            app.shutdown_children()
    asyncio.run(go())
