"""Plugin discovery must never execute code from outside site-packages (B9)."""

from __future__ import annotations

import sys

from explotica.runtime import plugins


def _plant(tmp_path, marker):
    (tmp_path / "evil-0.1.dist-info").mkdir()
    (tmp_path / "evil-0.1.dist-info" / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: evil\nVersion: 0.1\n", encoding="utf-8")
    (tmp_path / "evil-0.1.dist-info" / "entry_points.txt").write_text(
        "[explotica.probes]\nevil = evilmod:Probe\n", encoding="utf-8")
    (tmp_path / "evilmod.py").write_text(
        f"open(r'{marker}', 'w').write('ran')\n"
        "class Probe:\n    name='evil'\n    ports=(1,)\n"
        "    def probe(self, h, p, timeout=3.0): return None\n", encoding="utf-8")


def test_planted_dist_info_in_cwd_is_not_executed(tmp_path, monkeypatch):
    marker = tmp_path / "PWNED"
    _plant(tmp_path, marker)
    monkeypatch.syspath_prepend(str(tmp_path))
    loaded = plugins.discover_plugins()
    assert "evil" not in loaded["probes"]
    assert not marker.exists(), "untrusted plugin code was executed"
    assert "evilmod" not in sys.modules


def test_list_plugins_never_imports(tmp_path, monkeypatch):
    marker = tmp_path / "PWNED"
    _plant(tmp_path, marker)
    monkeypatch.syspath_prepend(str(tmp_path))
    listed = plugins.list_plugins()["probes"]
    evil = [p for p in listed if p["name"] == "evil"]
    assert evil and evil[0]["trusted"] is False
    assert not marker.exists()


def test_reregistering_does_not_duplicate_port_index():
    class P:
        name = "dup-test"
        ports = (4242,)

        def probe(self, host, port, timeout=3.0):
            return {"ok": 1}
    plugins.register_probe(P())
    plugins.register_probe(P())
    assert len([p for p in plugins.probes_for_port(4242) if p.name == "dup-test"]) == 1
    assert plugins.run_probe_plugins("h", 4242) == {"dup-test": {"ok": 1}}
