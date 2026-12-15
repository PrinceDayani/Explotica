"""Plugin/extension system — entry-point based external probe loading.

How third parties add probes:

  # In their package's pyproject.toml:
  [project.entry-points."explotica.probes"]
  myprobe = "my_package.my_module:MyProbe"

  # MyProbe class implements:
  class MyProbe:
      name = "my-probe"
      ports = (8888,)          # ports this probe applies to
      def probe(self, host, port, timeout=3.0) -> dict | None: ...

This module discovers + loads them at scan start. Built-in probes can
also be registered via register_probe() for internal extension.
"""

from __future__ import annotations

import importlib.metadata
import logging
from typing import Optional, Protocol

log = logging.getLogger(__name__)


class ProbePlugin(Protocol):
    """Duck-typed interface for probe plugins."""
    name: str
    ports: tuple[int, ...]
    def probe(self, host: str, port: int, timeout: float = 3.0) -> Optional[dict]: ...


class ReportPlugin(Protocol):
    """Duck-typed interface for report-writer plugins."""
    name: str
    def write(self, scan_result, output_path: str) -> str: ...


# Registry
_probe_plugins: dict[str, ProbePlugin] = {}
_report_plugins: dict[str, ReportPlugin] = {}
_probe_port_index: dict[int, list[ProbePlugin]] = {}


def register_probe(plugin: ProbePlugin) -> None:
    """Register a probe plugin (for built-ins or programmatic use).
    Re-registering a name replaces it (no duplicate port-index entries)."""
    old = _probe_plugins.get(plugin.name)
    if old is not None:
        for port in getattr(old, "ports", ()):
            lst = _probe_port_index.get(port, [])
            if old in lst:
                lst.remove(old)
    _probe_plugins[plugin.name] = plugin
    for port in plugin.ports:
        _probe_port_index.setdefault(port, []).append(plugin)
    log.info("registered probe plugin: %s (ports: %s)",
             plugin.name, plugin.ports)


def register_report(plugin: ReportPlugin) -> None:
    _report_plugins[plugin.name] = plugin
    log.info("registered report plugin: %s", plugin.name)


def _trusted_roots() -> list:
    """Directories a plugin's distribution must live in: the interpreter's
    site-packages (system, venv, user). NOT sys.path in general — that
    includes the current working directory under `python -m`, so a planted
    `*.dist-info/entry_points.txt` in CWD would otherwise run on discovery.
    """
    import site
    import sysconfig
    from pathlib import Path
    roots = set()
    for key in ("purelib", "platlib"):
        try:
            roots.add(Path(sysconfig.get_paths()[key]).resolve())
        except (KeyError, OSError):
            pass
    try:
        roots.update(Path(x).resolve() for x in site.getsitepackages())
    except (AttributeError, OSError):
        pass
    try:
        roots.add(Path(site.getusersitepackages()).resolve())
    except (AttributeError, OSError):
        pass
    return sorted(roots)


def _is_trusted(ep) -> bool:
    from pathlib import Path
    dist = getattr(ep, "dist", None)
    if dist is None:
        return False
    try:
        where = Path(dist.locate_file("")).resolve()
    except (OSError, TypeError, ValueError):
        return False
    for root in _trusted_roots():
        try:
            where.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _entry_points(group: str) -> list:
    try:
        return list(importlib.metadata.entry_points(group=group))
    except TypeError:  # Python < 3.10
        return list(importlib.metadata.entry_points().get(group, []))


def list_plugins() -> dict[str, list[dict]]:
    """Describe installed plugins WITHOUT importing them (safe to call from
    a UI). Each entry: {name, value, dist, trusted}."""
    out: dict[str, list[dict]] = {"probes": [], "reports": []}
    for group, key in (("explotica.probes", "probes"), ("explotica.reports", "reports")):
        for ep in _entry_points(group):
            dist = getattr(ep, "dist", None)
            out[key].append({"name": ep.name, "value": ep.value,
                             "dist": getattr(dist, "name", None) if dist else None,
                             "trusted": _is_trusted(ep)})
    return out


def discover_plugins() -> dict[str, list[str]]:
    """Load plugins from the `explotica.probes` / `explotica.reports` entry
    points of distributions installed in site-packages. Entry points found
    elsewhere on sys.path (e.g. the current directory) are skipped with a
    warning. Returns {group: [loaded plugin names]}; idempotent.
    """
    loaded: dict[str, list[str]] = {"probes": [], "reports": []}
    for group, key, register in (("explotica.probes", "probes", register_probe),
                                 ("explotica.reports", "reports", register_report)):
        for ep in _entry_points(group):
            if not _is_trusted(ep):
                log.warning("skipping plugin %s: its distribution is not "
                            "installed in site-packages", ep.name)
                continue
            try:
                cls = ep.load()
                register(cls() if callable(cls) else cls)
                loaded[key].append(ep.name)
            except Exception as e:  # noqa: BLE001
                log.warning("failed to load %s plugin %s: %s", key, ep.name, e)
    if loaded["probes"] or loaded["reports"]:
        log.info("plugin discovery: %d probe(s), %d report(s)",
                 len(loaded["probes"]), len(loaded["reports"]))
    return loaded


def probes_for_port(port: int) -> list[ProbePlugin]:
    """Return all probe plugins applicable to a given port."""
    return _probe_port_index.get(port, [])


def all_probes() -> list[ProbePlugin]:
    return list(_probe_plugins.values())


def get_report(name: str) -> Optional[ReportPlugin]:
    return _report_plugins.get(name)


def all_reports() -> list[ReportPlugin]:
    return list(_report_plugins.values())


def run_probe_plugins(host: str, port: int, timeout: float = 3.0) -> dict:
    """Run all probes registered for this port; collect results by plugin name."""
    out: dict = {}
    for plugin in probes_for_port(port):
        try:
            r = plugin.probe(host, port, timeout=timeout)
            if r:
                out[plugin.name] = r
        except Exception as e:
            log.debug("probe plugin %s failed: %s", plugin.name, e)
    return out


# Example skeleton plugin (used as a template)
class ExampleProbe:
    """Template you can copy to write your own probe plugin."""
    name = "example"
    ports = (12345,)

    def probe(self, host: str, port: int,
              timeout: float = 3.0) -> Optional[dict]:
        # Replace with real probe logic.
        import socket
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.close()
            return {"detected": True, "note": "example probe placeholder"}
        except OSError:
            return None
