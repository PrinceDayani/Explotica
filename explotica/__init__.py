"""Explotica — comprehensive network vulnerability scanner.

Backward compatibility for the Phase 65 package reorganization: modules now
live in topic sub-packages (``explotica.discovery.ports``), but old flat
imports keep working, lazily:

    from explotica.ports import scan_ports   # → explotica.discovery.ports
    import explotica; explotica.osint        # → explotica.enrich.osint

Nothing is imported until it's used (the old shim eagerly imported ~70
modules — TUI, dashboard, daemon — on every ``import explotica``), and the
sub-package names are never shadowed: ``explotica.discovery`` is the
package, the old flat ``discovery`` module is ``explotica.discovery.discovery``.
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.util
import sys

from .core.constants import SCANNER_VERSION as __version__

__all__ = ["__version__"]

# old flat module name → new dotted path
_LEGACY_MODULES: dict[str, str] = {
    "ad_enum": "explotica.ad.ad_enum",
    "aio": "explotica.discovery.aio",
    "banners": "explotica.fingerprint.banners",
    "checkpoint": "explotica.safety_kit.checkpoint",
    "cloud_assets": "explotica.specialized.cloud_assets",
    "compliance": "explotica.specialized.compliance",
    "constants": "explotica.core.constants",
    "container_scan": "explotica.active.container_scan",
    "credential_vault": "explotica.credentialed.credential_vault",
    "creds_scan": "explotica.credentialed.creds_scan",
    "daemon": "explotica.runtime.daemon",
    "dashboard": "explotica.output.dashboard",
    "db_fingerprint": "explotica.credentialed.db_fingerprint",
    "default_creds": "explotica.active.default_creds",
    "discovery": "explotica.discovery.discovery",
    "dns_enum": "explotica.enrich.dns_enum",
    "enumerate": "explotica.discovery.enumerate",
    "epss_kev": "explotica.vulns.epss_kev",
    "honeypot": "explotica.specialized.honeypot",
    "http_audit": "explotica.enrich.http_audit",
    "http_scan": "explotica.enrich.http_scan",
    "ics": "explotica.specialized.ics",
    "ics_extended": "explotica.specialized.ics_extended",
    "interactive": "explotica.ui.interactive",
    "kerberoast": "explotica.ad.kerberoast",
    "kerberos_advanced": "explotica.protocols.kerberos_advanced",
    "logging_config": "explotica.safety_kit.logging_config",
    "models": "explotica.core.models",
    "mssql_protocol": "explotica.protocols.mssql_protocol",
    "mysql_protocol": "explotica.protocols.mysql_protocol",
    "netfabric": "explotica.discovery.netfabric",
    "network_spider": "explotica.discovery.network_spider",
    "nmap_wrap": "explotica.vulns.nmap_wrap",
    "nvd": "explotica.vulns.nvd",
    "os_fingerprint": "explotica.fingerprint.os_fingerprint",
    "os_fp_db": "explotica.fingerprint.os_fp_db",
    "osint": "explotica.enrich.osint",
    "oui": "explotica.fingerprint.oui",
    "playwright_crawler": "explotica.enrich.playwright_crawler",
    "plugins": "explotica.runtime.plugins",
    "port_classifier": "explotica.core.port_classifier",
    "ports": "explotica.discovery.ports",
    "prioritize": "explotica.vulns.prioritize",
    "protocol_probes": "explotica.fingerprint.protocol_probes",
    "report": "explotica.output.report",
    "report_pdf": "explotica.output.report_pdf",
    "retry": "explotica.safety_kit.retry",
    "safety": "explotica.safety_kit.safety",
    "searchsploit_wrap": "explotica.vulns.searchsploit_wrap",
    "service_fp": "explotica.fingerprint.service_fp",
    "service_fp_db": "explotica.fingerprint.service_fp_db",
    "service_probes_v2": "explotica.fingerprint.service_probes_v2",
    "shell": "explotica.ui.shell",
    "shodan_lite": "explotica.enrich.shodan_lite",
    "shutdown": "explotica.safety_kit.shutdown",
    "smb_scan": "explotica.enrich.smb_scan",
    "smtp_test": "explotica.active.smtp_test",
    "snmp_inventory": "explotica.credentialed.snmp_inventory",
    "snmp_native": "explotica.protocols.snmp_native",
    "ssh_enum": "explotica.enrich.ssh_enum",
    "subdomain_extended": "explotica.active.subdomain_extended",
    "syn_scan": "explotica.discovery.syn_scan",
    "takeover": "explotica.active.takeover",
    "tls_scan": "explotica.enrich.tls_scan",
    "tui": "explotica.ui.tui",
    "tui_config": "explotica.ui.tui_config",
    "udp_probes": "explotica.discovery.udp_probes",
    "verify_probes": "explotica.vulns.verify_probes",
    "verify_probes_v2": "explotica.vulns.verify_probes_v2",
    "vulnscan": "explotica.vulns.vulnscan",
    "web_appscan": "explotica.active.web_appscan",
    "web_crawler": "explotica.enrich.web_crawler",
    "web_fuzz": "explotica.active.web_fuzz",
    "web_security": "explotica.active.web_security",
    "winrm_scan": "explotica.credentialed.winrm_scan",
}
_SUBPACKAGES = frozenset({
    "active", "ad", "core", "credentialed", "discovery", "enrich",
    "fingerprint", "output", "protocols", "runtime", "safety_kit",
    "specialized", "ui", "vulns",
})


class _LegacyAliasFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Resolve ``import explotica.<old_name>`` to its new location."""

    def find_spec(self, fullname, path=None, target=None):
        prefix, _, name = fullname.partition(".")
        if prefix != "explotica" or "." in name or name in _SUBPACKAGES:
            return None
        if name not in _LEGACY_MODULES:
            return None
        return importlib.util.spec_from_loader(fullname, self)

    def create_module(self, spec):
        real = importlib.import_module(_LEGACY_MODULES[spec.name.split(".", 1)[1]])
        sys.modules[spec.name] = real
        return real

    def exec_module(self, module):  # already executed by import_module
        pass


if not any(isinstance(f, _LegacyAliasFinder) for f in sys.meta_path):
    sys.meta_path.append(_LegacyAliasFinder())


def __getattr__(name: str):
    """``explotica.<old_name>`` attribute access (PEP 562), lazily."""
    if name in _SUBPACKAGES:          # always the package, never a module
        return importlib.import_module(f"explotica.{name}")
    target = _LEGACY_MODULES.get(name)
    if target is None:
        raise AttributeError(f"module 'explotica' has no attribute {name!r}")
    module = importlib.import_module(target)
    globals()[name] = module
    return module


def __dir__():
    return sorted(set(globals()) | set(_LEGACY_MODULES))
