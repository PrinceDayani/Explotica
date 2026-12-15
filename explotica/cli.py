"""CLI entry point — pretty terminal output via rich, JSON export via --json."""

from __future__ import annotations

import argparse
import json
import logging
from typing import Optional
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape as _esc
from rich.progress import (BarColumn, Progress, SpinnerColumn, TextColumn,
                            TimeElapsedColumn)
from rich.table import Table
from rich.text import Text

from . import __version__
from .core.hostkey import host_sort_key
from .core.models import ScanResult
from .core.stdio import ensure_utf8_stdio
from .discovery.ports import TOP_100_PORTS
from .scanner import run_scan

log = logging.getLogger(__name__)


def _parse_ssh_creds(creds_str: str, key_filename: str = None) -> dict:
    """Parse `user:password` (or just `user` with key) for credentialed scan."""
    if ":" in creds_str:
        user, password = creds_str.split(":", 1)
    else:
        user = creds_str
        password = None
    return {
        "username": user,
        "password": password,
        "key_filename": key_filename,
    }


def _parse_ad_creds(args) -> "dict | None":
    """Build the ad_credentials dict for Phase 70 credentialed AD audits.

    Returns None unless --ad-creds is supplied AND at least one audit flag is
    set, so we never attempt an authenticated bind the user didn't ask for.
    """
    if not getattr(args, "ad_creds", None):
        return None
    if not (args.bloodhound or args.adcs_audit or args.ticket_risk):
        return None
    creds = args.ad_creds
    if ":" in creds:
        user, password = creds.split(":", 1)
    else:
        user, password = creds, ""
    return {
        "user": user,
        "password": password,
        "dc": getattr(args, "ad_dc", None),
        "ssl": bool(getattr(args, "ad_ssl", False)),
        "out": getattr(args, "bloodhound_out", "bloodhound_explotica.zip"),
    }


def _parse_winrm_creds(creds_str: str, transport: str = "ntlm") -> dict:
    """Parse user:password for WinRM credentialed scan."""
    if ":" in creds_str:
        user, password = creds_str.split(":", 1)
    else:
        user, password = creds_str, ""
    return {"username": user, "password": password, "transport": transport}

console = Console()


# ── Phase 61: helpers for new CLI options ──────────────────────────────
def _resolve_db_credentials(args):
    """Resolve --db-creds and/or --use-cred-vault into the form expected
    by scanner.run_scan(db_credentials=...).

    --db-creds is a comma-separated 'product:user:pass' list.
    --use-cred-vault loads from credential_vault and returns VaultProfile.
    """
    if getattr(args, "use_cred_vault", False):
        try:
            from .credentialed.credential_vault import get_profile
            return get_profile()
        except Exception:
            pass
    raw = getattr(args, "db_creds", None)
    if not raw:
        return None
    parsed: dict[str, dict] = {}
    for entry in raw.split(","):
        parts = entry.split(":", 2)
        if len(parts) >= 2:
            product = parts[0].strip()
            user = parts[1].strip()
            password = parts[2].strip() if len(parts) > 2 else ""
            parsed[product] = {"user": user, "password": password}
    return parsed


def _load_wordlist(path: Optional[str]) -> Optional[list[str]]:
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except OSError as e:
        log.warning("could not read wordlist %s: %s", path, e)
        return None


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec: 'all', 'top1000', 'top100', or a comma list of
    ports and ranges ('22,80,443', '1-1024', '22,8000-8100').

    Raises ValueError with a human-readable message for anything invalid:
    empty items, reversed ranges, or ports outside 1-65535. Duplicates are
    removed, first occurrence wins.
    """
    from .core.port_lists import ALL_PORTS, TOP_1000_PORTS
    spec = (spec or "").strip().lower()
    if spec == "top100":
        return list(TOP_100_PORTS)
    if spec == "top1000":
        return list(TOP_1000_PORTS)
    if spec == "all":
        return list(ALL_PORTS)
    if not spec:
        raise ValueError("empty port specification")
    out: list[int] = []
    seen: set[int] = set()

    def _port(text: str) -> int:
        text = text.strip()
        if not text.isdigit():
            raise ValueError(f"'{text}' is not a port number")
        n = int(text)
        if not 1 <= n <= 65535:
            raise ValueError(f"port {n} is outside 1-65535")
        return n

    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            raise ValueError(f"empty item in '{spec}' (stray comma?)")
        if "-" in chunk:
            lo_s, hi_s = chunk.split("-", 1)
            if not lo_s.strip() or not hi_s.strip():
                raise ValueError(f"incomplete range '{chunk}'")
            lo, hi = _port(lo_s), _port(hi_s)
            if lo > hi:
                raise ValueError(f"reversed range '{chunk}' (did you mean {hi}-{lo}?)")
            rng = range(lo, hi + 1)
        else:
            rng = (_port(chunk),)
        for n in rng:
            if n not in seen:
                seen.add(n)
                out.append(n)
    return out


# ── Argparse value types (bounds-checked) ───────────────────────────────
def _positive_int(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not an integer")
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1 (got {n})")
    return n


def _nonneg_int(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not an integer")
    if n < 0:
        raise argparse.ArgumentTypeError(f"must be >= 0 (got {n})")
    return n


def _positive_float(text: str) -> float:
    try:
        f = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a number")
    if not f > 0:
        raise argparse.ArgumentTypeError(f"must be > 0 (got {f})")
    return f


def _port_number(text: str) -> int:
    n = _positive_int(text)
    if n > 65535:
        raise argparse.ArgumentTypeError(f"port {n} is outside 1-65535")
    return n


# ── Presets ─────────────────────────────────────────────────────────────
FULL_COVERAGE_FLAGS = (
    "vuln_scan", "deep", "use_nmap", "use_searchsploit", "rich_intel",
    "epss_kev", "unmask", "udp_probe", "web_crawl", "shodan", "ssh_enum",
    "dns_enum", "service_intel", "http_audit", "osint", "netfabric",
    "async_io", "honeypot_check", "web_security", "ics", "prioritize",
    "os_fp_db", "verify_cves", "verify_cves_v2",
)

ALL_THE_THINGS_EXTRA = (
    "check_default_creds", "check_takeover", "smtp_audit", "web_fuzz",
    "web_appscan", "jwt_crack", "graphql_audit", "dom_xss", "idor_test",
    "subdomain_enum", "container_scan", "db_fingerprint", "snmp_inventory",
)

_SPEED_TIERS = {
    # tier: (workers, port_timeout, banner_timeout)
    None: (16, 0.4, 1.0),
    "aggressive": (128, 0.25, 0.7),
    "ultra": (256, 0.15, 0.5),
    "turbo": (384, 0.08, 0.3),
}


def apply_presets(args) -> tuple[list[str], list[str]]:
    """Expand presets into explicit flags, fill speed defaults, then apply
    --safe-mode. Mutates `args`. Returns (messages, safe_mode_cleared).

    Explicit user values always win: speed tiers only fill --workers /
    --port-timeout / --banner-timeout / -p when the user didn't set them.
    Safe-mode runs LAST so no preset can re-enable an intrusive check.
    """
    msgs: list[str] = []
    # UDP tuning/evasion flags tune a UDP scan, so the scan must be on.
    if (getattr(args, "udp_full", False) or getattr(args, "udp_raw", False)
            or getattr(args, "udp_source_port", None)
            or getattr(args, "udp_data_length", 0)
            or getattr(args, "udp_decoys", None)
            or getattr(args, "udp_fragment", False)):
        args.udp_probe = True

    if getattr(args, "all_the_things", False):
        args.full_coverage = True
    if getattr(args, "full_coverage", False):
        for dest in FULL_COVERAGE_FLAGS:
            setattr(args, dest, True)
        if getattr(args, "compliance", None) is None:
            args.compliance = "cis"
        args.aggressive = True
        if getattr(args, "ports", None) is None:
            args.ports = "top1000"
        msgs.append("[bold magenta]--full-coverage:[/bold magenta] enabling "
                    + " ".join("--" + d.replace("_", "-") for d in FULL_COVERAGE_FLAGS)
                    + f" --compliance {args.compliance} --aggressive "
                    + f"(ports={args.ports})")
    if getattr(args, "all_the_things", False):
        for dest in ALL_THE_THINGS_EXTRA:
            setattr(args, dest, True)
        msgs.append("[bold red]⚠ --all-the-things:[/bold red] also enabling "
                    + " ".join("--" + d.replace("_", "-") for d in ALL_THE_THINGS_EXTRA)
                    + ". ENSURE AUTHORIZED ENGAGEMENT.")
    if getattr(args, "ports", None) is None:
        args.ports = "all"

    # Modules that only consume another module's output: turn the producer
    # on instead of silently producing nothing.
    for consumer, producer in (("idor_test", "web_crawl"),
                               ("web_security", "rich_intel"),
                               ("check_takeover", "dns_enum")):
        if getattr(args, consumer, False) and not getattr(args, producer, False):
            setattr(args, producer, True)
            msgs.append(f"[dim]--{consumer.replace('_', '-')} needs "
                        f"--{producer.replace('_', '-')}; enabled it.[/dim]")

    if getattr(args, "turbo", False):
        args.ultra = args.aggressive = True
        tier = "turbo"
    elif getattr(args, "ultra", False):
        args.aggressive = True
        tier = "ultra"
    elif getattr(args, "aggressive", False):
        tier = "aggressive"
    else:
        tier = None
    workers, port_t, banner_t = _SPEED_TIERS[tier]
    if getattr(args, "workers", None) is None:
        args.workers = workers
    if getattr(args, "port_timeout", None) is None:
        args.port_timeout = port_t
    if getattr(args, "banner_timeout", None) is None:
        args.banner_timeout = banner_t
    if tier:
        msgs.append(f"[yellow]--{tier}:[/yellow] workers={args.workers}, "
                    f"port_timeout={args.port_timeout}s, "
                    f"banner_timeout={args.banner_timeout}s")

    cleared: list[str] = []
    if getattr(args, "safe_mode", False):
        from .safety_kit.safety import apply_safe_mode_to_args
        cleared = apply_safe_mode_to_args(args)
    return msgs, cleared


def active_checks_for_argv(argv: list[str]) -> list[str]:
    """Which ACTIVE/INTRUSIVE checks would `explotica <argv>` run?

    Front-ends that spawn a child scan (TUI, shell, web dashboard, daemon)
    call this to show their own authorization dialog, then pass --yes to the
    child (whose stdin is closed). Uses the CLI's own parser + preset rules,
    so it can't drift from what the scan actually does.
    Raises ValueError when argv doesn't parse.
    """
    import contextlib
    import io
    from .safety_kit.safety import classify_args_risk
    parser = build_parser()
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            args = parser.parse_args(list(argv))
    except SystemExit:
        raise ValueError(err.getvalue().strip().splitlines()[-1]
                         if err.getvalue().strip() else "invalid arguments")
    apply_presets(args)
    return classify_args_risk(args)[1]


def _build_udp_evasion(args):
    decoys = getattr(args, "udp_decoys", None)
    if not (getattr(args, "udp_source_port", None) or getattr(args, "udp_data_length", 0)
            or decoys or getattr(args, "udp_fragment", False)):
        return None
    from .discovery.udp_scan import Evasion
    return Evasion(
        source_port=getattr(args, "udp_source_port", None),
        data_length=getattr(args, "udp_data_length", 0) or 0,
        decoys=tuple(x.strip() for x in decoys.split(",") if x.strip()) if decoys else (),
        fragment=getattr(args, "udp_fragment", False),
    )


LARGE_TARGET_ADDRESSES = 65536


def target_size(target: str) -> tuple[int, int]:
    """(total addresses, largest IPv6 block) for a target spec. Names = 1."""
    import ipaddress
    from .safety_kit.safety import Scope
    total = 0
    v6_max = 0
    for piece in Scope.split_target(target):
        try:
            net = ipaddress.ip_network(piece, strict=False)
        except ValueError:
            total += 1
            continue
        total += net.num_addresses
        if net.version == 6:
            v6_max = max(v6_max, net.num_addresses)
    return total, v6_max


_SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "cyan",
    "NONE":     "dim",
    "UNKNOWN":  "dim",
}


def render_result(result: ScanResult, show_vulns: bool = False) -> Table:
    table = Table(
        title=f"Explotica scan — {result.target}",
        caption=f"{len(result.hosts)} host(s) in {result.duration_s:.2f}s",
        show_lines=True,
    )
    table.add_column("IP", style="cyan", no_wrap=True)
    table.add_column("Hostname")
    table.add_column("MAC", style="dim")
    table.add_column("Vendor")
    table.add_column("Open ports / services", overflow="fold")
    if show_vulns:
        table.add_column("Vulns (top CVEs)", overflow="fold")

    for host in sorted(result.hosts, key=host_sort_key):
        ports_cell = Text()
        vulns_cell = Text()
        # Phase 56: rendered table shows only open ports by default to avoid
        # 65k-row tables. Closed/filtered counts shown as summary. Full data
        # is still in JSON output.
        open_ports = [p for p in host.ports if p.state == "open"]
        closed_count = sum(1 for p in host.ports if p.state == "closed")
        filtered_count = sum(1 for p in host.ports if p.state == "filtered")
        for p in open_ports:
            label = f"{p.number}"
            if p.service:
                # iana_guess=True means "we're labeling it but it's just a hint"
                if p.iana_guess:
                    label += f"/{p.service}?"
                else:
                    label += f"/{p.service}"
            ports_cell.append(label + " ", style="bold green")
            if p.product_name and p.product_version:
                ports_cell.append(
                    f"[{p.product_name} {p.product_version}] ", style="bold yellow"
                )
            if p.banner:
                ports_cell.append(f"({p.banner[:60]})\n", style="dim")
            else:
                ports_cell.append("\n")

            # Tech stack labels show up in the ports cell
            if p.tech_stack:
                ports_cell.append(
                    f"  tech: {', '.join(p.tech_stack[:4])}\n", style="cyan"
                )
            # TLS issues
            if p.tls_info and p.tls_info.get("issues"):
                for iss in p.tls_info["issues"][:2]:
                    ports_cell.append(f"  ⚠ TLS: {iss}\n", style="bold yellow")
            # HTTP sensitive paths
            if p.http_info:
                paths = p.http_info.get("paths_found", [])
                if paths:
                    sample = ", ".join(
                        f"{x['path']}({x['status']})" for x in paths[:3]
                    )
                    ports_cell.append(f"  paths: {sample}\n", style="dim cyan")
                if p.http_info.get("title"):
                    ports_cell.append(
                        f"  title: {p.http_info['title'][:60]}\n", style="dim"
                    )
            # SMB findings
            if p.smb_info and p.smb_info.get("recommendations"):
                for rec in p.smb_info["recommendations"][:2]:
                    ports_cell.append(f"  ⚠ SMB: {rec}\n", style="bold yellow")
            # SSH algorithm enum
            if p.ssh_info:
                lib = p.ssh_info.get("library_hint", "?")
                ports_cell.append(f"  SSH lib: {lib}\n", style="dim cyan")
                if p.ssh_info.get("issues"):
                    for iss in p.ssh_info["issues"][:2]:
                        ports_cell.append(f"  ⚠ SSH: {iss}\n", style="bold yellow")
            # Service intel — RDP NTLM, Docker, k8s, ES, Mongo etc.
            if p.service_intel:
                si = p.service_intel
                if si.get("ntlm_av_pairs"):
                    av = si["ntlm_av_pairs"]
                    dom = av.get("dns_domain_name") or av.get("netbios_domain_name")
                    cn = av.get("dns_computer_name") or av.get("netbios_computer_name")
                    osv = si.get("os_version", "")
                    ports_cell.append(
                        f"  RDP NTLM: {cn or '?'}@{dom or '?'} {osv}\n",
                        style="bold magenta"
                    )
                if si.get("repositories"):
                    ports_cell.append(
                        f"  Docker repos: {', '.join(si['repositories'][:5])}\n",
                        style="bold red"
                    )
                if si.get("indices"):
                    ports_cell.append(
                        f"  ES indices: {len(si['indices'])} ({', '.join(si['indices'][:3])})\n",
                        style="bold red"
                    )
                if si.get("databases"):
                    ports_cell.append(
                        f"  Mongo DBs: {', '.join(si['databases'][:5])}\n",
                        style="bold red"
                    )
                if si.get("gitVersion"):
                    ports_cell.append(
                        f"  k8s {si['gitVersion']}\n", style="cyan"
                    )
                if si.get("anonymous_bind") == "allowed":
                    ports_cell.append(
                        "  LDAP: anonymous bind ALLOWED\n", style="bold red"
                    )
                if si.get("monlist_responded"):
                    ports_cell.append(
                        f"  NTP monlist: amp ratio {si.get('amp_ratio', '?')}x\n",
                        style="bold yellow"
                    )
            # HTTP audit findings
            if p.http_audit_info:
                ai = p.http_audit_info
                if ai.get("cors", {}).get("severity"):
                    ports_cell.append(
                        f"  ⚠ CORS {ai['cors']['severity']}: {ai['cors'].get('note', '')[:80]}\n",
                        style="bold red"
                    )
                if ai.get("graphql"):
                    ports_cell.append(
                        f"  ⚠ GraphQL introspection enabled: "
                        f"{ai['graphql'].get('type_count', 0)} types\n",
                        style="bold red"
                    )
                if ai.get("wordpress"):
                    ports_cell.append(
                        f"  ⚠ WP users exposed: {ai['wordpress'].get('count', 0)}\n",
                        style="bold red"
                    )
                methods = ai.get("methods", {}).get("risky_methods_summary", [])
                if methods:
                    ports_cell.append(
                        f"  Risky HTTP methods: {', '.join(methods)}\n",
                        style="yellow"
                    )
            # Web crawl summary
            if p.crawl_info:
                ci = p.crawl_info
                ports_cell.append(
                    f"  crawl: {ci.get('total_pages', 0)} page(s), "
                    f"{len(ci.get('api_endpoints_found', []))} API endpoint(s), "
                    f"{len(ci.get('forms', []))} form(s)\n",
                    style="dim cyan"
                )
                # Show top 3 API endpoints
                for ep in (ci.get("api_endpoints_found") or [])[:3]:
                    ports_cell.append(f"    {ep}\n", style="dim")

            if show_vulns:
                # Sort by KEV first, then EPSS/CVSS
                sorted_cves = sorted(
                    p.cves,
                    key=lambda c: (
                        not c.in_kev,
                        -(c.epss_score or 0),
                        -(c.cvss or 0),
                    ),
                )
                if sorted_cves:
                    # Top 3 CVEs per port, prioritized
                    for cve in sorted_cves[:3]:
                        style = _SEVERITY_STYLE.get(cve.severity, "white")
                        score = f"{cve.cvss:.1f}" if cve.cvss is not None else "?"
                        markers = []
                        if cve.in_kev:
                            markers.append("[bold red]KEV[/bold red]")
                        if cve.epss_score is not None and cve.epss_score >= 0.5:
                            markers.append(f"EPSS={cve.epss_score:.2f}")
                        marker_str = (" " + " ".join(markers)) if markers else ""
                        vulns_cell.append(
                            f"{cve.id} ({cve.severity} {score}){marker_str} @{p.number}\n",
                            style=style,
                        )
                    if len(sorted_cves) > 3:
                        vulns_cell.append(
                            f"+{len(sorted_cves) - 3} more @{p.number}\n", style="dim"
                        )
                if p.exploits:
                    # Up to 3 exploits per port
                    for ex in p.exploits[:3]:
                        edb = f"EDB-{ex.edb_id}" if ex.edb_id else "exploit"
                        vulns_cell.append(
                            f"💥 {edb}: {ex.title[:60]} @{p.number}\n",
                            style="bold magenta",
                        )
                    if len(p.exploits) > 3:
                        vulns_cell.append(
                            f"+{len(p.exploits) - 3} more exploits @{p.number}\n",
                            style="dim",
                        )

        # Augment hostname column with OS hint when we have it.
        # hostname / SNMP sysDescr are attacker-influenced — escape them so a
        # crafted value can't inject Rich markup or raise MarkupError mid-render.
        host_display = _esc(host.hostname) if host.hostname else "-"
        if host.os_hint:
            host_display = (
                f"{host_display}\n"
                f"[dim]OS: {host.os_hint['os_family']} "
                f"({host.os_hint['hops_estimate']}h, TTL={host.ttl})[/dim]"
            )
        if host.udp_services:
            udp_summary: list[str] = []
            if host.udp_services.get("snmp"):
                sd = _esc(host.udp_services["snmp"].get("sysDescr", "")[:40])
                udp_summary.append(f"SNMP ({sd})" if sd else "SNMP")
            if host.udp_services.get("mdns"):
                svcs = host.udp_services["mdns"].get("services", [])
                udp_summary.append(f"mDNS({len(svcs)})")
            if host.udp_services.get("ssdp"):
                udp_summary.append("SSDP/UPnP")
            if host.udp_services.get("netbios"):
                ns = host.udp_services["netbios"].get("names", [])
                udp_summary.append(f"NetBIOS({len(ns)})")
            # Phase 69: surface the newly-discovered UDP services too.
            _udp_labels = {
                "ntp": "NTP", "dns": "DNS", "ike": "IKE/VPN", "ipmi": "IPMI",
                "rpcbind": "RPC", "stun": "STUN", "sip": "SIP",
                "memcached": "memcached", "mssql-browser": "MSSQL-browser",
                "coap": "CoAP", "bacnet": "BACnet", "chargen": "chargen",
                "llmnr": "LLMNR", "ubiquiti": "Ubiquiti", "a2s": "GameServer",
                "mumble": "Mumble", "ws-discovery": "WS-Discovery",
            }
            for _key, _label in _udp_labels.items():
                if host.udp_services.get(_key):
                    udp_summary.append(_label)
            if udp_summary:
                host_display += f"\n[dim cyan]UDP: {', '.join(udp_summary)}[/dim cyan]"
            # Security findings raised by the UDP parsers (high signal).
            _findings = [v["finding"] for v in host.udp_services.values()
                         if isinstance(v, dict) and v.get("finding")]
            for _f in _findings[:6]:
                host_display += f"\n[yellow]  [!] UDP: {_esc(str(_f))}[/yellow]"

        # Phase 56: closed + filtered summary in dim italics so the user can
        # see them without flooding the table
        if closed_count or filtered_count:
            tail = []
            if closed_count:
                tail.append(f"{closed_count} closed")
            if filtered_count:
                tail.append(f"{filtered_count} filtered")
            ports_cell.append(
                f"({', '.join(tail)})\n",
                style="dim italic",
            )

        row = [
            host.ip,
            host_display,
            host.mac or "-",
            host.vendor or "-",
            ports_cell or Text("-", style="dim"),
        ]
        if show_vulns:
            row.append(vulns_cell or Text("-", style="dim"))
        table.add_row(*row)
    return table


# Options whose value is a secret. Any of them may be given as `env:NAME` to
# read the value from the environment instead of the command line (argv is
# visible to every local user in the process list). Front-ends spawning a
# child scan pass secrets this way via childproc.spawn_scan(env_extra=...).
SECRET_OPTIONS = ("ssh_creds", "winrm_creds", "ad_creds", "db_creds",
                  "kube_token", "snmp_community", "web_login_creds")


def resolve_secret_args(args) -> Optional[str]:
    """Replace `env:NAME` secret values with the environment's value.
    Returns an error message if a referenced variable is missing."""
    import os
    for dest in SECRET_OPTIONS:
        val = getattr(args, dest, None)
        if isinstance(val, str) and val.startswith("env:"):
            name = val[4:]
            if name not in os.environ:
                return (f"--{dest.replace('_', '-')} refers to environment variable "
                        f"{name}, which is not set.")
            setattr(args, dest, os.environ[name])
    return None


def check_prerequisites(args) -> Optional[str]:
    """Flag combinations that would silently do nothing → a clear error."""
    if (args.bloodhound or args.adcs_audit or args.ticket_risk) and not args.ad_enum:
        return ("--bloodhound / --adcs-audit / --ticket-risk need --ad-enum DOMAIN "
                "(and --ad-creds USER:PASSWORD).")
    if (args.bloodhound or args.adcs_audit or args.ticket_risk) and not args.ad_creds:
        return "--bloodhound / --adcs-audit / --ticket-risk need --ad-creds USER:PASSWORD."
    if args.asrep_roast and not args.ad_enum:
        return "--asrep-roast needs --ad-enum DOMAIN."
    if args.ssh_key and not args.ssh_creds:
        return "--ssh-key needs --ssh-creds USER (the key's login name)."
    if getattr(args, "web_login_creds", None) and not getattr(args, "web_login", None):
        return "--web-login-creds needs --web-login URL."
    if getattr(args, "web_login", None) and not args.web_appscan:
        return "--web-login is used by --web-appscan; add --web-appscan."
    if args.resume and args.from_json:
        return "--resume and --from-json can't be combined."
    return None


_check_prerequisites = check_prerequisites   # backward-compatible alias


_MODULE_DESTS = (
    "vuln_scan", "deep", "use_nmap", "auto_fallback", "use_searchsploit",
    "rich_intel", "epss_kev", "unmask", "udp_probe", "web_crawl", "shodan",
    "ssh_enum", "dns_enum", "service_intel", "http_audit", "osint", "netfabric",
    "honeypot_check", "web_security", "ics", "prioritize", "check_default_creds",
    "check_takeover", "check_cloud", "ad_enum", "asrep_roast", "bloodhound",
    "adcs_audit", "ticket_risk", "smtp_audit", "os_fp_db", "verify_cves",
    "ssh_creds", "winrm_creds", "compliance", "verify_cves_v2", "jwt_crack",
    "graphql_audit", "dom_xss", "idor_test", "web_fuzz", "db_fingerprint",
    "snmp_inventory", "web_appscan", "container_scan", "subdomain_enum",
    "plugins",
)


def _requests_modules(args, web_flow=None) -> bool:
    """Did this invocation ask for any analysis module? (--from-json)"""
    return bool(web_flow) or any(getattr(args, d, None) for d in _MODULE_DESTS)


def _scan_kwargs(args, progress, udp_evasion, web_flow, ports) -> dict:
    """run_scan keyword arguments from parsed CLI args — shared by the live,
    --auto and --from-json branches so no branch can silently drop a flag."""
    web_login = None
    if getattr(args, "web_login", None):
        user, _, pw = (args.web_login_creds or "").partition(":")
        web_login = {"login_url": args.web_login, "username": user, "password": pw}
    return dict(
        use_arp=not args.no_arp,
        skip_discovery=args.no_ping,
        ports=ports,
        port_timeout=args.port_timeout,
        banner_timeout=args.banner_timeout,
        host_workers=args.workers,
        skip_banners=args.no_banners,
        vuln_scan=args.vuln_scan,
        deep=args.deep,
        use_nmap=args.use_nmap,
        auto_fallback=args.auto_fallback,
        use_searchsploit=args.use_searchsploit,
        rich_intel=args.rich_intel,
        epss_kev=args.epss_kev,
        unmask=args.unmask,
        udp_probe=args.udp_probe,
        udp_full=args.udp_full,
        udp_raw=args.udp_raw,
        udp_evasion=udp_evasion,
        web_crawl_enabled=args.web_crawl,
        shodan_enabled=args.shodan,
        ssh_enum_enabled=args.ssh_enum,
        dns_enum_enabled=args.dns_enum,
        service_intel_enabled=args.service_intel,
        http_audit_enabled=args.http_audit,
        osint_enabled=args.osint,
        netfabric_enabled=args.netfabric,
        async_io=args.async_io,
        syn_scan_enabled=args.syn_scan,
        honeypot_check=args.honeypot_check,
        web_security_check=args.web_security,
        ics_check=args.ics,
        prioritize_scores=args.prioritize,
        check_default_creds=args.check_default_creds,
        check_takeover=args.check_takeover,
        check_cloud=bool(args.check_cloud),
        cloud_keyword=args.check_cloud,
        ad_enum_domain=args.ad_enum,
        asrep_roast=args.asrep_roast,
        ad_credentials=_parse_ad_creds(args),
        bloodhound_collect=args.bloodhound,
        adcs_audit=args.adcs_audit,
        ticket_risk=args.ticket_risk,
        smtp_audit=args.smtp_audit,
        os_fp_db=args.os_fp_db,
        verify_cve_probes=args.verify_cves,
        credentialed_scan_enabled=bool(args.ssh_creds),
        ssh_credentials=(_parse_ssh_creds(args.ssh_creds, args.ssh_key)
                         if args.ssh_creds else None),
        winrm_credentialed=bool(args.winrm_creds),
        winrm_credentials=(_parse_winrm_creds(args.winrm_creds, args.winrm_transport)
                           if args.winrm_creds else None),
        compliance_frameworks=([f.strip() for f in args.compliance.split(",") if f.strip()]
                               if args.compliance else None),
        verify_cves_v2=args.verify_cves_v2,
        web_fuzz_enabled=args.web_fuzz,
        sqli_time_based=args.sqli_time,
        jwt_crack=args.jwt_crack,
        graphql_audit=args.graphql_audit,
        dom_xss=args.dom_xss,
        idor_passive=args.idor_test,
        nmap_timeout=args.nmap_timeout,
        include_closed=not args.open_only,
        include_filtered=not args.open_only and not args.exclude_filtered,
        db_fingerprint_enabled=args.db_fingerprint,
        db_credentials=_resolve_db_credentials(args),
        snmp_inventory_enabled=args.snmp_inventory,
        snmp_creds={"version": "2c", "community": args.snmp_community},
        web_appscan_enabled=args.web_appscan,
        web_appscan_login=web_login,
        container_scan_enabled=args.container_scan,
        kube_token=args.kube_token,
        subdomain_enum_enabled=args.subdomain_enum,
        subdomain_wordlist=_load_wordlist(args.subdomain_wordlist),
        checkpoint_every_n=args.checkpoint_every,
        web_flow=web_flow,
        run_plugins=args.plugins,
        progress=progress,
    )


def _merge_extra(into: dict, new: Optional[dict]) -> dict:
    """Merge one extra_findings dict into another (per-host dicts merge,
    lists extend, anything else: newest wins)."""
    for key, val in (new or {}).items():
        cur = into.get(key)
        if isinstance(cur, dict) and isinstance(val, dict):
            cur.update(val)
        elif isinstance(cur, list) and isinstance(val, list):
            cur.extend(val)
        else:
            into[key] = val
    return into


def _merge_results(base: ScanResult, fresh: ScanResult) -> ScanResult:
    """Combine a loaded scan with a re-analysis of the same hosts."""
    base.hosts = fresh.hosts or base.hosts
    base.extra_findings = _merge_extra(dict(base.extra_findings or {}),
                                       fresh.extra_findings) or None
    base.dns_info = fresh.dns_info or base.dns_info
    base.osint_info = fresh.osint_info or base.osint_info
    base.netfabric_info = fresh.netfabric_info or base.netfabric_info
    base.notices = list(base.notices) + list(fresh.notices)
    base.finished_at = fresh.finished_at
    return base


def _run_auto(args, kwargs: dict, progress_obj) -> Optional[ScanResult]:
    """--auto: enumerate directly-connected subnets and scan each with the
    SAME options as a single-target scan (nothing silently dropped)."""
    import time as _time

    from .discovery.enumerate import format_summary, list_subnets
    from .safety_kit.safety import Scope, set_active_scope
    from .safety_kit.shutdown import get_token
    try:
        net = list_subnets(max_hosts_per_subnet=args.max_hosts_per_subnet)
    except Exception as e:  # noqa: BLE001
        progress_obj.stop()
        console.print(f"[red]Could not enumerate local subnets:[/red] {_esc(str(e))}")
        console.print("[dim]Tip: pass an explicit target like 192.168.1.0/24.[/dim]")
        return None
    console.print("[bold]Auto-discovered network position:[/bold]")
    console.print(format_summary(net))
    if not net.subnets:
        progress_obj.stop()
        console.print("[red]No reachable subnets found to scan.[/red]")
        return None
    # The declared scope is exactly the subnets we're about to scan.
    set_active_scope(Scope(networks=[sn.cidr for sn in net.subnets],
                           strict=args.strict_scope))
    started = ScanResult.now_iso()
    t0 = _time.perf_counter()
    agg = ScanResult(target="auto: " + ", ".join(sn.cidr for sn in net.subnets),
                     started_at=started, finished_at=started, duration_s=0.0)
    extra: dict = {}
    for sn in net.subnets:
        if get_token().is_set():
            agg.notices.append({"level": "error", "source": "shutdown",
                                "message": f"interrupted before scanning {sn.cidr}",
                                "count": 1})
            break
        console.print(f"\n[bold cyan]▶ Scanning {sn.cidr}[/bold cyan] "
                      f"(iface={_esc(str(sn.interface))}, gw={sn.gateway or '-'})")
        try:
            sub = run_scan(sn.cidr, **kwargs)
        except Exception as e:  # noqa: BLE001
            console.print(f"[yellow]  scan of {sn.cidr} failed: {_esc(str(e))}[/yellow]")
            agg.notices.append({"level": "error", "source": "auto",
                                "message": f"scan of {sn.cidr} failed: {e}", "count": 1})
            continue
        agg.hosts.extend(sub.hosts)
        _merge_extra(extra, sub.extra_findings)
        agg.dns_info = agg.dns_info or sub.dns_info
        agg.netfabric_info = agg.netfabric_info or sub.netfabric_info
        if sub.osint_info:
            agg.osint_info = {**(agg.osint_info or {}), sn.cidr: sub.osint_info}
        agg.notices.extend(sub.notices)
    agg.extra_findings = extra or None
    agg.finished_at = ScanResult.now_iso()
    agg.duration_s = round(_time.perf_counter() - t0, 2)
    return agg


def build_parser() -> argparse.ArgumentParser:
    """The CLI parser. Shared by main() and active_checks_for_argv() so
    front-ends classify argv with exactly the rules the CLI uses."""
    p = argparse.ArgumentParser(
        prog="explotica",
        description="Network discovery & reconnaissance — for authorized use only.",
    )
    p.add_argument("target", nargs="?",
                   help="CIDR ('192.168.1.0/24'), single IP, or hostname. "
                        "Optional when using --from-json or --auto.")
    p.add_argument("--auto", action="store_true",
                   help="Auto-discover all directly-connected subnets and scan "
                        "each. Don't combine with a positional target.")
    p.add_argument("--max-hosts-per-subnet", type=_positive_int, default=4096,
                   help="Refuse to auto-scan subnets larger than this many "
                        "addresses (default: 4096 = /20).")
    p.add_argument("--list-network", action="store_true",
                   help="Just print the discovered subnets and exit — no scanning.")
    p.add_argument("-p", "--ports", default=None,
                   help="Ports: 'all' (1-65535; the default), 'top1000', "
                        "'top100', or a list/range like '22,80,443' or "
                        "'1-1024'. --full-coverage defaults to top1000.")
    p.add_argument("--open-only", action="store_true",
                   help="Emit only open ports in output (legacy behavior). "
                        "Default is to emit open + closed + filtered.")
    p.add_argument("--exclude-filtered", action="store_true",
                   help="Skip filtered ports in output. Useful on hosts behind "
                        "default-deny firewalls where filtered count = 65,500.")
    p.add_argument("--no-arp", action="store_true",
                   help="Skip ARP (use ICMP sweep). Use for non-LAN targets.")
    p.add_argument("-Pn", "--no-ping", dest="no_ping", action="store_true",
                   help="Skip host discovery — treat every target as online and "
                        "port-scan it directly (the nmap -Pn equivalent). Required "
                        "for internet hosts that drop ICMP echo; without it a "
                        "firewalled-but-alive host is reported down and skipped. "
                        "Hostnames/domains are resolved via DNS.")
    p.add_argument("--no-banners", action="store_true",
                   help="Skip banner grabbing (faster).")
    p.add_argument("--vuln-scan", action="store_true",
                   help="Match service banners against the NVD CVE database. "
                        "Adds network calls to nvd.nist.gov.")
    p.add_argument("--deep", action="store_true",
                   help="Active version probes (HTTP GET, FTP SYST, HTTPS cert, "
                        "SMB negotiate). Touches each open port. Implies more "
                        "noise on the target.")
    p.add_argument("--use-nmap", action="store_true",
                   help="Run `nmap -sV --script vuln` per host and merge findings. "
                        "Requires `nmap` on PATH. Slow but thorough.")
    p.add_argument("--auto-fallback", action="store_true",
                   help="With --vuln-scan: auto-run nmap on ports whose banner "
                        "couldn't be fingerprinted. Off by default because "
                        "nmap is slow — opt in when you want maximum coverage.")
    p.add_argument("--use-searchsploit", action="store_true",
                   help="After fingerprinting, query local Exploit-DB via "
                        "`searchsploit` for known exploits per product. "
                        "Requires `searchsploit` (apt install exploitdb).")
    p.add_argument("--rich-intel", action="store_true",
                   help="Run per-port deep intel: TLS analysis (ciphers, "
                        "cert chain, weak crypto), HTTP fingerprinting "
                        "(tech stack, paths, security headers), SMB enum.")
    p.add_argument("--epss-kev", action="store_true",
                   help="Enrich CVEs with EPSS scores (exploit prediction) "
                        "and CISA KEV catalog membership (known-exploited).")
    p.add_argument("--unmask", action="store_true",
                   help="Send protocol-specific probes to unfingerprinted "
                        "ports (JetDirect, RTSP, Redis, MongoDB, MySQL, "
                        "Postgres, SIP, IPP, Elasticsearch, etc.)")
    p.add_argument("--udp-probe", action="store_true",
                   help="Adaptive UDP scan of ~40 high-value services (DNS, "
                        "SNMP, NTP, IKE, IPMI, RPC, mDNS, SSDP, NetBIOS, SIP, "
                        "memcached, ...) with state detection + rich parsers.")
    p.add_argument("--udp-full", action="store_true",
                   help="With --udp-probe: sweep all 65535 UDP ports instead of "
                        "the curated high-value set (much slower).")
    p.add_argument("--udp-raw", action="store_true",
                   help="With --udp-probe: use the raw-ICMP turbo tier (needs "
                        "scapy + root/Npcap) for true filtered-vs-closed "
                        "accuracy. Falls back to connected-socket mode if "
                        "unavailable.")
    p.add_argument("--udp-source-port", type=_port_number, metavar="PORT",
                   help="UDP evasion: send probes from this source port "
                        "(e.g. 53) to slip past port-based firewall ACLs.")
    p.add_argument("--udp-data-length", type=_nonneg_int, default=0, metavar="N",
                   help="UDP evasion: append N random bytes to each probe to "
                        "defeat fixed-size/signature IDS rules.")
    p.add_argument("--udp-decoys", metavar="IP,IP,...",
                   help="UDP evasion (raw tier): comma-separated spoofed source "
                        "IPs interleaved with the real probe to mask the "
                        "scanner's address.")
    p.add_argument("--udp-fragment", action="store_true",
                   help="UDP evasion (raw tier): IP-fragment probes into tiny "
                        "pieces to evade some IDS reassembly.")
    p.add_argument("--web-crawl", action="store_true",
                   help="Crawl HTTP(S) services starting from / — extracts "
                        "links, forms, JavaScript API endpoints.")
    p.add_argument("--shodan", action="store_true",
                   help="Query free Shodan InternetDB for each public IP "
                        "(known CVEs, ports, tags, hostnames). Skips RFC1918.")
    p.add_argument("--ssh-enum", action="store_true",
                   help="Enumerate SSH algorithms via KEXINIT — KEX, host "
                        "keys, ciphers, MACs, compression. Flags weak algs.")
    p.add_argument("--dns-enum", action="store_true",
                   help="Pull DNS records (A/AAAA/MX/NS/TXT/SOA), brute "
                        "common subdomains, try AXFR, analyze SPF/DMARC.")
    p.add_argument("--service-intel", action="store_true",
                   help="Service-specific deep probes: RDP NTLM disclosure, "
                        "LDAP RootDSE, Docker registry catalog, k8s /version, "
                        "Elasticsearch indices, MongoDB DB listing.")
    p.add_argument("--http-audit", action="store_true",
                   help="HTTP application audit: OPTIONS methods, CORS "
                        "misconfig, GraphQL introspection, WP user enum.")
    p.add_argument("--osint", action="store_true",
                   help="OSINT layer: crt.sh Cert Transparency subdomain "
                        "enum, team-cymru ASN lookup, RDAP WHOIS.")
    p.add_argument("--async-io", action="store_true",
                   help="Use asyncio (with uvloop if available) for the "
                        "port-scan + banner-grab phase. 20-40x more concurrent "
                        "connections than the thread-based default.")
    p.add_argument("--syn-scan", action="store_true",
                   help="Use stateless raw-socket SYN scanning (masscan-class). "
                        "Requires root + scapy. Falls back to TCP connect on "
                        "unavailable.")
    p.add_argument("--dashboard", metavar="PATH", nargs="?", const="",
                   help="After scanning, launch the web dashboard. With no "
                        "PATH it serves the JSON this run wrote (--json); put "
                        "it after the target. Requires fastapi.")
    p.add_argument("--dashboard-port", type=_port_number, default=None,
                   help="Dashboard listen port (default 8765, or the next free "
                        "port if it's busy; an explicit port is never moved)")
    # ── Phase 35: extra-finding modules ──────────────────────────────
    p.add_argument("--honeypot-check", action="store_true",
                   help="Detect honeypots (Cowrie/Kippo/Dionaea/Conpot) in scan results")
    p.add_argument("--web-security", action="store_true",
                   help="Audit JWT/CSP/cookies on captured HTTP responses")
    p.add_argument("--ics", action="store_true",
                   help="Probe industrial control protocols (Modbus/BACnet/DNP3/S7/EthIP)")
    p.add_argument("--prioritize", action="store_true",
                   help="Compute smart vuln prioritization scores (CVSS+EPSS+KEV+exploit+exposure)")
    # ── Phase 35: active opt-in modules ──────────────────────────────
    p.add_argument("--check-default-creds", action="store_true",
                   help="Test default/anonymous creds on FTP/HTTP/Redis/Mongo/memcached/SNMP. "
                        "One attempt per service — opt-in for account-lockout safety.")
    p.add_argument("--check-takeover", action="store_true",
                   help="Check discovered subdomains for takeover (S3/GitHub Pages/Heroku/etc.)")
    p.add_argument("--check-cloud", metavar="KEYWORD",
                   help="Discover S3/Azure/GCP buckets matching KEYWORD permutations")
    p.add_argument("--ad-enum", metavar="DOMAIN",
                   help="Active Directory enumeration: DC discovery + Kerberos user enum + "
                        "BloodHound JSON export")
    p.add_argument("--asrep-roast", action="store_true",
                   help="AS-REP roast: extract hashcat-format hashes from users without "
                        "preauth. Requires --ad-enum DOMAIN.")
    # Phase 70: credentialed AD deep audits (authenticated NTLM LDAP bind)
    p.add_argument("--ad-creds", metavar="USER:PASSWORD",
                   help="Domain credentials for authenticated AD audits "
                        "(--bloodhound/--adcs-audit/--ticket-risk). NTLM bind.")
    p.add_argument("--ad-dc", metavar="HOST",
                   help="Domain controller to bind to (default: discover via "
                        "DNS SRV from --ad-enum DOMAIN)")
    p.add_argument("--ad-ssl", action="store_true",
                   help="Use LDAPS (port 636) for credentialed AD audits")
    p.add_argument("--bloodhound", action="store_true",
                   help="Authenticated BloodHound-CE collection -> importable "
                        "zip (real SIDs, group membership, ACL edges). "
                        "Requires --ad-enum DOMAIN + --ad-creds.")
    p.add_argument("--bloodhound-out", metavar="PATH",
                   default="bloodhound_explotica.zip",
                   help="Output path for the BloodHound zip "
                        "(default: bloodhound_explotica.zip)")
    p.add_argument("--adcs-audit", action="store_true",
                   help="ADCS certificate-template ESC1-ESC8 audit. "
                        "Requires --ad-enum DOMAIN + --ad-creds.")
    p.add_argument("--ticket-risk", action="store_true",
                   help="Golden/Silver ticket enabler detection (krbtgt age, "
                        "RC4 service keys). Requires --ad-enum + --ad-creds.")
    p.add_argument("--smtp-audit", action="store_true",
                   help="SMTP open-relay test + VRFY/EXPN user enum on port 25/587")
    p.add_argument("--os-fp-db", action="store_true",
                   help="Multi-signal OS fingerprinting (TTL + ports + banners + MAC vendor)")
    p.add_argument("--verify-cves", action="store_true",
                   help="Run hand-written verification probes for top CVEs "
                        "(Shellshock/BlueKeep/Log4Shell/ProxyShell/Apache path traversal). "
                        "Heartbleed and MS17-010 are covered by --use-nmap.")
    p.add_argument("--ssh-creds", metavar="USER:PASSWORD",
                   help="Run credentialed SSH scan: inventory installed pkgs + "
                        "match against NVD. Format: user:pass (or user with --ssh-key)")
    p.add_argument("--ssh-key", metavar="KEYFILE",
                   help="SSH private key for credentialed scan (use with --ssh-creds USER)")
    p.add_argument("--winrm-creds", metavar="USER:PASSWORD",
                   help="Run credentialed WinRM scan on Windows hosts (5985/5986)")
    p.add_argument("--winrm-transport", default="ntlm",
                   choices=["ntlm", "kerberos", "basic", "ssl"],
                   help="WinRM auth transport (default: ntlm)")
    p.add_argument("--compliance", default=None,
                   help="Comma-separated compliance frameworks to evaluate "
                        "(cis,pci,hipaa). Default: none.")
    p.add_argument("--verify-cves-v2", action="store_true",
                   help="Extended verification probes (Citrix, Confluence, "
                        "Spring4Shell, F5, ProxyLogon, GitLab, ConnectWise, "
                        "TeamCity, Zoho, JBoss, Jenkins)")
    # ── Phase 73: advanced web cluster ─────────────────────────────────
    p.add_argument("--jwt-crack", action="store_true",
                   help="Active JWT audit: crack weak HMAC secrets offline + "
                        "generate alg:none/kid/confusion forgeries from tokens "
                        "found on HTTP ports. OPT-IN.")
    p.add_argument("--graphql-audit", action="store_true",
                   help="GraphQL depth/cost analysis + schema cycle (DoS) "
                        "detection + sensitive-field surfacing. OPT-IN.")
    p.add_argument("--dom-xss", action="store_true",
                   help="Taint-based DOM XSS detection (requires Playwright). "
                        "OPT-IN.")
    p.add_argument("--idor-test", action="store_true",
                   help="Passive IDOR object-reference detection on discovered "
                        "URLs (confirmation needs two sessions via library). "
                        "OPT-IN.")
    p.add_argument("--web-fuzz", action="store_true",
                   help="Active web fuzzing (path traversal, open redirect, "
                        "CRLF, XSS reflection, SSRF hints). OPT-IN.")
    p.add_argument("--sqli-time", action="store_true",
                   help="Include time-based blind SQLi (adds 5s delay per param). "
                        "Use with --web-fuzz.")
    # ── Phase 61: new modules ──────────────────────────────────────────
    p.add_argument("--db-fingerprint", action="store_true",
                   help="Deep database fingerprinting via full native protocols "
                        "(MySQL handshake+auth+SELECT, MSSQL TDS 7.4, PG, Oracle "
                        "TNS, Mongo buildInfo, Redis INFO, Elasticsearch, "
                        "CouchDB, InfluxDB, Memcached). Maps version→CPE→CVE.")
    p.add_argument("--db-creds", default=None,
                   help="Per-product DB credentials. Format: "
                        "mysql:user:pass,postgres:user:pass,mssql:user:pass")
    p.add_argument("--use-cred-vault", action="store_true",
                   help="Load credentials from credential_vault profile "
                        "(~/.config/explotica/credentials.json) — multi-cred "
                        "rotation with priority/success-tracking.")
    p.add_argument("--snmp-inventory", action="store_true",
                   help="SNMP credentialed inventory: walks hrSWInstalledTable "
                        "+ hrSWRunTable + ifTable. Software list → NVD CVEs.")
    p.add_argument("--snmp-community", default="public",
                   help="SNMP community string for --snmp-inventory")
    p.add_argument("--web-appscan", action="store_true",
                   help="OWASP-class web app scanner: form discovery + per-input "
                        "fuzz (SQLi/XSS/SSRF/traversal/open-redirect) + "
                        "OpenAPI/Swagger auto-discovery + session-aware. "
                        "Heavier than --web-fuzz.")
    p.add_argument("--web-login", metavar="URL",
                   help="Login form URL for an authenticated --web-appscan.")
    p.add_argument("--web-login-creds", metavar="USER:PASSWORD",
                   help="Credentials for --web-login.")
    p.add_argument("--plugins", action="store_true",
                   help="Run installed third-party probe plugins (entry point "
                        "group `explotica.probes`) on matching open ports.")
    p.add_argument("--web-flow", metavar="FILE",
                   help="Run a scripted multi-step HTTP flow (JSON: base_url + "
                        "steps with method/url/data/expect_status/extract). "
                        "Cookies and rotating anti-CSRF tokens are carried "
                        "across steps; every step URL must be in scope.")
    p.add_argument("--container-scan", action="store_true",
                   help="Container + K8s scanning: Docker daemon enum, CIS "
                        "Benchmark audit (8 rules per container), Trivy image "
                        "scan, K8s pod enum, kubelet-unauth detection.")
    p.add_argument("--kube-token", default=None,
                   help="Kubernetes bearer token for --container-scan "
                        "(unauthenticated kube-apiserver also probed).")
    p.add_argument("--subdomain-enum", action="store_true",
                   help="Subdomain enumeration with 200-word default list + "
                        "permutation engine (5000 candidates). Includes "
                        "75-service takeover fingerprint scan. Domain target only.")
    p.add_argument("--subdomain-wordlist", default=None,
                   help="Path to custom subdomain wordlist (one per line)")
    p.add_argument("--all-the-things", action="store_true",
                   help="EVERYTHING — --full-coverage plus: "
                        + ", ".join("--" + d.replace("_", "-")
                                    for d in ALL_THE_THINGS_EXTRA)
                        + ". Requires an authorized engagement (account "
                        "lockout / login attempts / injection payloads). "
                        "Time-based SQLi (--sqli-time) stays opt-in.")
    p.add_argument("--netfabric", action="store_true",
                   help="Network-fabric intel: DHCP DISCOVER broadcast + "
                        "traceroute hop discovery to live hosts.")
    p.add_argument("--full-coverage", action="store_true",
                   help="MAXIMUM COVERAGE preset (NOT safe-by-default). Turns "
                        "on: " + ", ".join("--" + d.replace("_", "-")
                                           for d in FULL_COVERAGE_FLAGS)
                        + ", --compliance cis and --aggressive. Includes nmap "
                        "`vuln` NSE scripts, ICS probes and CVE verification "
                        "probes, and sends target data to NVD/Shodan/crt.sh. "
                        "Defaults --ports to top1000 when -p is not given.")
    p.add_argument("--nmap-timeout", type=_positive_int, default=120,
                   help="nmap time budget per host in seconds; the one-shot "
                        "nmap run gets this × number of hosts (default: 120)")
    p.add_argument("--workers", type=_positive_int, default=None,
                   help="Parallel host workers (default: 16; --aggressive 128, "
                        "--ultra 256, --turbo 384 unless set explicitly)")
    p.add_argument("--aggressive", action="store_true",
                   help="Crank parallelism: host workers 16 → 128, lower "
                        "timeouts, parallel banner/deep probes. Faster but noisier.")
    p.add_argument("--ultra", action="store_true",
                   help="Maximum speed: 256 workers, 0.15s port timeout, "
                        "0.5s banner timeout. Implies --aggressive. Use on "
                        "fast LANs where you don't mind packet loss.")
    p.add_argument("--turbo", action="store_true",
                   help="Reckless speed mode: 384 workers, 0.08s port timeout, "
                        "0.3s banner timeout. Implies --ultra. Trusted LANs only "
                        "— may miss slow hosts.")
    p.add_argument("--port-timeout", type=_positive_float, default=None,
                   help="TCP connect timeout per port (default: 0.4s — LAN "
                        "tuned; the speed presets lower it unless set "
                        "explicitly)")
    p.add_argument("--banner-timeout", type=_positive_float, default=None,
                   help="Banner read timeout per port (default: 1.0s)")
    p.add_argument("--json", metavar="PATH",
                   help="Also write results as JSON to PATH")
    p.add_argument("--from-json", metavar="PATH",
                   help="Skip the scan; load a previous scan from JSON and "
                        "(optionally) re-run --vuln-scan / --use-nmap on it.")
    p.add_argument("--report-html", metavar="PATH",
                   help="Write a self-contained HTML report to PATH.")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("-i", "--interactive", action="store_true",
                   help="Interactive wizard mode — guided scan setup")
    p.add_argument("--shell", action="store_true",
                   help="Launch the interactive REPL shell — stays alive, "
                        "scan/query/save commands at a prompt")
    p.add_argument("--version", action="version", version=f"explotica {__version__}")
    # ── Phase 62: production safety flags ────────────────────────────────
    p.add_argument("--strict-scope", dest="strict_scope", action="store_true",
                   default=True,
                   help="Refuse to probe hosts outside --target (default ON). "
                        "Domains named via --ad-enum/--ad-dc are added to "
                        "the scope explicitly.")
    p.add_argument("--no-strict-scope", dest="strict_scope",
                   action="store_false",
                   help="Allow probes outside --target (warnings only)")
    p.add_argument("--safe-mode", action="store_true",
                   help="Allow only passive and benign active checks. Every "
                        "intrusive check (default creds, fuzzing, AS-REP, "
                        "credentialed logins, nmap vuln scripts, ICS, CVE "
                        "verification, SYN/evasion scans, ...) is switched "
                        "off — even when a preset like --all-the-things "
                        "turned it on.")
    p.add_argument("--yes", "-y", action="store_true",
                   help="Skip the authorization confirmation prompt "
                        "(equivalent to EXPLOTICA_I_AM_AUTHORIZED=1)")
    p.add_argument("--log-level", default=None,
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                   help="Override log level (env: EXPLOTICA_LOG_LEVEL)")
    p.add_argument("--log-file", default=None,
                   help="Also log to a file (env: EXPLOTICA_LOG_FILE)")
    p.add_argument("--log-json", action="store_true",
                   help="Use one-line JSON log format")
    # ── Phase 63: checkpoint flags ────────────────────────────────────────
    p.add_argument("--platform-caps", action="store_true",
                   help="Print platform capability matrix and exit (what's "
                        "available on this OS, which binaries are installed, "
                        "which optional libs are usable)")
    p.add_argument("--checkpoint", default=None,
                   help="Write partial scan to PATH every N hosts so crashes "
                        "don't lose work. Auto-set to the --json path if "
                        "--json is given.")
    p.add_argument("--checkpoint-every", type=_positive_int, default=10,
                   help="Checkpoint every N completed hosts (default: 10)")
    p.add_argument("--resume", action="store_true",
                   help="Resume an interrupted scan from its checkpoint "
                        "(--checkpoint PATH, or the --json path): hosts "
                        "already completed are kept, the rest are scanned.")
    p.add_argument("--allow-large-target", action="store_true",
                   help="Permit targets larger than 65,536 addresses (a /16). "
                        "IPv6 ranges larger than that are never swept — list "
                        "hosts explicitly.")
    return p


def main(argv: list[str] | None = None) -> int:
    # Must run before anything prints: a piped/redirected stdout on Windows is
    # cp1252 and crashes on spinner/box glyphs (see core/stdio.py).
    ensure_utf8_stdio()
    p = build_parser()
    args = p.parse_args(argv)

    # --shell launches the REPL
    # Phase 66: --platform-caps prints capability matrix and exits
    if getattr(args, "platform_caps", False):
        from .core.platform_caps import detect
        print(detect().summary())
        return 0

    if args.shell:
        from .ui.shell import launch_shell
        return launch_shell()

    # If --interactive (or no target given), run the wizard then re-enter
    # main() with the wizard-built argv. The wizard returns the full arg list.
    if args.interactive or (not args.target and not args.from_json
                              and not args.auto and not args.list_network
                              and argv is None):
        from .ui.interactive import run_wizard
        wiz_args = run_wizard()
        if wiz_args is None:
            return 0
        # Re-enter main() with the wizard's argv
        return main(wiz_args)

    # ── Phase 62: structured logging + safety + shutdown ────────────────
    from .safety_kit.logging_config import configure as configure_logging
    log_level = args.log_level or ("DEBUG" if args.verbose else None)
    configure_logging(level=log_level, logfile=args.log_file,
                       format_kind="json" if args.log_json else "plain",
                       force=True)

    # Presets → explicit flags; safe-mode last so nothing re-enables an
    # intrusive check.
    preset_msgs, safe_cleared = apply_presets(args)
    from .safety_kit.safety import (SafeMode, Scope, set_active_scope,
                                    set_safe_mode)
    set_safe_mode(SafeMode.safe_all() if args.safe_mode else SafeMode.disabled())
    for m in preset_msgs:
        console.print(m)
    if args.safe_mode:
        console.print("[green]--safe-mode:[/green] intrusive checks blocked"
                      + (": switched off " + ", ".join(
                          "--" + d.replace("_", "-") for d in safe_cleared)
                         if safe_cleared else ""))

    _udp_evasion = _build_udp_evasion(args)

    # Scope: fails CLOSED on an unparseable target. Off-target infrastructure
    # the user names explicitly (AD domain / DC) is part of the declaration.
    set_active_scope(None)
    if args.target:
        try:
            scope = Scope.from_target(args.target, strict=args.strict_scope,
                                      resolve=True)
        except ValueError as e:
            console.print(f"[red]Invalid target:[/red] {_esc(str(e))}")
            return 2
        if args.ad_enum:
            scope.add_domain(args.ad_enum)
        if args.ad_dc:
            try:
                scope.add_network(args.ad_dc, raise_on_error=True)
            except ValueError:
                scope.add_domain(args.ad_dc)
                scope.add_resolved(args.ad_dc)
        set_active_scope(scope)

        n_addr, v6_block = target_size(args.target)
        if v6_block > LARGE_TARGET_ADDRESSES:
            console.print("[red]IPv6 ranges larger than a /112 can't be swept "
                          "(a /64 is 2^64 addresses).[/red] List the hosts "
                          "explicitly, comma-separated.")
            return 2
        if n_addr > LARGE_TARGET_ADDRESSES and not args.allow_large_target:
            console.print(f"[red]Target has {n_addr:,} addresses[/red] (more "
                          f"than {LARGE_TARGET_ADDRESSES:,}). Narrow it, or pass "
                          "--allow-large-target if you really mean it.")
            return 2

    # ── --list-network: read-only enumeration, no scanning ───────────
    if args.list_network:
        from .discovery.enumerate import list_subnets, format_summary
        net = list_subnets(max_hosts_per_subnet=args.max_hosts_per_subnet)
        console.print(format_summary(net))
        return 0

    # Validate input mode
    if not args.target and not args.from_json and not args.auto:
        console.print("[red]Need one of: positional `target`, `--from-json PATH`, "
                      "or `--auto`.[/red]")
        return 2
    problem = resolve_secret_args(args) or check_prerequisites(args)
    if problem:
        console.print(f"[red]{_esc(problem)}[/red]")
        return 2

    web_flow = None
    if getattr(args, "web_flow", None):
        try:
            web_flow = json.loads(Path(args.web_flow).read_text(encoding="utf-8"))
            if not isinstance(web_flow, dict) or not web_flow.get("steps"):
                raise ValueError("expected an object with a non-empty 'steps' list")
        except (OSError, ValueError) as e:
            console.print(f"[red]Could not load --web-flow {_esc(args.web_flow)}:[/red] "
                          f"{_esc(str(e))}")
            return 2

    # ── Branch A input: load the scan we'll re-analyse ───────────────────
    loaded: Optional[ScanResult] = None
    if args.from_json:
        try:
            data = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("not a scan object")
            loaded = ScanResult.from_dict(data)
        except (OSError, ValueError, KeyError, TypeError) as e:
            console.print(f"[red]Could not load {_esc(args.from_json)}:[/red] {_esc(str(e))}")
            return 2
        console.print(
            f"[bold]Loaded[/bold] {len(loaded.hosts)} host(s) from "
            f"[cyan]{_esc(args.from_json)}[/cyan] (target was "
            f"[cyan]{_esc(loaded.target)}[/cyan])")

    # Port list (live / --auto only; --from-json reuses recorded ports)
    port_list: list[int] = []
    if not args.from_json:
        try:
            port_list = parse_ports(args.ports)
        except ValueError as e:
            console.print(f"[red]Invalid --ports value:[/red] {_esc(str(e))}")
            return 2

    # ── Phase 62: authorization gate — EVERY branch, BEFORE any spinner
    # (a prompt drawn under a live display gets garbled) ─────────────────
    from .safety_kit.safety import classify_args_risk, show_authorization_banner
    _low, active_checks = classify_args_risk(args)
    if active_checks:
        gate_target = (args.target or ("auto-discovered local subnets" if args.auto
                                       else f"hosts recorded in {args.from_json}"))
        try:
            ok = show_authorization_banner(target=gate_target,
                                           active_checks=active_checks,
                                           force_yes=args.yes)
        except Exception as e:  # noqa: BLE001
            log.error("authorization gate failed: %s", e)
            ok = False
        if not ok:
            console.print("[red]Authorization not confirmed — aborting.[/red]")
            return 1

    # Checkpoint: never the --json path itself (that's the final result).
    checkpoint_path = args.checkpoint or (
        args.json + ".checkpoint.json" if args.json else None)
    resume_hosts = None
    resume_completed: Optional[set[str]] = None
    if args.resume:
        if not checkpoint_path:
            console.print("[red]--resume needs --checkpoint PATH or --json PATH.[/red]")
            return 2
        from .safety_kit.checkpoint import Checkpoint
        chk = Checkpoint.load(checkpoint_path)
        if not chk or not chk.get("in_progress"):
            console.print(f"[red]No unfinished checkpoint at {_esc(checkpoint_path)}.[/red]")
            return 2
        resume_hosts = ScanResult.from_dict(chk).hosts
        resume_completed = set(chk.get("completed_ips") or ())
        console.print(f"[bold]Resuming:[/bold] {len(resume_completed)}/"
                      f"{len(resume_hosts)} host(s) already completed")

    # Progress: when verbose, a streaming log; otherwise one live status line.
    progress_obj = Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(bar_width=None),
        TimeElapsedColumn(),
        TextColumn("{task.fields[detail]}"),
        console=console,
        transient=False,
    )
    reanalysing = loaded is not None and _requests_modules(args, web_flow)
    progress_task = progress_obj.add_task(
        "re-analysing" if loaded is not None else "scanning", total=None, detail="")

    def progress(msg: str) -> None:
        if args.verbose:
            console.print(f"  [dim]·[/dim] {_esc(msg)}")
        else:
            progress_obj.update(progress_task, detail=_esc(msg))

    kwargs = _scan_kwargs(args, progress, _udp_evasion, web_flow, port_list)

    from .safety_kit.shutdown import scan_session
    try:
        # Embedded (shell/tests pass argv): a second Ctrl+C must not kill
        # the host process — raise KeyboardInterrupt instead of os._exit.
        with scan_session(hard_exit=argv is None):
            if loaded is None or reanalysing:
                progress_obj.start()
            try:
                if args.auto and not args.from_json:
                    result = _run_auto(args, kwargs, progress_obj)
                    if result is None:
                        return 2
                elif loaded is not None:
                    result = loaded
                    if reanalysing:
                        fresh = run_scan(loaded.target, existing_hosts=loaded.hosts,
                                         ports_known=True, **kwargs)
                        result = _merge_results(loaded, fresh)
                else:
                    console.print(
                        f"[bold]Explotica[/bold] scanning [cyan]{_esc(args.target)}[/cyan] "
                        f"({len(port_list)} port(s), workers={args.workers})")
                    result = run_scan(args.target, existing_hosts=resume_hosts,
                                      completed_ips=resume_completed,
                                      checkpoint_path=checkpoint_path, **kwargs)
            finally:
                try:
                    progress_obj.stop()
                except Exception:  # noqa: BLE001
                    pass
    except NotImplementedError as e:
        console.print(f"[yellow]Orchestrator not implemented yet:[/yellow] {_esc(str(e))}")
        return 3
    except KeyboardInterrupt:
        console.print("[red]Aborted by user.[/red]")
        return 130
    except PermissionError as e:
        console.print(f"[red]Permission denied:[/red] {_esc(str(e))}\n"
                      "On Windows, ARP needs Administrator + Npcap installed.")
        return 1

    # Persist results FIRST. Everything below renders attacker-influenced
    # data to a terminal; a failure there must never cost a finished scan.
    json_written: Optional[Path] = None
    if args.json:
        try:
            json_written = _write_json(result, args.json)
            # The final result is safely on disk: the checkpoint has served
            # its purpose — unless the scan was interrupted (keep it for
            # --resume).
            if (checkpoint_path and checkpoint_path != args.json
                    and not any(n.get("source") == "shutdown" for n in result.notices)):
                Path(checkpoint_path).unlink(missing_ok=True)
        except OSError as e:
            console.print(f"[red]Could not write JSON to {_esc(str(args.json))}:[/red] "
                          f"{_esc(str(e))}")
            return 1

    try:
        _render_summary(args, result)
        render_ok = True
    except Exception as e:  # noqa: BLE001 — display must not lose data
        render_ok = False
        log.exception("rendering results failed")
        console.print(f"[red]Displaying results failed:[/red] {_esc(str(e))}")
        if json_written:
            console.print(f"[yellow]Results are intact in {_esc(str(json_written))}[/yellow]")

    if json_written:
        console.print(f"[green]✓[/green] JSON written to [cyan]{_esc(str(json_written))}[/cyan]")

    if args.report_html:
        from .output.report import write_report
        out = write_report(result, args.report_html)
        console.print(f"[green]✓[/green] HTML report at [cyan]{_esc(str(out))}[/cyan]")

    # ── Optional dashboard launch ───────────────────────────────────────
    if args.dashboard is not None:
        from .output.dashboard import serve, fastapi_available
        if not fastapi_available():
            console.print(
                "[yellow]--dashboard requested but fastapi/uvicorn not "
                "installed. Run: pip install fastapi uvicorn[/yellow]"
            )
            return 1
        dash_json = args.dashboard or (str(json_written) if json_written else None)
        if not dash_json:
            console.print(
                "[yellow]--dashboard needs a scan JSON: pass a path, or add "
                "--json PATH so the scan is saved first.[/yellow]"
            )
            return 2
        if not Path(dash_json).exists():
            console.print(f"[red]Dashboard JSON not found: {_esc(dash_json)}[/red]")
            return 1
        try:
            serve(dash_json, host="127.0.0.1",
                  port=args.dashboard_port or 8765,
                  port_fallback=args.dashboard_port is None)
        except KeyboardInterrupt:
            console.print("\n[dim]Dashboard stopped.[/dim]")
        except OSError as e:   # port in use / bind failure
            console.print(f"[red]Could not start the dashboard:[/red] {_esc(str(e))}")
            return 1

    return _exit_code(result, render_ok)


def _write_json(result: ScanResult, path: str) -> Path:
    """Atomically write the scan JSON (temp file + replace)."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    tmp.replace(out)
    return out


def _exit_code(result: ScanResult, render_ok: bool) -> int:
    """0 = clean, 1 = incomplete (a requested check failed / display failed),
    130 = interrupted. 'No live hosts' is a valid answer, not an error."""
    if any(n.get("source") == "shutdown" for n in result.notices):
        return 130
    if not render_ok:
        return 1
    if any(n.get("level") == "error" for n in result.notices):
        return 1
    return 0


def _has_vuln_data(result: ScanResult) -> bool:
    return any(p.cves or p.exploits for h in result.hosts for p in h.ports)


# extra_findings keys that _render_summary prints in detail.
_DETAILED_FINDINGS = frozenset({
    "ics", "default_creds", "smtp_audit", "takeover", "cloud_assets", "ad_enum",
    "asrep_roast", "bloodhound", "adcs_audit", "ticket_risk", "web_advanced",
    "honeypot_indicators", "web_security", "prioritization",
})
_FINDING_LABELS = {
    "verified_cves": "CVE verification probes",
    "verified_cves_v2": "Extended CVE verification",
    "web_fuzz": "Web fuzzing",
    "web_appscan": "Web app scanner",
    "web_flow": "Scripted web flow",
    "container_scan": "Container / K8s",
    "db_fingerprint": "Database fingerprinting",
    "snmp_inventory": "SNMP inventory",
    "credentialed": "Credentialed SSH",
    "winrm_credentialed": "Credentialed WinRM",
    "compliance": "Compliance",
    "subdomain_enum": "Subdomain enumeration",
    "os_fingerprints": "OS fingerprinting",
    "risk_summary": "EPSS/KEV risk summary",
    "plugins": "Probe plugins",
}


def _describe(value) -> str:
    if isinstance(value, dict):
        if value.get("completed") is not None and "steps" in value:   # web flow
            ok = sum(1 for st in value.get("steps", []) if st.get("ok"))
            return f"{ok}/{len(value.get('steps', []))} step(s) ok"
        return f"{len(value)} entr{'y' if len(value) == 1 else 'ies'}"
    if isinstance(value, list):
        return f"{len(value)} item(s)"
    return str(value)[:60]


def _render_other_findings(args, result: ScanResult) -> None:
    """One line per module result the detailed summary doesn't cover, so no
    computed finding is invisible on the console."""
    ef = result.extra_findings or {}
    rest = [k for k in ef if k not in _DETAILED_FINDINGS and ef[k]]
    if not rest:
        return
    console.print("[bold]Other module results:[/bold]")
    for k in rest:
        label = _FINDING_LABELS.get(k, k.replace("_", " "))
        console.print(f"  • {_esc(label)}: {_esc(_describe(ef[k]))}")
    if not args.json and not args.report_html:
        console.print("[yellow]  Details are only in memory — re-run with --json PATH "
                      "or --report-html PATH to keep them.[/yellow]")


def _render_notices(result: ScanResult) -> None:
    if not result.notices:
        return
    style = {"error": "bold red", "warning": "yellow", "info": "dim"}
    console.print()
    console.print("[bold]Notices[/bold] [dim](what this result does NOT cover)[/dim]")
    for n in result.notices:
        lvl = n.get("level", "warning")
        count = f" ×{n['count']}" if n.get("count", 1) > 1 else ""
        console.print(
            f"  [{style.get(lvl, 'yellow')}]{lvl.upper():7}[/] "
            f"[bold]{_esc(str(n.get('source', '?')))}[/bold]: "
            f"{_esc(str(n.get('message', '')))}{count}"
        )


def _render_summary(args, result: ScanResult) -> None:
    """Render the result table + every summary section. Pure display."""
    show_vulns = (args.vuln_scan or args.use_nmap or args.deep
                  or args.auto_fallback or args.use_searchsploit
                  or args.rich_intel or args.epss_kev
                  or args.unmask or args.udp_probe
                  or args.web_crawl or args.shodan or args.ssh_enum
                  or args.dns_enum or args.service_intel
                  or args.http_audit or args.osint or args.netfabric
                  # --from-json: show what the file contains, not what
                  # this invocation happened to re-run.
                  or _has_vuln_data(result))
    console.print(render_result(result, show_vulns=show_vulns))
    if not result.hosts:
        console.print("[yellow]No live hosts found.[/yellow] [dim]Hosts that drop "
                      "ICMP look down — retry with -Pn to scan them anyway.[/dim]")

    if show_vulns:
        # CVE severity summary + coverage report
        sev_counts: dict[str, int] = {}
        total_open = 0
        fingerprinted = 0
        ports_with_cve = 0
        for h in result.hosts:
            for p in h.open_ports():
                total_open += 1
                if p.product_name:
                    fingerprinted += 1
                if p.cves:
                    ports_with_cve += 1
                for c in p.cves:
                    sev_counts[c.severity] = sev_counts.get(c.severity, 0) + 1

        # Coverage line — shows what fraction of open ports got identified
        unfp = total_open - fingerprinted
        cov_color = "green" if fingerprinted >= total_open * 0.5 else "yellow"
        console.print(
            f"[bold]Coverage:[/bold] "
            f"[{cov_color}]{fingerprinted}/{total_open}[/{cov_color}] port(s) "
            f"fingerprinted, {ports_with_cve} with CVE matches"
            + (f", {unfp} unfingerprinted" if unfp else "")
        )

        if not sev_counts and total_open and args.vuln_scan:
            console.print(
                "[dim]No CVEs matched. Try [bold]--deep[/bold] for active "
                "version probes, or [bold]--use-nmap[/bold] for nmap NSE "
                "vuln scripts. Also check `-v` output for banner patterns "
                "we couldn't parse.[/dim]"
            )
        if sev_counts:
            parts = []
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                if sev_counts.get(sev):
                    parts.append(f"[{_SEVERITY_STYLE[sev]}]"
                                 f"{sev_counts[sev]} {sev}[/]")
            console.print("[bold]CVE summary:[/bold] " + ", ".join(parts))

            # Priority: KEV-listed + high-EPSS
            kev_count = sum(1 for h in result.hosts for p in h.ports
                            for c in p.cves if c.in_kev)
            high_epss = sum(1 for h in result.hosts for p in h.ports
                            for c in p.cves
                            if c.epss_score is not None and c.epss_score >= 0.5)
            if kev_count or high_epss:
                console.print(
                    f"[bold]Prioritize:[/bold] "
                    f"[bold red]{kev_count}[/bold red] KEV-listed "
                    f"(actively exploited), "
                    f"[yellow]{high_epss}[/yellow] high-EPSS (>=0.5 exploitation likelihood)"
                )

    # Phase 12 summary lines
    if args.shodan:
        shodan_hits = sum(1 for h in result.hosts
                          if h.udp_services and h.udp_services.get("shodan"))
        if shodan_hits:
            console.print(
                f"[bold]Shodan InternetDB:[/bold] {shodan_hits} public host(s) "
                f"with cached data"
            )

    if result.dns_info:
        di = result.dns_info
        rec_count = sum(len(v) for v in di.get("records", {}).values())
        console.print(
            f"[bold]DNS:[/bold] {len(di.get('records', {}))} record type(s) "
            f"({rec_count} answers), "
            f"{len(di.get('subdomains_found', []))} subdomain(s) found"
        )
        if di.get("axfr_attempts"):
            console.print("[bold red]⚠ AXFR succeeded on:[/bold red] "
                          + ", ".join(a["ns"] for a in di["axfr_attempts"]))

    # OSINT summary
    if result.osint_info:
        oi = result.osint_info
        if oi.get("crtsh"):
            ct = oi["crtsh"]
            console.print(
                f"[bold]crt.sh:[/bold] {ct.get('subdomain_count', 0)} subdomain(s) "
                f"from {ct.get('cert_rows', 0)} cert row(s)"
            )
        asn_hosts = oi.get("asn_per_host", {})
        if asn_hosts:
            console.print(f"[bold]ASN data:[/bold] {len(asn_hosts)} host(s) "
                          "with public-IP attribution")

    # Netfabric summary
    if result.netfabric_info:
        nf = result.netfabric_info
        if nf.get("dhcp"):
            dh = nf["dhcp"]
            console.print(
                f"[bold]DHCP server:[/bold] {dh.get('server_ip', '?')}, "
                f"offered={dh.get('offered_ip', '?')}"
            )
        if nf.get("traceroute"):
            console.print(f"[bold]Traceroute:[/bold] {len(nf['traceroute'])} "
                          "host(s) hop-traced")

    # Extra findings summary
    ef = result.extra_findings or {}
    if ef:
        console.print()
        console.print("[bold]Extra findings:[/bold]")
        if ef.get("ics"):
            console.print(
                f"  ⚠ [bold yellow]ICS protocols[/bold yellow] detected on "
                f"{len(ef['ics'])} host(s)"
            )
        if ef.get("default_creds"):
            for ip, found in ef["default_creds"].items():
                for f in found:
                    console.print(
                        f"  💥 [bold red]Default creds[/bold red] {ip}: "
                        f"{f['service']} ({f['credentials']}) — {f.get('severity')}"
                    )
        if ef.get("smtp_audit"):
            for ip, ports in ef["smtp_audit"].items():
                for port, audit in ports.items():
                    rt = audit.get("relay_test", {})
                    if rt.get("finding") == "OPEN_RELAY":
                        console.print(
                            f"  💥 [bold red]Open SMTP relay[/bold red] "
                            f"{ip}:{port}"
                        )
        if ef.get("takeover"):
            console.print(
                f"  💥 [bold red]Subdomain takeover candidates:[/bold red] "
                f"{len(ef['takeover'])}"
            )
            for t in ef["takeover"][:3]:
                console.print(f"    {t['subdomain']} → {t['service']}")
        if ef.get("cloud_assets"):
            console.print(
                f"  ☁ [bold]Cloud assets found:[/bold] {len(ef['cloud_assets'])}"
            )
        if ef.get("ad_enum"):
            ade = ef["ad_enum"]
            console.print(
                f"  🏢 [bold]AD enum:[/bold] {len(ade.get('dcs', []))} DC(s), "
                f"{len(ade.get('users_found', []))} user(s) confirmed, "
                f"{len(ade.get('asreproastable', []))} AS-REP roastable"
            )
        if ef.get("asrep_roast"):
            hashes = ef["asrep_roast"].get("asrep_hashes", [])
            if hashes:
                console.print(
                    f"  🔥 [bold red]AS-REP HASHES EXTRACTED:[/bold red] "
                    f"{len(hashes)} (crack with hashcat -m 18200)"
                )
        if ef.get("bloodhound"):
            bh = ef["bloodhound"]
            if bh.get("collected"):
                c = bh.get("counts", {})
                console.print(
                    f"  🩸 [bold]BloodHound collected:[/bold] "
                    f"{c.get('users', 0)} users / {c.get('groups', 0)} groups "
                    f"/ {c.get('computers', 0)} computers → {bh.get('output')}"
                )
            else:
                console.print(
                    f"  🩸 [yellow]BloodHound collection failed:[/yellow] "
                    f"{bh.get('error', 'unknown')}"
                )
        if ef.get("adcs_audit"):
            adcs = ef["adcs_audit"]
            if adcs.get("error"):
                console.print(
                    f"  📜 [yellow]ADCS audit failed:[/yellow] {adcs['error']}")
            else:
                findings = adcs.get("findings", [])
                crit = [f for f in findings
                        if f.get("severity") in ("CRITICAL", "HIGH")]
                console.print(
                    f"  📜 [bold]ADCS audit:[/bold] {len(adcs.get('templates', []))} "
                    f"templates, {len(adcs.get('cas', []))} CA(s), "
                    f"[bold red]{len(crit)} ESC finding(s)[/bold red]"
                )
                for f in crit[:5]:
                    console.print(
                        f"    [red]{f['esc']}[/red] {f.get('template', f.get('ca', ''))}"
                        f" — {f.get('title', '')[:70]}")
        if ef.get("ticket_risk"):
            tr = ef["ticket_risk"]
            if tr.get("error"):
                console.print(
                    f"  🎫 [yellow]Ticket-risk audit failed:[/yellow] {tr['error']}")
            else:
                s = tr.get("summary", {})
                console.print(
                    f"  🎫 [bold]Kerberos ticket risk:[/bold] "
                    f"{s.get('golden_ticket_risks', 0)} golden-ticket enabler(s), "
                    f"{s.get('silver_ticket_risks', 0)} silver-ticket enabler(s)"
                )
        if ef.get("web_advanced"):
            for ip, wa in ef["web_advanced"].items():
                for j in wa.get("jwt", []):
                    if j.get("cracked_secret"):
                        console.print(
                            f"  🔓 [bold red]JWT SECRET CRACKED[/bold red] on "
                            f"{ip}:{j.get('port')}: '{j['cracked_secret']}' — "
                            f"full token forgery possible")
                for g in wa.get("graphql", []):
                    dos = [f for f in g.get("findings", [])
                           if f.get("issue") == "schema_cycle_depth_dos"]
                    console.print(
                        f"  ⚛ [bold]GraphQL audit[/bold] {ip}{g.get('endpoint','')}: "
                        f"{g.get('type_count', 0)} types, "
                        f"{len(g.get('cycles', []))} cycle(s), "
                        f"{len(g.get('sensitive_fields', []))} sensitive field(s)"
                        + (" — [red]depth-DoS PoC available[/red]" if dos else ""))
                for d in wa.get("dom_xss", []):
                    conf = d.get("confirmed_xss", [])
                    console.print(
                        f"  🧪 [bold]DOM XSS[/bold] {d.get('url')}: "
                        f"{len(d.get('findings', []))} sink flow(s)"
                        + (f", [bold red]{len(conf)} CONFIRMED[/bold red]"
                           if conf else ""))
                if wa.get("idor_refs"):
                    console.print(
                        f"  🔢 [bold]IDOR surface[/bold] {ip}: "
                        f"{len(wa['idor_refs'])} object-reference(s) to test")
                if wa.get("dom_xss_skipped"):
                    console.print(f"  🧪 [dim]DOM XSS skipped: "
                                  f"{wa['dom_xss_skipped']}[/dim]")
        if ef.get("honeypot_indicators"):
            console.print(
                f"  🎭 Honeypot indicators on "
                f"{len(ef['honeypot_indicators'])} host(s)"
            )
        if ef.get("web_security"):
            issues = sum(len(items) for items in ef["web_security"].values())
            console.print(
                f"  🔓 [bold]Web security issues:[/bold] {issues} on "
                f"{len(ef['web_security'])} host(s)"
            )
        if ef.get("prioritization"):
            tp = ef["prioritization"]["top_priorities"]
            if tp:
                console.print(
                    f"  📊 [bold]Top priority:[/bold] "
                    f"{tp[0]['cve_id']} on {tp[0]['host_ip']} "
                    f"(score {tp[0]['score']:.0f}/100, {tp[0]['bucket']})"
                )

    _render_other_findings(args, result)
    _render_notices(result)


if __name__ == "__main__":
    sys.exit(main())
