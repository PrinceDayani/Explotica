"""Interactive setup wizard — guided scan configuration.

Invoked via `--interactive` (or no positional args), or `wizard` in the shell.
Walks the user through a tiered series of prompts:

  Tier 1 — required: scan target type + value, port range
  Tier 2 — preset: pick a profile (Discovery / Standard / Full / Max / Custom)
  Tier 3 — only if Custom: pick any module the CLI offers (from its parser)
  Tier 4 — speed, host discovery (-Pn), safe mode, outputs, credentials,
           compliance, cloud, AD, opt-in active checks

It returns the final argv as a LIST, built token by token — never joined
and re-split — so a password with spaces or a Windows path with backslashes
reaches the scan intact. Passwords are read without echo and are shown as
`***` in the "equivalent command" panel.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shlex
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional, Sequence

from rich.console import Console
from rich.markup import escape as _esc
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

log = logging.getLogger(__name__)
console = Console()


# ── Secret handling (shared with the shell) ─────────────────────────────
# Fallback when the CLI's SECRET_OPTIONS can't be imported.
_SECRET_FLAGS_FALLBACK = ("--ssh-creds", "--winrm-creds", "--ad-creds", "--db-creds",
                          "--kube-token", "--snmp-community", "--web-login-creds")


def secret_flags() -> tuple[str, ...]:
    try:
        from ..cli import SECRET_OPTIONS
        flags = tuple("--" + d.replace("_", "-") for d in SECRET_OPTIONS)
        return tuple(dict.fromkeys(flags + _SECRET_FLAGS_FALLBACK))
    except Exception:  # noqa: BLE001
        return _SECRET_FLAGS_FALLBACK


def _mask(value: str) -> str:
    if value.startswith("env:"):
        return value                       # a reference, not the secret
    if ":" in value:
        user = value.split(":", 1)[0]
        return f"{user}:***"
    return "***"


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Copy of argv with the values of secret options masked (user:***)."""
    flags = secret_flags()
    out: list[str] = []
    mask_next = False
    for tok in argv:
        tok = str(tok)
        if mask_next:
            out.append(_mask(tok))
            mask_next = False
            continue
        if tok in flags:
            out.append(tok)
            mask_next = True
            continue
        if "=" in tok and tok.split("=", 1)[0] in flags:
            name, val = tok.split("=", 1)
            out.append(f"{name}={_mask(val)}")
            continue
        out.append(tok)
    return out


def format_command(argv: Sequence[str], *, redact: bool = True) -> str:
    """How to run this scan from a terminal on THIS platform (for display)."""
    args = redact_argv(argv) if redact else [str(a) for a in argv]
    if os.name == "nt":
        return subprocess.list2cmdline(["python", "-m", "explotica", *args])
    prefix = ["python3", "-m", "explotica"]
    try:
        if os.geteuid() != 0:            # raw sockets (ARP/SYN) need root
            prefix = ["sudo", "-E", *prefix]
    except AttributeError:
        pass
    return " ".join(shlex.quote(p) for p in [*prefix, *args])


# ── Prompt wrappers (tests replace these) ───────────────────────────────
def _ask(question: str, *, default: Optional[str] = None,
         choices: Optional[list[str]] = None) -> str:
    kw = {}
    if default is not None:
        kw["default"] = default
    if choices is not None:
        kw["choices"] = choices
    return Prompt.ask(question, **kw)


def _confirm(question: str, *, default: bool = False) -> bool:
    return Confirm.ask(question, default=default)


def _secret(question: str) -> str:
    """Read a secret without echo (Rich uses getpass under the hood)."""
    return Prompt.ask(question, password=True, default="", show_default=False)


# ── Profile presets ──────────────────────────────────────────────────────
PROFILES = {
    "1": {
        "name": "Discovery only",
        "description": "Find hosts + open ports + banners. No CVE matching, "
                       "no extra probes.",
        "flags": [],
    },
    "2": {
        "name": "Standard scan",
        "description": "Services + CVE matching + active version probes + "
                       "nmap NSE vuln scripts (intrusive) + EPSS/KEV.",
        "flags": ["--vuln-scan", "--deep", "--use-nmap", "--epss-kev"],
    },
    "3": {
        "name": "Full Coverage",
        "description": "~25 modules incl. INTRUSIVE nmap NSE vuln scripts, CVE "
                       "verification and ICS probes, UDP, DNS brute force; sends "
                       "the target to NVD/Shodan/crt.sh/RDAP. Authorized targets "
                       "only (pair with Safe mode to skip intrusive checks).",
        "flags": ["--full-coverage"],
    },
    "4": {
        "name": "All The Things",
        "description": ("Full Coverage + default creds, takeover, SMTP relay, "
                        "fuzzing. LOCKOUT/DISRUPTION RISK — authorized scans only."),
        "flags": ["--all-the-things"],
    },
    "5": {
        "name": "Custom",
        "description": "Pick any module individually.",
        "flags": [],
    },
}


SPEED_MODES = {
    "1": ("Normal (16 workers — best for internet targets)", []),
    "2": ("Aggressive (128 workers — LAN)", ["--aggressive"]),
    "3": ("Ultra (256 workers, tight timeouts — fast LAN, may miss ports)", ["--ultra"]),
    "4": ("Turbo (384 workers, reckless)", ["--turbo"]),
}

# Recommended default selection for the Custom profile (all passive or benign).
_CUSTOM_DEFAULTS = ("vuln_scan", "deep", "epss_kev", "rich_intel", "ssh_enum",
                    "service_intel", "http_audit", "prioritize", "os_fp_db")


def custom_layers() -> list[tuple[str, str, str, str]]:
    """Every check the CLI offers as an on/off flag: (dest, flag, tier, desc).

    Built from the CLI's own parser + safety classification, so the wizard
    can reach every module and can't drift when one is added.
    """
    import argparse
    from ..cli import build_parser
    from ..safety_kit.safety import ACTIVE_CHECKS, INTRUSIVE_CHECKS, PASSIVE_CHECKS
    tiers = (("passive", PASSIVE_CHECKS), ("active", ACTIVE_CHECKS),
             ("intrusive", INTRUSIVE_CHECKS))
    out = []
    for action in build_parser()._actions:
        if not isinstance(action, argparse._StoreTrueAction):
            continue
        for tier, table in tiers:
            if action.dest in table:
                flag = next((o for o in action.option_strings if o.startswith("--")),
                            action.option_strings[0])
                desc = table[action.dest].split(": ", 1)[-1]
                out.append((action.dest, flag, tier, desc))
                break
    order = {"passive": 0, "active": 1, "intrusive": 2}
    out.sort(key=lambda r: order[r[2]])
    return out


def parse_selection(text: str, n: int) -> list[int]:
    """'1,3-5, 9' → [1, 3, 4, 5, 9] (1-based, de-duplicated, in range)."""
    picked: list[int] = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if a.isdigit() and b.isdigit():
                for i in range(int(a), int(b) + 1):
                    if 1 <= i <= n and i not in picked:
                        picked.append(i)
            continue
        if part.isdigit() and 1 <= int(part) <= n and int(part) not in picked:
            picked.append(int(part))
    return picked


def _print_banner() -> None:
    console.print(Panel.fit(
        "[bold blue]🛰️  Explotica Interactive Setup[/bold blue]\n"
        "[dim]Guided scan configuration — Ctrl-C to cancel anytime[/dim]",
        border_style="blue",
    ))


def _is_internet_target(target: str) -> bool:
    """Domains/hostnames and public addresses → internet; private → LAN."""
    first = re.split(r"[,\s]+", target.strip())[0] if target.strip() else ""
    try:
        net = ipaddress.ip_network(first, strict=False)
        return bool(net.is_global)
    except ValueError:
        return True                                  # a name


def _validate_target(target: str) -> Optional[str]:
    from ..safety_kit.safety import Scope
    try:
        Scope.from_target(target)
    except ValueError as e:
        return str(e)
    return None


def _prompt_target() -> tuple[str, list[str]]:
    """Returns (target_string, extra_flags_for_target_type)."""
    console.print("\n[bold]What do you want to scan?[/bold]")
    console.print("  [cyan]1[/cyan] Local LAN  (auto-discover all subnets)")
    console.print("  [cyan]2[/cyan] CIDR range (e.g. 192.168.1.0/24)")
    console.print("  [cyan]3[/cyan] Single host (IP or hostname)")
    console.print("  [cyan]4[/cyan] Domain name (will use --no-arp)")
    choice = _ask("[bold]Choice[/bold]", choices=["1", "2", "3", "4"], default="2")
    if choice == "1":
        return ("--auto", ["--auto"])
    for _ in range(3):
        if choice == "2":
            target = _ask("[bold]CIDR[/bold]", default="192.168.1.0/24").strip()
        elif choice == "3":
            target = _ask("[bold]Host (IP or hostname)[/bold]").strip()
        else:
            target = _ask("[bold]Domain[/bold] (e.g. example.com)").strip()
        err = _validate_target(target) if target else "a target is required"
        if err is None and target.startswith("-"):
            err = "a target can't start with '-'"
        if err is None:
            break
        console.print(f"[red]Invalid target:[/red] {_esc(err)}")
    else:
        raise ValueError("no valid target entered")
    flags: list[str] = []
    if choice == "4" or (choice == "3" and any(c.isalpha() for c in target)
                         and ":" not in target):
        flags.append("--no-arp")
    try:
        from ..cli import LARGE_TARGET_ADDRESSES, target_size
        n_addr, v6_block = target_size(target)
        if v6_block > LARGE_TARGET_ADDRESSES:
            console.print("[red]IPv6 ranges larger than a /112 can't be swept — "
                          "list hosts explicitly.[/red]")
            raise ValueError("IPv6 range too large")
        if n_addr > LARGE_TARGET_ADDRESSES:
            console.print(f"[yellow]{n_addr:,} addresses — that is a very large "
                          "scan.[/yellow]")
            if not _confirm("  Scan it anyway (--allow-large-target)?", default=False):
                raise ValueError("target too large")
            flags.append("--allow-large-target")
    except ImportError:
        pass
    return (target, flags)


def _prompt_ports() -> str:
    console.print("\n[bold]Port range:[/bold]")
    console.print("  [cyan]1[/cyan] Top 100 (fast — ~30s on /24)")
    console.print("  [cyan]2[/cyan] Top 1000 (recommended — ~3min on /24)")
    console.print("  [cyan]3[/cyan] All 65535 (slow — 30+ min, true full coverage)")
    console.print("  [cyan]4[/cyan] Custom (e.g. 22,80,443 or 1-1024)")
    choice = _ask("[bold]Choice[/bold]", choices=["1", "2", "3", "4"], default="2")
    if choice == "4":
        return _ask("[bold]Custom port spec[/bold]").strip() or "top1000"
    return {"1": "top100", "2": "top1000", "3": "all"}[choice]


def _prompt_speed(internet: bool) -> list[str]:
    console.print("\n[bold]Speed mode:[/bold]")
    for k, (name, _) in SPEED_MODES.items():
        console.print(f"  [cyan]{k}[/cyan] {name}")
    choice = _ask("[bold]Choice[/bold]", choices=list(SPEED_MODES.keys()),
                  default="1" if internet else "2")
    return SPEED_MODES[choice][1]


def _prompt_profile() -> tuple[list[str], str]:
    """Returns (flags, profile_name)."""
    console.print("\n[bold]Scan profile:[/bold]")
    for k, p in PROFILES.items():
        console.print(f"  [cyan]{k}[/cyan] [bold]{p['name']}[/bold]")
        console.print(f"     [dim]{p['description']}[/dim]")
    choice = _ask("[bold]Choice[/bold]", choices=list(PROFILES.keys()), default="2")
    return (list(PROFILES[choice]["flags"]), PROFILES[choice]["name"])


def _prompt_custom_layers() -> list[str]:
    """When 'Custom' is chosen, pick modules by number from one table."""
    layers = custom_layers()
    t = Table(title="Modules", show_lines=False)
    t.add_column("#", justify="right", style="dim")
    t.add_column("Flag", style="cyan")
    t.add_column("Tier")
    t.add_column("What it does")
    tier_style = {"passive": "green", "active": "yellow", "intrusive": "red"}
    for i, (_dest, flag, tier, desc) in enumerate(layers, 1):
        t.add_row(str(i), flag, f"[{tier_style[tier]}]{tier}[/{tier_style[tier]}]", desc)
    console.print(t)
    default = ",".join(str(i) for i, row in enumerate(layers, 1)
                       if row[0] in _CUSTOM_DEFAULTS)
    raw = _ask("[bold]Modules[/bold] [dim](numbers/ranges, e.g. 1,3-5)[/dim]",
               default=default)
    return [layers[i - 1][1] for i in parse_selection(raw, len(layers))]


def default_output_base(target: str, now: Optional[datetime] = None) -> str:
    """scans/scan_<target>_<timestamp> — never overwrites an earlier scan."""
    now = now or datetime.now()
    slug = re.sub(r"[^A-Za-z0-9.-]+", "_", target).strip("_")[:40] or "scan"
    return str(Path("scans") / f"scan_{slug}_{now.strftime('%Y%m%d-%H%M%S')}")


def _prompt_outputs(target: str) -> list[str]:
    console.print("\n[bold]Output formats:[/bold]")
    base = default_output_base("auto" if target == "--auto" else target)
    flags: list[str] = []
    want_json = _confirm(f"  Save JSON ({base}.json)?", default=True)
    if _confirm(f"  Save HTML report ({base}.html)?", default=True):
        flags.extend(["--report-html", f"{base}.html"])
    if _confirm("  Launch web dashboard after scan?", default=False):
        want_json = True                      # the dashboard serves the JSON
        flags.extend(["--dashboard", f"{base}.json"])
    if want_json:
        flags[:0] = ["--json", f"{base}.json"]
    return flags


def _cred_pair(user_q: str, pass_q: str) -> Optional[str]:
    user = _ask(user_q, default="").strip()
    if not user:
        return None
    if ":" in user:                           # typed user:pass anyway
        return user
    password = _secret(pass_q)
    return f"{user}:{password}" if password else user


def _prompt_creds() -> list[str]:
    console.print("\n[bold]Optional credentials[/bold] [dim](press Enter to skip; "
                  "passwords are not echoed)[/dim]")
    flags: list[str] = []
    ssh = _cred_pair("  SSH username (linux hosts)",
                     "  SSH password (Enter for key-only)")
    if ssh:
        flags.extend(["--ssh-creds", ssh])
        keyfile = _ask("  SSH key file (optional)", default="").strip()
        if keyfile:
            flags.extend(["--ssh-key", keyfile])
    winrm = _cred_pair("  WinRM username (windows hosts)", "  WinRM password")
    if winrm:
        flags.extend(["--winrm-creds", winrm])
    return flags


def _prompt_advanced() -> list[str]:
    console.print("\n[bold]Advanced options[/bold] [dim](press Enter to skip)[/dim]")
    flags: list[str] = []

    comp = _ask("  Compliance frameworks (cis,pci,hipaa)", default="").strip()
    if comp:
        flags.extend(["--compliance", comp.replace(" ", "")])

    cloud = _ask("  Cloud asset discovery keyword (S3/Azure/GCP)", default="").strip()
    if cloud:
        flags.extend(["--check-cloud", cloud])

    ad_domain = _ask("  AD domain to enumerate (DC discovery + Kerberos)",
                     default="").strip()
    if ad_domain:
        flags.extend(["--ad-enum", ad_domain])
        if _confirm("  AS-REP roast on that domain? [bold red](failed-auth logs)[/bold red]",
                    default=False):
            flags.append("--asrep-roast")
        ad = _cred_pair("  AD username for authenticated audits (Enter to skip)",
                        "  AD password")
        if ad:
            flags.extend(["--ad-creds", ad])
            if _confirm("  BloodHound collection?", default=False):
                flags.append("--bloodhound")
            if _confirm("  ADCS (certificate template) audit?", default=False):
                flags.append("--adcs-audit")
            if _confirm("  Kerberos ticket-risk audit?", default=False):
                flags.append("--ticket-risk")

    if _confirm("  Active web fuzzing? [bold red](authorized scans only)[/bold red]",
                default=False):
        flags.append("--web-fuzz")
        if _confirm("  Include time-based SQLi (adds 5s/param)?", default=False):
            flags.append("--sqli-time")

    return flags


def _build_command(args: list[str], use_sudo: bool = True) -> str:
    """Display string for the review panel (secrets masked). Kept for compat."""
    return format_command(args)


def _dedupe_switches(argv: list[str]) -> list[str]:
    """Drop repeated on/off switches (e.g. --vuln-scan from a profile and
    from Custom). Options with values are left untouched."""
    valued = {"--ports", "-p", "--json", "--report-html", "--dashboard", "--ssh-creds",
              "--ssh-key", "--winrm-creds", "--compliance", "--check-cloud",
              "--ad-enum", "--ad-creds"}
    out: list[str] = []
    seen: set[str] = set()
    skip_value = False
    for tok in argv:
        if skip_value:
            out.append(tok)
            skip_value = False
            continue
        if tok in valued:
            out.append(tok)
            skip_value = True
            continue
        if tok.startswith("--"):
            if tok in seen:
                continue
            seen.add(tok)
        out.append(tok)
    return out


def run_wizard() -> Optional[list[str]]:
    """Run the wizard. Returns the final argv LIST (excluding
    `python -m explotica`) or None if the user cancels."""
    _print_banner()
    try:
        return _run_wizard()
    except (KeyboardInterrupt, EOFError):
        console.print("\n[dim]Wizard cancelled.[/dim]")
        return None
    except ValueError as e:
        console.print(f"[red]Wizard stopped:[/red] {_esc(str(e))}")
        return None


def _run_wizard() -> Optional[list[str]]:
    # Tier 1: target + ports
    target, target_flags = _prompt_target()
    internet = target != "--auto" and _is_internet_target(target)
    ports = _prompt_ports()

    # Tier 2: profile
    profile_flags, profile_name = _prompt_profile()
    if profile_name == "Custom":
        profile_flags = _prompt_custom_layers()

    # Speed + discovery
    speed_flags = _prompt_speed(internet)
    discovery_flags: list[str] = []
    if target != "--auto" and _confirm(
            "  Skip host discovery and treat the target as up (-Pn)? "
            "[dim](internet hosts often drop ping/ARP)[/dim]", default=internet):
        discovery_flags.append("-Pn")

    safe_flags: list[str] = []
    if _confirm("  Safe mode — block every intrusive check (lockout, injection, "
                "fragile-device probes)?", default=False):
        safe_flags.append("--safe-mode")

    output_flags = _prompt_outputs(target)
    cred_flags = _prompt_creds()
    adv_flags = _prompt_advanced()

    full_args: list[str] = ["--auto"] if target == "--auto" else [target]
    full_args.extend(f for f in target_flags if f != "--auto")
    full_args.extend(["--ports", ports])
    full_args.extend(profile_flags)
    full_args.extend(speed_flags)
    full_args.extend(discovery_flags)
    full_args.extend(safe_flags)
    full_args.extend(output_flags)
    full_args.extend(cred_flags)
    full_args.extend(adv_flags)
    full_args = _dedupe_switches(full_args)

    console.print()
    console.print(Panel.fit(
        f"[bold]Equivalent command:[/bold]\n[cyan]{_esc(format_command(full_args))}[/cyan]"
        + ("\n[dim]Passwords are shown as *** — or pass them via env:NAME "
           "(e.g. --ssh-creds env:MY_SSH).[/dim]"
           if any(f in full_args for f in secret_flags()) else ""),
        title="Review",
        border_style="green",
    ))

    if not _confirm("[bold green]Confirm and run?[/bold green]", default=True):
        console.print("[dim]Cancelled.[/dim]")
        return None
    return full_args


__all__ = ["run_wizard", "redact_argv", "format_command", "secret_flags",
           "custom_layers", "parse_selection", "default_output_base", "PROFILES",
           "SPEED_MODES"]
