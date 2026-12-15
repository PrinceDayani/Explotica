"""Interactive REPL shell — stays alive between actions.

Launch with `python -m explotica --shell`. From the prompt:

  explotica> scan 192.168.1.0/24 --full-coverage --turbo
  explotica> hosts
  explotica> host 192.168.1.200
  explotica> cves --severity CRITICAL
  explotica> dashboard
  explotica> save scans/my.json
  explotica> quit

Scans run, results stay in memory, you query them with shell commands.
No restart between scans — the same session can scan multiple targets,
load and merge JSON files, drill into specific findings, and launch
viewers (dashboard, TUI) on the data.

Robustness contract: nothing a command does — argparse's SystemExit
(`scan --help`, a bad flag), Ctrl+C, an unbalanced quote, a crash inside a
module — ends the REPL or drops the scan in memory. Only quit/exit/EOF do.
Everything printed from scan data is escaped before it reaches Rich markup,
and secrets are masked in anything echoed (commands, history).
"""

from __future__ import annotations

import cmd
import contextlib
import io
import json
import logging
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

from rich.console import Console
from rich.markup import escape as _rich_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.hostkey import host_sort_key, ip_sort_key

log = logging.getLogger(__name__)
console = Console()

SCANS_DIR = Path("scans")


def _esc(value) -> str:
    """Escape any value (not just str) for Rich markup."""
    return _rich_escape("" if value is None else str(value))


def split_args(text: str) -> list[str]:
    """Split a command line like a shell would, but keep Windows paths.

    POSIX shlex treats backslash as an escape, so `C:\\Users\\me` became
    `C:Usersme`. On Windows backslashes are literal; quotes still group.
    Raises ValueError on an unbalanced quote.
    """
    lex = shlex.shlex(text, posix=True)
    lex.whitespace_split = True
    lex.commenters = ""
    if os.name == "nt":
        lex.escape = ""
    return list(lex)


def _quote_argv(argv: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(argv)
    return " ".join(shlex.quote(a) for a in argv)


def _readline_available() -> bool:
    try:
        import readline  # noqa: F401
        return True
    except ImportError:
        return False


def _option_value(argv: list[str], name: str) -> Optional[str]:
    """Value of `--name VALUE` / `--name=VALUE` (last one wins), else None."""
    value = None
    for i, tok in enumerate(argv):
        if tok == name and i + 1 < len(argv):
            value = argv[i + 1]
        elif tok.startswith(name + "="):
            value = tok.split("=", 1)[1]
    return value


def _strip_option(argv: list[str], name: str) -> tuple[list[str], Optional[str]]:
    """Remove `--name VALUE` / `--name=VALUE`; return (argv, last value)."""
    out: list[str] = []
    value = None
    skip = False
    for i, tok in enumerate(argv):
        if skip:
            skip = False
            continue
        if tok == name:
            if i + 1 < len(argv):
                value = argv[i + 1]
                skip = True
            continue
        if tok.startswith(name + "="):
            value = tok.split("=", 1)[1]
            continue
        out.append(tok)
    return out, value


def history_path(target: str, now: Optional[datetime] = None) -> Path:
    """scans/shell_<target>_<timestamp>.json — the shell's scan history."""
    now = now or datetime.now()
    slug = re.sub(r"[^A-Za-z0-9.-]+", "_", target or "scan").strip("_")[:40] or "scan"
    path = SCANS_DIR / f"shell_{slug}_{now.strftime('%Y%m%d-%H%M%S')}.json"
    n = 1
    while path.exists():
        n += 1
        path = SCANS_DIR / f"shell_{slug}_{now.strftime('%Y%m%d-%H%M%S')}_{n}.json"
    return path


def _scan_target_of(argv: list[str]) -> str:
    """Best-effort target name for file naming (never raises)."""
    try:
        from ..cli import build_parser
        with contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            args, _ = build_parser().parse_known_args(list(argv))
        if getattr(args, "target", None):
            return str(args.target)
        if getattr(args, "auto", False):
            return "auto"
    except (SystemExit, Exception):  # noqa: BLE001
        pass
    return "scan"


# In-shell commands that send traffic: (check dest, label, intrusive?)
_SHELL_CHECKS = {
    "ad": ("ad_enum", "ACTIVE: AD enumeration (LDAP + Kerberos user enum)", False),
    "asrep": ("asrep_roast", "INTRUSIVE: AS-REP roast (FAILED AUTH LOGS)", True),
    "sshcreds": ("ssh_creds", "INTRUSIVE: credentialed SSH login (lockout risk)", True),
    "winrm": ("winrm_creds", "INTRUSIVE: credentialed WinRM login (lockout risk)", True),
    "defaultcreds": ("check_default_creds",
                     "INTRUSIVE: default credentials (LOCKOUT RISK)", True),
    "verify": ("verify_cves", "INTRUSIVE: CVE verification probes", True),
    "fuzz": ("web_fuzz", "INTRUSIVE: web fuzzing (injection payloads)", True),
    "takeover": ("check_takeover", "INTRUSIVE: subdomain takeover HTTP requests", True),
    "smtp": ("smtp_audit", "INTRUSIVE: SMTP open-relay + VRFY/EXPN test", True),
    "cloud": ("check_cloud", "ACTIVE: cloud bucket name enumeration (third-party)", False),
    "spider": ("netfabric", "ACTIVE: recursive subnet discovery (probes routers)", False),
}


class ExploticaShell(cmd.Cmd):
    intro = (
        "\n[bold blue]🛰️  Explotica Interactive Shell[/bold blue]\n"
        "[dim]Type 'help' for commands, 'scans' for past scans, 'quit' to exit.[/dim]"
    )
    prompt = "[bold green]explotica>[/bold green] "

    def __init__(self):
        super().__init__()
        self.scan_result = None        # current ScanResult (in-memory)
        self.scan_path: Optional[Path] = None  # last loaded/saved path
        self.safe_mode = False
        self._dirty = False            # in-memory scan changed since load/save
        self._last_listing: Optional[list[Path]] = None   # order of last `scans`
        self._history: list[str] = []  # redacted command history (this session)
        self._authorized: set[tuple[str, str]] = set()
        self._has_completion = False
        self.intro_text = self.intro
        self._update_prompt()

    def _update_prompt(self) -> None:
        """Reflect the loaded scan in the prompt so you always know your context.

        Empty:  explotica>
        Loaded: explotica[10.0.0.0/24 | 5h | 12cve/3kev]>
        """
        safe = " [green]\\[safe][/green]" if self.safe_mode else ""
        if self.scan_result is None:
            self.prompt = ("[bold green]explotica>[/bold green] " if not safe
                           else f"[bold green]explotica[/bold green]{safe}[bold green]>[/bold green] ")
            return
        sr = self.scan_result
        tgt = sr.target or "?"
        if len(tgt) > 22:
            tgt = tgt[:21] + "…"
        cve = sum(len(p.cves) for h in sr.hosts for p in h.ports)
        kev = sum(1 for h in sr.hosts for p in h.ports for c in p.cves
                  if getattr(c, "in_kev", False))
        ctx = f"{tgt} | {len(sr.hosts)}h"
        if cve:
            ctx += f" | {cve}cve" + (f"/{kev}kev" if kev else "")
        # \\[ renders a literal '[' in Rich markup; the ']' is literal already.
        self.prompt = (f"[bold green]explotica[/bold green]"
                       f"[dim]\\[{_esc(ctx)}][/dim]{safe}"
                       f"[bold green]>[/bold green] ")

    # ── loading helpers ──────────────────────────────────────────────────
    def _load_file(self, path: Path) -> bool:
        """Load a scan JSON into memory. Never raises; prints why on failure."""
        from ..core.models import ScanResult
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("not a scan file (top-level JSON is not an object)")
            result = ScanResult.from_dict(data)
        except Exception as e:  # noqa: BLE001 — bad file must not kill the shell
            console.print(f"[red]Could not load[/red] {_esc(path)}: "
                          f"{_esc(type(e).__name__)}: {_esc(e)}")
            return False
        self.scan_result = result
        self.scan_path = path
        self._dirty = False
        self._update_prompt()
        return True

    def _try_autoload(self) -> bool:
        """If no scan in memory, load the most recent valid JSON in ./scans/."""
        if self.scan_result is not None:
            return True
        from .scan_history import list_scans
        for meta in list_scans(SCANS_DIR, sort="recent"):
            if not meta.ok:
                continue
            if self._load_file(meta.path):
                console.print(f"[dim]Auto-loaded most recent scan: "
                              f"[cyan]{_esc(meta.path)}[/cyan][/dim]")
                return True
        return False

    def _require_scan(self) -> bool:
        """Return True if a scan is in memory (auto-loading if needed)."""
        if self.scan_result is not None:
            return True
        if self._try_autoload():
            return True
        console.print("[yellow]No scan in memory.[/yellow]")
        console.print("  Run a fresh scan:  [cyan]scan <target> --full-coverage[/cyan]")
        console.print("  Or load a previous one:  [cyan]scans[/cyan] then [cyan]load <#>[/cyan]")
        return False

    def _ensure_on_disk(self) -> Optional[Path]:
        """Make sure the in-memory scan exists as a file (saving to scans/
        history if needed) — for viewers that read a path."""
        if self.scan_result is None:
            return None
        if self.scan_path is None or self._dirty or not self.scan_path.exists():
            # Never overwrite the file the user loaded: changes go to history.
            if not self._write_scan(history_path(self.scan_result.target or "scan")):
                return None
        return self.scan_path

    def _write_scan(self, path: Path) -> bool:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(json.dumps(self.scan_result.to_dict(), indent=2),
                           encoding="utf-8")
            tmp.replace(path)
        except OSError as e:
            console.print(f"[red]Could not write[/red] {_esc(path)}: {_esc(e)}")
            return False
        self.scan_path = path
        self._dirty = False
        return True

    # ── runtime-state hygiene ────────────────────────────────────────────
    def _reset_runtime_state(self) -> None:
        """Undo process-wide state a command (or an in-process scan) left
        behind: active scope, safe-mode, and any Rich live display that an
        early return in the CLI didn't stop (it would draw over the prompt)."""
        try:
            from ..safety_kit.safety import SafeMode, set_active_scope, set_safe_mode
            set_active_scope(None)
            set_safe_mode(SafeMode.disabled())
        except Exception:  # noqa: BLE001
            pass
        try:
            from .. import cli as _cli
            con = getattr(_cli, "console", None)
            stack = getattr(con, "_live_stack", None)
            for _ in range(8):
                if not stack:
                    break
                before = len(stack)
                try:
                    stack[-1].stop()
                except Exception:  # noqa: BLE001
                    pass
                if len(stack) == before:
                    con.clear_live()
        except Exception:  # noqa: BLE001
            pass

    @contextlib.contextmanager
    def _guarded(self, command: str, target: Optional[str],
                 auth_label: Optional[str] = None) -> Iterator[bool]:
        """Gate an in-shell command that sends traffic: safe-mode, one-time
        authorization per target, and the target's scope while it runs.
        Yields False when the command must not run."""
        check, label, intrusive = _SHELL_CHECKS[command]
        if self.safe_mode and intrusive:
            console.print(f"[yellow]Blocked by safe mode:[/yellow] {_esc(label)}  "
                          "[dim](`safemode off` to allow)[/dim]")
            yield False
            return
        tgt = auth_label or target or "?"
        if (tgt, check) not in self._authorized:
            from ..safety_kit.safety import show_authorization_banner
            if not show_authorization_banner(target=tgt, active_checks=[label],
                                             stream=sys.stderr):
                console.print("[red]Authorization not confirmed — skipped.[/red]")
                yield False
                return
            self._authorized.add((tgt, check))
        from ..safety_kit.safety import (SafeMode, Scope, set_active_scope,
                                         set_safe_mode)
        set_safe_mode(SafeMode.safe_all() if self.safe_mode else SafeMode.disabled())
        if target:
            try:
                set_active_scope(Scope.from_target(target))
            except ValueError as e:
                console.print(f"[yellow]Scope:[/yellow] {_esc(e)} — no scope enforced.")
                set_active_scope(None)
        try:
            yield True
        finally:
            self._reset_runtime_state()

    # ── Lifecycle ────────────────────────────────────────────────────────
    def preloop(self) -> None:
        intro = self.intro_text
        if _readline_available():
            intro += "\n[dim]Tab-completes commands & paths; ↑/↓ recall history.[/dim]"
        else:
            intro += ("\n[dim]Tab completion needs readline (pip install pyreadline3 "
                      "on Windows); `history` lists this session's commands.[/dim]")
        console.print(Panel.fit(intro, border_style="blue"))

    def _setup_completion(self) -> bool:
        """Wire readline tab-completion. We override cmdloop (for the Rich
        prompt), which skips cmd.Cmd's own readline setup — so we redo it here.
        Returns True if completion is active (readline present)."""
        try:
            import readline
        except ImportError:
            return False
        try:
            readline.set_completer(self.complete)
            readline.set_completer_delims(" \t\n")
            readline.parse_and_bind("tab: complete")
        except Exception:  # noqa: BLE001 — partial readline ports
            return False
        return True

    def _complete_path(self, text: str) -> list[str]:
        import glob
        text = text or ""
        out = []
        for m in glob.glob(text + "*"):
            out.append(m + ("/" if Path(m).is_dir() else ""))
        return out

    def complete_load(self, text, line, begidx, endidx):
        from .scan_history import list_scans
        names = [m.name for m in list_scans(SCANS_DIR) if m.name.startswith(text)]
        return names + self._complete_path(text)

    def complete_save(self, text, line, begidx, endidx):
        return self._complete_path(text)

    def cmdloop(self, intro=None):
        # Rich-friendly prompt rendering — use console.input for color prompts.
        self._has_completion = self._setup_completion()
        self.preloop()
        while True:
            try:
                line = console.input(self.prompt)
            except KeyboardInterrupt:
                console.print("\n[dim](Ctrl+C — type 'quit' to leave)[/dim]")
                continue
            except EOFError:
                console.print("\n[dim]Bye.[/dim]")
                return
            if line is None:
                return
            if self.onecmd(line.strip()):
                return

    def onecmd(self, line: str) -> bool:
        """Dispatch one command; nothing but quit/exit/EOF may end the REPL."""
        line = (line or "").strip()
        if line:
            self._history.append(self._redact_line(line))
        try:
            return bool(super().onecmd(line))
        except SystemExit as e:
            if e.code not in (0, None):
                console.print(f"[yellow]Command exited (code {_esc(e.code)}).[/yellow]")
            return False
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted.[/yellow] [dim](the scan in memory "
                          "is kept)[/dim]")
            return False
        except Exception as e:  # noqa: BLE001 — a command bug must not kill the shell
            log.debug("shell command failed: %s", line, exc_info=True)
            console.print(f"[red]Error:[/red] {_esc(type(e).__name__)}: {_esc(e)}")
            return False
        finally:
            self._reset_runtime_state()

    def emptyline(self) -> bool:
        return False  # don't repeat last command

    def default(self, line: str) -> bool:
        console.print(f"[red]Unknown command:[/red] {_esc(line)}")
        console.print("[dim]Type 'help' to see available commands.[/dim]")
        return False

    @staticmethod
    def _redact_line(line: str) -> str:
        from .interactive import redact_argv
        head, _, rest = line.partition(" ")
        if head in ("sshcreds", "winrm") and rest.strip():
            first, _, tail = rest.strip().partition(" ")
            user = first.split(":", 1)[0]
            return f"{head} {user}:*** {tail}".rstrip() if ":" in first else line
        try:
            tokens = split_args(line)
        except ValueError:
            return line
        redacted = redact_argv(tokens)
        return line if redacted == tokens else _quote_argv(redacted)

    # ── Help ─────────────────────────────────────────────────────────────
    def do_help(self, arg: str) -> bool:
        if arg:
            return super().do_help(arg)
        t = Table(title="Commands", show_lines=False)
        t.add_column("Command", style="cyan")
        t.add_column("What it does")
        rows = [
            ("─── Scan setup ───", ""),
            ("scan <target> [opts]", "Fresh scan (e.g. `scan 192.168.1.0/24 --full-coverage`); "
                                     "saved to scans/ automatically"),
            ("scan --help", "All scan options"),
            ("profiles", "Show scan types (Discovery/Standard/Full/All-Things)"),
            ("auto [opts]", "Auto-discover & scan all local subnets"),
            ("wizard", "Guided setup wizard"),
            ("safemode [on|off]", "Block every intrusive check (scans + shell commands)"),
            ("listnet", "List local subnets without scanning"),
            ("spider <cidr> [--depth N]", "Recursive subnet discovery (network spider)"),
            ("scans [--risk|--size]", "List past scans (pick with `load <#>`)"),
            ("load <index|name|file>", "Load a past scan (`load 1` = row 1 of the last list)"),
            ("save [<file.json>]", "Save current scan"),
            ("clear", "Drop loaded scan"),
            ("─── Browse / query ───", ""),
            ("status", "Current scan summary"),
            ("hosts [--up-only] [--has-cves]", "List hosts"),
            ("host <ip>", "Host detail"),
            ("cves [--severity X] [--kev]", "List CVEs"),
            ("cve <CVE-ID>", "CVE detail + affected hosts"),
            ("ports [--service X]", "List all open ports (TCP and UDP)"),
            ("port <num>[/udp]", "Hosts with that port open"),
            ("priorities", "Top 10 by smart score"),
            ("notices", "Why a result may be incomplete"),
            ("extra [<key>]", "Show extra_findings (summary, or one section)"),
            ("─── Active checks (ask for authorization) ───", ""),
            ("ad <domain>", "Active Directory enumeration"),
            ("asrep <domain>", "AS-REP roast hash extraction"),
            ("sshcreds user:pass [--key F]", "Credentialed SSH scan"),
            ("winrm user:pass", "Credentialed WinRM (Windows) scan"),
            ("defaultcreds", "Test default creds against scan"),
            ("verify", "CVE verification probes (Shellshock/BlueKeep/Log4Shell/ProxyShell/Apache path traversal)"),
            ("fuzz [--sqli-time]", "Active web fuzzing on HTTP services"),
            ("takeover [sub1 sub2 …]", "Subdomain takeover check"),
            ("cloud <keyword>", "Cloud asset discovery"),
            ("smtp <host>", "SMTP open relay + VRFY/EXPN audit"),
            ("─── Output / view ───", ""),
            ("compliance <cis|pci|hipaa>", "Compliance evaluation"),
            ("report html|pdf|md <file>", "Write report (quote paths with spaces)"),
            ("dashboard [port]", "Web dashboard (Ctrl+C returns to the shell)"),
            ("tui", "Textual TUI"),
            ("plugins", "List installed plugins (not loaded)"),
            ("history", "Commands typed this session (secrets masked)"),
            ("quit / exit / q", "Leave"),
        ]
        for cmd_name, desc in rows:
            t.add_row(cmd_name, desc)
        console.print(t)
        return False

    # ── Scan ─────────────────────────────────────────────────────────────
    def do_scan(self, arg: str) -> bool:
        """Run a scan: `scan <target> [args ...]` (`scan --help` for options)"""
        if not arg.strip():
            console.print("[red]Usage:[/red] scan <target> [options]")
            console.print("[dim]Example: scan 192.168.1.0/24 --full-coverage --turbo[/dim]")
            return False
        try:
            argv = split_args(arg)
        except ValueError as e:
            console.print(f"[red]Could not parse the command:[/red] {_esc(e)} "
                          "[dim](check your quotes)[/dim]")
            return False
        self.run_scan_argv(argv)
        return False

    def _call_cli(self, argv: list[str]) -> Optional[int]:
        """Run `explotica <argv>` in-process. Returns its exit code, or None
        if it crashed. Never raises."""
        from ..cli import main as cli_main
        prev_handler = None
        on_main = threading.current_thread() is threading.main_thread()
        if on_main:
            prev_handler = signal.getsignal(signal.SIGINT)
        try:
            rc = cli_main(list(argv))
            return rc if isinstance(rc, int) else 0
        except SystemExit as e:          # argparse: --help (0) / bad flag (2)
            code = e.code
            if code in (0, None):
                return 0
            if isinstance(code, int):
                return code
            console.print(_esc(code))
            return 1
        except KeyboardInterrupt:
            console.print("\n[yellow]Scan interrupted.[/yellow]")
            return 130
        except Exception as e:  # noqa: BLE001
            log.debug("in-process scan crashed", exc_info=True)
            console.print(f"[red]Scan error:[/red] {_esc(type(e).__name__)}: {_esc(e)}")
            return None
        finally:
            if on_main and prev_handler is not None:
                try:
                    if signal.getsignal(signal.SIGINT) is not prev_handler:
                        signal.signal(signal.SIGINT, prev_handler)
                except (ValueError, OSError, TypeError):
                    pass
            self._reset_runtime_state()

    def run_scan_argv(self, argv: list[str]) -> Optional[int]:
        """Run a scan from an argv LIST (from `scan` or the wizard), save it
        to scans/ and load it. Returns the CLI exit code (None = crashed)."""
        argv = [str(a) for a in argv]
        if any(a in ("-h", "--help", "--version") for a in argv):
            return self._call_cli(argv)
        if any(a in ("--shell", "-i", "--interactive") for a in argv):
            console.print("[yellow]Use the `wizard` command for guided setup "
                          "(--shell/--interactive don't apply here).[/yellow]")
            return None
        # The CLI's --dashboard blocks inside the scan and needs its own JSON;
        # run the shell's dashboard on the loaded result instead.
        argv, dash = _strip_option(argv, "--dashboard")
        argv, dash_port = _strip_option(argv, "--dashboard-port")
        want_dashboard = dash is not None
        if self.safe_mode and "--safe-mode" not in argv:
            argv.append("--safe-mode")
        json_path = _option_value(argv, "--json")
        if json_path is None:
            json_path = str(history_path(_scan_target_of(argv)))
            argv += ["--json", json_path]

        from .interactive import redact_argv
        console.print(f"[dim]Running: explotica {_esc(_quote_argv(redact_argv(argv)))}[/dim]\n")
        started = time.time()
        rc = self._call_cli(argv)

        out = Path(json_path)
        fresh = False
        try:
            fresh = out.exists() and out.stat().st_mtime >= started - 2
        except OSError:
            pass
        if fresh and self._load_file(out):
            sr = self.scan_result
            n_err = sum(1 for n in sr.notices if isinstance(n, dict) and n.get("level") == "error")
            if rc == 130:
                console.print(f"\n[yellow]Scan interrupted — partial results loaded[/yellow] "
                              f"({len(sr.hosts)} hosts) from [cyan]{_esc(out)}[/cyan]")
            elif rc not in (0, None) or n_err:
                console.print(f"\n[yellow]⚠ Scan finished with errors — loaded what it "
                              f"found[/yellow] ({len(sr.hosts)} hosts). "
                              f"[dim]See `notices`.[/dim]")
            else:
                console.print(f"\n[green]✓ Scan loaded into memory[/green] "
                              f"({len(sr.hosts)} hosts) — saved to [cyan]{_esc(out)}[/cyan]")
            if sr.notices:
                console.print(f"[dim]{len(sr.notices)} notice(s): run `notices` to see "
                              "what was skipped or failed.[/dim]")
            if want_dashboard:
                self.do_dashboard(dash_port or "")
        elif rc is not None:
            if rc == 0:
                console.print("[dim]No scan results were written.[/dim]")
            else:
                console.print(f"[red]Scan exited with code {rc}[/red] — no results "
                              "written. [dim]The scan in memory (if any) is unchanged.[/dim]")
        return rc

    # ── Load / Save / Status ─────────────────────────────────────────────
    def do_load(self, arg: str) -> bool:
        """Load a past scan: `load <index|name|file.json>`

        A number refers to the row in the last `scans` listing you saw (any
        sort order); otherwise a bare name in scans/ or a path.
        """
        ref = arg.strip()
        if not ref:
            console.print("[red]Usage:[/red] load <index|name|file.json>  "
                          "[dim](see `scans` for the list)[/dim]")
            return False
        from . import scan_history
        path = scan_history.resolve_scan(ref, SCANS_DIR, listing=self._last_listing)
        if path is None:
            console.print(f"[red]Not found:[/red] {_esc(ref)}  "
                          "[dim](try `scans` to list available)[/dim]")
            return False
        if self._load_file(Path(path)):
            console.print(f"[green]✓ Loaded[/green] {len(self.scan_result.hosts)} "
                          f"hosts from [cyan]{_esc(path)}[/cyan]")
        return False

    def do_scans(self, arg: str) -> bool:
        """List past scans in scans/: `scans [--risk|--size]` then `load <n>`."""
        from . import scan_history
        sort = "recent"
        if "--risk" in arg:
            sort = "risk"
        elif "--size" in arg:
            sort = "size"
        metas = scan_history.list_scans(sort=sort)
        if not metas:
            console.print("[dim]No saved scans in ./scans/. Run `scan` first "
                          "(results are saved there automatically).[/dim]")
            return False
        self._last_listing = [m.path for m in metas]
        t = Table(title=f"Past scans ({sort})", show_lines=False)
        t.add_column("#", style="dim", justify="right")
        t.add_column("Target", style="cyan")
        t.add_column("Up/Hosts", justify="right")
        t.add_column("Ports", justify="right")
        t.add_column("CVEs")
        t.add_column("When", style="dim")
        t.add_column("File", style="dim")
        for i, m in enumerate(metas, 1):
            tgt, hosts, ports, cves, age, name = m.row()
            cve_cell = f"[red]{_esc(cves)}[/red]" if m.kev_count else _esc(cves)
            t.add_row(str(i), _esc(tgt), _esc(hosts), _esc(ports), cve_cell,
                      _esc(age), _esc(name))
        console.print(t)
        console.print("[dim]Load one with[/dim] [cyan]load <#>[/cyan] "
                      "[dim](numbers follow this table's order).[/dim]")
        return False

    def do_save(self, arg: str) -> bool:
        """Save scan to JSON: `save [file.json]`"""
        if not self.scan_result:
            console.print("[red]No scan loaded.[/red] Run `scan` or `load` first.")
            return False
        try:
            parts = split_args(arg)
        except ValueError as e:
            console.print(f"[red]Could not parse the path:[/red] {_esc(e)}")
            return False
        if parts:
            path = Path(" ".join(parts))
        else:
            path = self.scan_path or history_path(self.scan_result.target or "scan")
        if self._write_scan(path):
            console.print(f"[green]✓ Saved to[/green] [cyan]{_esc(path)}[/cyan]")
        return False

    def do_status(self, arg: str) -> bool:
        if not self.scan_result:
            console.print("[dim]No scan in memory. Use 'scan' or 'load'.[/dim]")
            return False
        sr = self.scan_result
        open_ports = [p for h in sr.hosts for p in h.open_ports()]
        udp = sum(1 for p in open_ports if (p.protocol or "tcp").lower() == "udp")
        total_cves = sum(len(p.cves) for h in sr.hosts for p in h.ports)
        kev = sum(1 for h in sr.hosts for p in h.ports for c in p.cves if c.in_kev)
        dur = sr.duration_s if isinstance(sr.duration_s, (int, float)) else None
        console.print(Panel.fit(
            f"[bold]Target:[/bold] {_esc(sr.target)}\n"
            f"[bold]Hosts:[/bold] {len(sr.hosts)}\n"
            f"[bold]Open ports:[/bold] {len(open_ports) - udp} TCP, {udp} UDP\n"
            f"[bold]CVEs:[/bold] {total_cves} ({kev} KEV)\n"
            f"[bold]Duration:[/bold] {f'{dur:.1f}s' if dur is not None else '?'}\n"
            f"[bold]Notices:[/bold] {len(sr.notices)}"
            + (" [dim](run `notices`)[/dim]" if sr.notices else "") + "\n"
            f"[bold]Safe mode:[/bold] {'on' if self.safe_mode else 'off'}\n"
            f"[bold]Source:[/bold] {_esc(self.scan_path or 'in-memory')}"
            + (" [yellow](unsaved changes)[/yellow]" if self._dirty else ""),
            title="Current scan",
            border_style="green",
        ))
        return False

    def do_notices(self, arg: str) -> bool:
        """Show the scan's notices (skipped / failed / degraded checks)."""
        if not self._require_scan():
            return False
        notices = [n for n in self.scan_result.notices if isinstance(n, dict)]
        if not notices:
            console.print("[green]No notices — every requested check ran.[/green]")
            return False
        style = {"error": "red", "warning": "yellow", "info": "cyan"}
        for n in notices:
            lvl = str(n.get("level") or "warning").lower()
            s = style.get(lvl, "yellow")
            count = n.get("count")
            console.print(f"  [{s}]{_esc(lvl.upper()):<7}[/{s}] [dim]{_esc(n.get('source'))}[/dim] "
                          f"{_esc(n.get('message'))}"
                          + (f" [dim](×{count})[/dim]" if isinstance(count, int) and count > 1 else ""))
        return False

    def do_clear(self, arg: str) -> bool:
        self.scan_result = None
        self.scan_path = None
        self._dirty = False
        self._update_prompt()
        console.print("[dim]Scan cleared.[/dim]")
        return False

    def do_safemode(self, arg: str) -> bool:
        """`safemode on|off` — when on, scans get --safe-mode and intrusive
        shell commands (defaultcreds, fuzz, verify, asrep, creds, smtp,
        takeover) are refused."""
        a = arg.strip().lower()
        if a in ("on", "1", "true", "yes"):
            self.safe_mode = True
        elif a in ("off", "0", "false", "no"):
            self.safe_mode = False
        elif a:
            console.print("[red]Usage:[/red] safemode [on|off]")
            return False
        self._update_prompt()
        console.print("Safe mode is " + ("[green]ON[/green] — intrusive checks are blocked."
                                         if self.safe_mode else
                                         "[yellow]OFF[/yellow] — intrusive checks allowed "
                                         "(after authorization)."))
        return False

    # ── Browse ───────────────────────────────────────────────────────────
    _SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    _SEV_MARKUP = {4: "[red]CRITICAL[/red]", 3: "[orange1]HIGH[/orange1]",
                   2: "[yellow]MEDIUM[/yellow]", 1: "[green]LOW[/green]"}

    def do_hosts(self, arg: str) -> bool:
        if not self._require_scan():
            return False
        flags = arg.split()
        up_only = "--up-only" in flags
        has_cves = "--has-cves" in flags

        t = Table(title=f"Hosts ({_esc(self.scan_result.target)})", show_lines=False)
        t.add_column("IP", style="cyan")
        t.add_column("Hostname")
        t.add_column("MAC", style="dim")
        t.add_column("Vendor")
        t.add_column("Open TCP/UDP", justify="right")
        t.add_column("CVEs", justify="right")
        t.add_column("Worst", style="bold")
        for h in sorted(self.scan_result.hosts, key=host_sort_key):
            if up_only and not h.is_up:
                continue
            cves = [c for p in h.ports for c in p.cves]
            if has_cves and not cves:
                continue
            worst = max((self._SEV_ORDER.get((c.severity or "").upper(), 0) for c in cves),
                        default=0)
            opened = h.open_ports()
            udp = sum(1 for p in opened if (p.protocol or "tcp").lower() == "udp")
            # Everything here is attacker-influenced — escape before it hits a
            # Rich table cell (cells parse markup by default).
            t.add_row(_esc(h.ip), _esc(h.hostname) if h.hostname else "-",
                      _esc((h.mac or "-")[:17]), _esc((h.vendor or "-")[:18]),
                      f"{len(opened) - udp}/{udp}", str(len(cves)),
                      self._SEV_MARKUP.get(worst, "-"))
        console.print(t)
        return False

    def do_host(self, arg: str) -> bool:
        """Show details for one host: `host <ip>`"""
        ip = arg.strip()
        if not self._require_scan():
            return False
        target = next((h for h in self.scan_result.hosts if h.ip == ip), None)
        if not target:
            console.print(f"[red]Host {_esc(ip)} not found[/red]")
            return False
        # Text.append never parses markup, so scan data is safe here.
        lines = Text()
        lines.append(f"{target.ip}\n", style="bold cyan")
        if target.hostname:
            lines.append(f"  hostname: {target.hostname}\n")
        if target.mac:
            lines.append(f"  MAC: {target.mac}  vendor: {target.vendor or '-'}\n")
        if isinstance(target.os_hint, dict):
            lines.append(f"  OS: {target.os_hint.get('os_family')} (TTL={target.ttl})\n")
        if isinstance(target.udp_services, dict) and target.udp_services:
            lines.append(f"  UDP intel: {', '.join(map(str, target.udp_services))}\n")
        hidden = len(target.ports) - len(target.open_ports())
        if hidden:
            lines.append(f"  ({hidden} closed/filtered port(s) not shown)\n", style="dim")
        lines.append("\n")
        for p in sorted(target.open_ports(), key=lambda p: ((p.protocol or "tcp"), p.number)):
            lines.append(f"  {p.number}/{p.protocol}", style="bold green")
            if p.service:
                lines.append(f" {p.service}" + (" (guess)" if p.iana_guess else ""))
            if p.product_name:
                lines.append(f"  [{p.product_name} {p.product_version or ''}]".rstrip(),
                             style="yellow")
            lines.append("\n")
            if p.banner:
                lines.append(f"    {p.banner[:120]}\n", style="dim")
            for c in sorted(p.cves, key=lambda x: (
                not x.in_kev, -(x.epss_score or 0), -(x.cvss or 0)
            ))[:5]:
                sev = (c.severity or "?").upper()
                marker = " KEV" if c.in_kev else ""
                lines.append(f"    {sev:<10} {c.cvss or '?':<5} {c.id}{marker}\n")
        console.print(lines)
        return False

    def do_cves(self, arg: str) -> bool:
        if not self._require_scan():
            return False
        flags = arg.split()
        severity_filter = None
        kev_only = False
        for i, f in enumerate(flags):
            if f == "--severity" and i + 1 < len(flags):
                severity_filter = flags[i + 1].upper()
            elif f == "--kev":
                kev_only = True

        all_cves = []
        for h in self.scan_result.hosts:
            for p in h.ports:
                for c in p.cves:
                    if severity_filter and (c.severity or "").upper() != severity_filter:
                        continue
                    if kev_only and not c.in_kev:
                        continue
                    all_cves.append((h.ip, p.number, c))

        seen: dict[str, list] = {}
        for ip, port, c in all_cves:
            seen.setdefault(c.id, []).append((ip, port, c))

        t = Table(title=f"CVEs ({len(seen)} unique, {len(all_cves)} total findings)")
        t.add_column("CVE", style="cyan")
        t.add_column("Sev", style="bold")
        t.add_column("CVSS", justify="right")
        t.add_column("EPSS", justify="right")
        t.add_column("KEV")
        t.add_column("Hosts", justify="right")

        sorted_cves = sorted(seen.items(), key=lambda kv: (
            not kv[1][0][2].in_kev,
            -(kv[1][0][2].epss_score or 0),
            -(kv[1][0][2].cvss or 0),
        ))
        for cve_id, occs in sorted_cves[:50]:
            c = occs[0][2]
            sev = (c.severity or "?").upper()
            sev_str = {"CRITICAL": "[red]CRITICAL[/red]",
                       "HIGH": "[orange1]HIGH[/orange1]",
                       "MEDIUM": "[yellow]MEDIUM[/yellow]",
                       "LOW": "[green]LOW[/green]"}.get(sev, _esc(sev))
            t.add_row(_esc(cve_id), sev_str,
                      f"{c.cvss:.1f}" if isinstance(c.cvss, (int, float)) else "-",
                      f"{c.epss_score:.2f}" if isinstance(c.epss_score, (int, float)) else "-",
                      "[red bold]KEV[/red bold]" if c.in_kev else "",
                      str(len(occs)))
        console.print(t)
        if len(seen) > 50:
            console.print(f"[dim](showing top 50 of {len(seen)})[/dim]")
        return False

    def do_cve(self, arg: str) -> bool:
        """Show CVE detail + hosts affected: `cve <CVE-ID>`"""
        cve_id = arg.strip()
        if not self._require_scan():
            return False
        affected = []
        cve_obj = None
        for h in self.scan_result.hosts:
            for p in h.ports:
                for c in p.cves:
                    if c.id == cve_id:
                        affected.append((h.ip, p.number, p.protocol))
                        cve_obj = c
        if not cve_obj:
            console.print(f"[red]CVE {_esc(cve_id)} not in current scan[/red]")
            return False
        console.print(Panel.fit(
            f"[bold cyan]{_esc(cve_obj.id)}[/bold cyan]\n"
            f"Severity: [bold]{_esc(cve_obj.severity)}[/bold]  CVSS: {_esc(cve_obj.cvss)}\n"
            f"EPSS: {_esc(cve_obj.epss_score)}  "
            f"{'[bold red]KEV-listed[/bold red]' if cve_obj.in_kev else ''}\n"
            f"Source: {_esc(cve_obj.source)}\n\n"
            f"{_esc(cve_obj.summary or '(no summary)')}",
            title="CVE detail",
            border_style="red" if cve_obj.in_kev else "yellow",
        ))
        console.print("\n[bold]Affected hosts:[/bold]")
        for ip, port, proto in affected:
            console.print(f"  {_esc(ip)}:{_esc(port)}/{_esc(proto)}")
        return False

    def do_ports(self, arg: str) -> bool:
        if not self._require_scan():
            return False
        flags = arg.split()
        svc_filter = None
        for i, f in enumerate(flags):
            if f == "--service" and i + 1 < len(flags):
                svc_filter = flags[i + 1].lower()

        port_map: dict[tuple[int, str], list[str]] = {}
        services: dict[tuple[int, str], str] = {}
        for h in self.scan_result.hosts:
            for p in h.open_ports():
                if svc_filter and (p.service or "").lower() != svc_filter:
                    continue
                key = (p.number, (p.protocol or "tcp").lower())
                port_map.setdefault(key, []).append(h.ip)
                if p.service and key not in services:
                    services[key] = p.service

        t = Table(title="Open ports across network")
        t.add_column("Port", justify="right", style="cyan")
        t.add_column("Proto")
        t.add_column("Service")
        t.add_column("Hosts", justify="right")
        for key in sorted(port_map, key=lambda k: (k[0], k[1])):
            t.add_row(str(key[0]), key[1], _esc(services.get(key, "")),
                      str(len(port_map[key])))
        console.print(t)
        return False

    def do_port(self, arg: str) -> bool:
        """List hosts with a specific port open: `port <num>[/tcp|/udp]`"""
        spec = arg.strip().lower()
        num, _, proto = spec.partition("/")
        try:
            target_port = int(num)
        except ValueError:
            console.print("[red]Usage:[/red] port <number>[/udp]")
            return False
        if not self._require_scan():
            return False
        hits = []
        for h in self.scan_result.hosts:
            for p in h.open_ports():
                if p.number == target_port and (not proto or (p.protocol or "tcp") == proto):
                    hits.append((h, p))
        if not hits:
            console.print(f"[dim]No host has port {target_port} open[/dim]")
            return False
        t = Table(title=f"Hosts with port {target_port} open")
        t.add_column("Host", style="cyan")
        t.add_column("Proto")
        t.add_column("Service")
        t.add_column("Product/version")
        t.add_column("Banner", overflow="fold")
        t.add_column("CVEs", justify="right")
        for h, p in sorted(hits, key=lambda hp: ip_sort_key(hp[0].ip)):
            prod = (f"{p.product_name} {p.product_version or ''}".strip()
                    if p.product_name else "-")
            t.add_row(_esc(h.ip), _esc(p.protocol), _esc(p.service or "-"), _esc(prod),
                      _esc((p.banner or "")[:60]), str(len(p.cves)))
        console.print(t)
        return False

    def do_priorities(self, arg: str) -> bool:
        if not self._require_scan():
            return False
        from ..vulns.prioritize import score_scan_result
        scored = score_scan_result(self.scan_result.to_dict())
        top = scored.get("top_priorities", [])
        if not top:
            console.print("[dim]No findings to prioritize[/dim]")
            return False
        t = Table(title="Top 10 priorities")
        t.add_column("Score", justify="right", style="bold")
        t.add_column("Bucket")
        t.add_column("CVE", style="cyan")
        t.add_column("Host")
        t.add_column("Reasons", overflow="fold")
        for tp in top:
            score = tp.get("score")
            t.add_row(f"{score:.0f}" if isinstance(score, (int, float)) else "?",
                      _esc(tp.get("bucket", "")), _esc(tp.get("cve_id", "")),
                      _esc(tp.get("host_ip", "")),
                      _esc("; ".join(map(str, tp.get("reasons", [])))[:80]))
        console.print(t)
        return False

    def do_compliance(self, arg: str) -> bool:
        fw = arg.strip().lower() or "cis"
        if not self._require_scan():
            return False
        from ..specialized.compliance import evaluate
        r = evaluate(self.scan_result.to_dict(), framework=fw)
        if "error" in r:
            console.print(f"[red]{_esc(r['error'])}[/red]")
            return False
        console.print(Panel.fit(
            f"[bold]{_esc(r['framework'])}[/bold]\n"
            f"Pass: {_esc(r['pass'])}  Fail: {_esc(r['fail'])}  Skip: {_esc(r['skip'])}\n"
            f"Score: {_esc(r['score_pct'])}%",
            border_style="green" if r['fail'] == 0 else "yellow",
        ))
        for res in r["results"]:
            mark = ("[green]✓[/green]" if res["outcome"] == "PASS"
                    else "[red]✗[/red]" if res["outcome"] == "FAIL"
                    else "[dim]~[/dim]")
            sev_color = {"CRITICAL": "red", "HIGH": "orange1",
                         "MEDIUM": "yellow"}.get(res["severity"], "dim")
            console.print(f"  {mark} [{sev_color}]{_esc(res['severity']):<8}[/{sev_color}] "
                          f"{_esc(res['id']):<14} {_esc(res['title'])}")
            if res["outcome"] == "FAIL" and res.get("evidence"):
                ev = res["evidence"] if isinstance(res["evidence"], list) else [res["evidence"]]
                console.print(f"     [dim]evidence: {_esc(', '.join(str(e) for e in ev[:3]))}[/dim]")
        return False

    def do_extra(self, arg: str) -> bool:
        """`extra` lists extra_findings sections; `extra <key>` shows one."""
        if not self._require_scan():
            return False
        ef = self.scan_result.extra_findings or {}
        if not ef:
            console.print("[dim]No extra findings[/dim]")
            return False
        key = arg.strip()
        if key:
            if key not in ef:
                console.print(f"[red]No section[/red] {_esc(key)}. "
                              f"[dim]Have: {_esc(', '.join(map(str, ef)))}[/dim]")
                return False
            # print_json never interprets Rich markup.
            console.print_json(json.dumps(ef[key], default=str))
            return False
        from ..output.report import EXTRA_TITLES
        for k, val in ef.items():
            size = (f"{len(val)} entries" if isinstance(val, (dict, list)) else _esc(val))
            console.print(f"[bold cyan]{_esc(k)}[/bold cyan] "
                          f"[dim]{_esc(EXTRA_TITLES.get(k, ''))}[/dim]: {size}")
        console.print("[dim]Show one with `extra <key>`; all of them in "
                      "`report html <file>`.[/dim]")
        return False

    # ── Report / view ────────────────────────────────────────────────────
    def do_report(self, arg: str) -> bool:
        """Write report: `report html|pdf|md <path>` (quote paths with spaces)"""
        try:
            parts = split_args(arg)
        except ValueError as e:
            console.print(f"[red]Could not parse:[/red] {_esc(e)}")
            return False
        if len(parts) < 2:
            console.print("[red]Usage:[/red] report html|pdf|md <path>")
            return False
        fmt, path = parts[0].lower(), " ".join(parts[1:])
        if fmt not in ("html", "pdf", "md", "markdown"):
            console.print(f"[red]Unknown format:[/red] {_esc(fmt)} [dim](html, pdf, md)[/dim]")
            return False
        if not self._require_scan():
            return False
        try:
            if fmt == "html":
                from ..output.report import write_report
                out = write_report(self.scan_result, path)
                console.print(f"[green]✓ HTML written to[/green] [cyan]{_esc(out)}[/cyan]")
            elif fmt == "pdf":
                from ..output.report_pdf import PDFReportError, write_pdf_report
                try:
                    out = write_pdf_report(self.scan_result, path, raise_errors=True)
                except PDFReportError as e:
                    console.print(f"[yellow]PDF not written:[/yellow] {_esc(e)}")
                    console.print("[dim]Try `report html <file>` and print it to PDF "
                                  "from a browser.[/dim]")
                    return False
                console.print(f"[green]✓ PDF written to[/green] [cyan]{_esc(out)}[/cyan]")
            else:
                from ..output.report_pdf import write_markdown_report
                out = write_markdown_report(self.scan_result, path)
                console.print(f"[green]✓ Markdown written to[/green] [cyan]{_esc(out)}[/cyan]")
        except OSError as e:
            console.print(f"[red]Could not write report:[/red] {_esc(e)}")
        return False

    def do_dashboard(self, arg: str) -> bool:
        """`dashboard [port]` — serve the current scan (Ctrl+C returns here)."""
        if not self._require_scan():
            return False
        from ..output.dashboard import fastapi_available, serve
        if not fastapi_available():
            console.print("[yellow]The dashboard requires fastapi + uvicorn.[/yellow]")
            console.print("  Install:  [cyan]pip install fastapi uvicorn\\[standard][/cyan]")
            console.print("  Or use the TUI instead:  [cyan]tui[/cyan]")
            return False
        port = 8765
        explicit = bool(arg.strip())
        if explicit:
            try:
                port = int(arg.strip())
                if not 1 <= port <= 65535:
                    raise ValueError
            except ValueError:
                console.print("[red]Usage:[/red] dashboard [port]")
                return False
        path = self._ensure_on_disk()
        if path is None:
            return False
        console.print("[green]Launching dashboard…[/green] [dim](its URL is "
                      "printed below; Ctrl-C stops it and returns to the "
                      "shell)[/dim]")
        try:
            serve(str(path), host="127.0.0.1", port=port, port_fallback=not explicit)
        except KeyboardInterrupt:
            console.print("\n[dim]Dashboard stopped.[/dim]")
        except OSError as e:
            console.print(f"[red]Dashboard could not start:[/red] {_esc(e)}  "
                          f"[dim](try `dashboard {port + 1}`)[/dim]")
        except SystemExit:
            console.print("[red]Dashboard could not start.[/red]")
        return False

    def do_tui(self, arg: str) -> bool:
        """Open the TUI on the loaded scan, or empty (Setup / History)."""
        try:
            import textual  # noqa: F401
        except ImportError:
            console.print("[yellow]The TUI requires the `textual` library.[/yellow]")
            console.print("  Install:  [cyan]pip install textual[/cyan]")
            console.print("  Or alternatively use the web dashboard:  [cyan]dashboard[/cyan]")
            return False
        from .tui import run
        if self.scan_result is None:
            run(None)            # empty state: Setup a scan or open History
            return False
        path = self._ensure_on_disk()
        if path is None:
            return False
        run(str(path))
        return False

    def do_history(self, arg: str) -> bool:
        """Commands typed this session (secrets masked)."""
        if not self._history:
            console.print("[dim]No commands yet.[/dim]")
            return False
        for i, line in enumerate(self._history, 1):
            console.print(f"  {i:3d}  {_esc(line)}")
        return False

    # ────────────────────────────────────────────────────────────────────
    # Module command surface — every major capability accessible from REPL
    # ────────────────────────────────────────────────────────────────────

    def do_wizard(self, arg: str) -> bool:
        """Launch the interactive setup wizard from inside the shell."""
        from .interactive import run_wizard
        wiz_args = run_wizard()
        if wiz_args:
            # The wizard returns an argv LIST: no join/re-split, so passwords
            # with spaces and Windows paths survive intact.
            self.run_scan_argv(list(wiz_args))
        return False

    def do_profiles(self, arg: str) -> bool:
        """Show the scan profiles (types of scan) and how to run each."""
        t = Table(title="Scan profiles (types of scan)", show_lines=True)
        t.add_column("Profile", style="cyan", no_wrap=True)
        t.add_column("What it does")
        t.add_column("Run it with", style="dim")
        rows = [
            ("Discovery", "Host discovery + port scan only. Fast, light touch.",
             "scan <target>"),
            ("Standard", "Discovery + CVE matching + active version probes + "
             "EPSS/KEV scoring (+ nmap NSE vuln scripts: [red]intrusive[/red]).",
             "scan <target> --vuln-scan --deep\n  --epss-kev [--use-nmap]"),
            ("Full Coverage", "~25 modules: vuln, deep, TLS/HTTP/SMB intel, UDP, "
             "web-crawl, DNS brute force, OS-fp, prioritize — and [red]intrusive[/red] "
             "nmap vuln scripts, CVE verification, ICS probes; sends the target to "
             "NVD/Shodan/crt.sh/RDAP. Add --safe-mode to skip the intrusive part.",
             "scan <target> --full-coverage"),
            ("All The Things", "Full Coverage + [red]ACTIVE[/red] checks "
             "(default-creds, takeover, SMTP relay, web-fuzz). Lockout risk — "
             "authorized targets only.",
             "scan <target> --all-the-things"),
            ("Custom", "Pick exactly the modules you want, or use the wizard.",
             "wizard"),
        ]
        for name, what, how in rows:
            t.add_row(name, what, how)
        console.print(t)
        console.print("[dim]Speed: add [cyan]--aggressive[/cyan] / [cyan]--ultra[/cyan]. "
                      "UDP: [cyan]--udp-probe[/cyan]. Safety: [cyan]safemode on[/cyan]. "
                      "Guided setup: [cyan]wizard[/cyan].[/dim]")
        return False

    def do_auto(self, arg: str) -> bool:
        """Auto-discover all local subnets and scan each. `auto [extra flags]`"""
        try:
            extra = split_args(arg)
        except ValueError as e:
            console.print(f"[red]Could not parse the command:[/red] {_esc(e)}")
            return False
        self.run_scan_argv(["--auto", *extra])
        return False

    def do_listnet(self, arg: str) -> bool:
        """List discovered local subnets without scanning."""
        from ..discovery.enumerate import format_summary, list_subnets
        net = list_subnets()
        console.print(_esc(format_summary(net)))
        return False

    def do_spider(self, arg: str) -> bool:
        """Recursive network spider: `spider <seed_cidr> [--depth N]`"""
        parts = arg.split()
        if not parts:
            console.print("[red]Usage:[/red] spider <seed_cidr> [--depth N]")
            return False
        seed = parts[0]
        depth = 2
        for i, p in enumerate(parts):
            if p == "--depth" and i + 1 < len(parts):
                try:
                    depth = int(parts[i + 1])
                except ValueError:
                    pass
        with self._guarded("spider", seed) as ok:
            if not ok:
                return False
            from ..discovery.network_spider import spider
            console.print(f"[bold]Spidering[/bold] from [cyan]{_esc(seed)}[/cyan] "
                          f"(depth={depth})…")
            result = spider(seed, max_depth=depth,
                            progress=lambda m: console.print(f"  [dim]·[/dim] {_esc(m)}"))
        console.print(Panel.fit(
            f"Subnets found:  {_esc(result.get('subnet_count'))}\n"
            f"Routers found:  {_esc(result.get('router_count'))}\n"
            f"Depth reached:  {_esc(result.get('depth_reached'))}",
            title="Spider results", border_style="green",
        ))
        for s in result.get("subnets", []):
            console.print(f"  📡 {_esc(s)}")
        for e in result.get("edges", []):
            console.print(f"  🔗 {_esc(e.get('router'))} routes to {_esc(e.get('subnet'))}")
        return False

    def do_ad(self, arg: str) -> bool:
        """Active Directory enumeration: `ad <domain>`"""
        domain = arg.strip()
        if not domain:
            console.print("[red]Usage:[/red] ad <domain>")
            return False
        with self._guarded("ad", domain) as ok:
            if not ok:
                return False
            from ..ad.ad_enum import run_ad_enum
            console.print(f"[bold]AD enum:[/bold] {_esc(domain)}")
            result = run_ad_enum(domain)
        console.print(f"  DCs found: {len(result.get('dcs', []))}")
        for dc in result.get("dcs", []):
            console.print(f"    {_esc(dc.get('target'))} (port {_esc(dc.get('port'))})")
        console.print(f"  Users confirmed: {len(result.get('users_found', []))}")
        roastable = result.get("asreproastable", [])
        if roastable:
            console.print(f"  [bold red]AS-REP roastable:[/bold red] "
                          f"{len(roastable)} (run `asrep {_esc(domain)}` to extract)")
            for u in roastable:
                console.print(f"    {_esc(u.get('username') if isinstance(u, dict) else u)}")
        return False

    def do_asrep(self, arg: str) -> bool:
        """AS-REP roast: `asrep <domain>` (extracts hashcat-format hashes)"""
        domain = arg.strip()
        if not domain:
            console.print("[red]Usage:[/red] asrep <domain>")
            return False
        with self._guarded("asrep", domain) as ok:
            if not ok:
                return False
            from ..ad.kerberoast import run_roast
            result = run_roast(domain)
        hashes = result.get("asrep_hashes", [])
        if not hashes:
            console.print("[dim]No AS-REP roastable accounts found.[/dim]")
            return False
        console.print(f"[bold red]🔥 {len(hashes)} hash(es) extracted![/bold red]")
        for h in hashes:
            console.print(f"\n  [bold cyan]{_esc(h.get('username'))}@{_esc(domain)}[/bold cyan] "
                          f"(etype {_esc(h.get('etype_name'))})")
            console.print(f"  [dim]{_esc(str(h.get('hashcat_format', ''))[:120])}…[/dim]")
        console.print(f"\n[dim]Crack with: hashcat -m {_esc(hashes[0].get('hashcat_mode'))} "
                      "<hashfile> <wordlist>[/dim]")
        return False

    def do_takeover(self, arg: str) -> bool:
        """Check loaded scan's discovered subdomains for takeover."""
        if not self._require_scan():
            return False
        di = self.scan_result.dns_info or {}
        subs = [s["name"] for s in di.get("subdomains_found", [])
                if isinstance(s, dict) and s.get("name")]
        if not subs:
            subs = arg.split()
        if not subs:
            console.print("[yellow]No subdomains to check.[/yellow]")
            console.print("  Either scan a domain first OR pass subdomains: "
                          "takeover sub.example.com sub2.example.com")
            return False
        with self._guarded("takeover", self.scan_result.target or ",".join(subs)) as ok:
            if not ok:
                return False
            from ..active.takeover import check_subdomains
            console.print(f"[bold]Checking {len(subs)} subdomain(s) for takeover…[/bold]")
            findings = check_subdomains(subs)
        if not findings:
            console.print("[green]No takeover candidates found.[/green]")
            return False
        for f in findings:
            console.print(f"  💥 [bold red]{_esc(f.get('subdomain'))}[/bold red] → "
                          f"{_esc(f.get('service'))} ({_esc(f.get('severity'))})")
            console.print(f"     [dim]{_esc(f.get('note', ''))}[/dim]")
        return False

    def do_cloud(self, arg: str) -> bool:
        """Cloud asset discovery: `cloud <keyword>`"""
        keyword = arg.strip()
        if not keyword:
            console.print("[red]Usage:[/red] cloud <keyword>")
            console.print("[dim]Example: cloud mycompany — searches mycompany-prod, "
                          "mycompany-backup, etc.[/dim]")
            return False
        with self._guarded("cloud", None, auth_label=f"cloud storage named like '{keyword}'") as ok:
            if not ok:
                return False
            from ..specialized.cloud_assets import discover_cloud_assets
            console.print(f"[bold]Discovering cloud assets for '{_esc(keyword)}'…[/bold]")
            findings = discover_cloud_assets(keyword)
        if not findings:
            console.print("[dim]No accessible cloud assets found.[/dim]")
            return False
        for f in findings:
            console.print(f"  ☁ [bold]{_esc(f.get('provider'))}[/bold] "
                          f"[cyan]{_esc(f.get('bucket', f.get('account')))}[/cyan] "
                          f"({_esc(f.get('status'))}, {_esc(f.get('severity'))})")
            console.print(f"     [dim]{_esc(f.get('url', ''))}[/dim]")
        return False

    def do_smtp(self, arg: str) -> bool:
        """SMTP audit (open relay + VRFY/EXPN): `smtp <host>`"""
        host = arg.strip()
        if not host:
            console.print("[red]Usage:[/red] smtp <host>")
            return False
        with self._guarded("smtp", host) as ok:
            if not ok:
                return False
            from ..active.smtp_test import audit_smtp
            console.print(f"[bold]SMTP audit:[/bold] {_esc(host)}")
            result = audit_smtp(host)
        rt = result.get("relay_test", {}) or {}
        if rt.get("finding") == "OPEN_RELAY":
            console.print("[bold red]💥 OPEN RELAY[/bold red]")
        else:
            console.print(f"  Relay: {_esc(rt.get('finding', '?'))}")
        vrfy = result.get("vrfy_expn", {}) or {}
        if vrfy.get("users_found"):
            console.print(f"  Users enumerated: {len(vrfy['users_found'])}")
            for u in vrfy["users_found"][:10]:
                console.print(f"    {_esc(u.get('user'))} ({_esc(u.get('via'))})")
        return False

    def do_defaultcreds(self, arg: str) -> bool:
        """Test default credentials against loaded scan's open services."""
        if not self._require_scan():
            return False
        with self._guarded("defaultcreds", self.scan_result.target) as ok:
            if not ok:
                return False
            from ..active.default_creds import check_host_defaults
            console.print("[bold]Testing default credentials…[/bold]")
            any_found = False
            for h in self.scan_result.hosts:
                ports = [p.number for p in h.open_ports()
                         if (p.protocol or "tcp").lower() == "tcp"]
                if not ports:
                    continue
                for f in check_host_defaults(h.ip, ports):
                    any_found = True
                    console.print(f"  💥 [bold red]{_esc(h.ip)}[/bold red] "
                                  f"{_esc(f.get('service'))}: {_esc(f.get('credentials'))} "
                                  f"({_esc(f.get('severity'))})")
        if not any_found:
            console.print("[green]No default credentials accepted.[/green]")
        return False

    def _open_scan_dict(self) -> dict:
        """Hosts with OPEN ports only — what active modules should touch."""
        hosts = []
        for h in self.scan_result.hosts:
            d = h.to_dict()
            d["ports"] = [p for p in d["ports"] if (p.get("state") or "open") == "open"]
            hosts.append(d)
        return {"hosts": hosts}

    def do_verify(self, arg: str) -> bool:
        """Run CVE verification probes (Shellshock/BlueKeep/Log4Shell/ProxyShell/
        Apache path traversal) on the loaded scan."""
        if not self._require_scan():
            return False
        with self._guarded("verify", self.scan_result.target) as ok:
            if not ok:
                return False
            from ..vulns.verify_probes import verify_scan
            from ..vulns.verify_probes_v2 import verify_scan_v2
            scan_dict = self._open_scan_dict()
            console.print("[bold]Running verify probes…[/bold]")
            v1 = verify_scan(scan_dict)
            v2 = verify_scan_v2(scan_dict)
        all_findings = {**v1, **v2}
        if not all_findings:
            console.print("[green]No verified vulnerabilities found.[/green]")
            return False
        for ip, findings in all_findings.items():
            for f in findings:
                cve = f.get("cve", f.get("name", "?"))
                console.print(f"  💥 [bold red]{_esc(ip)}[/bold red] "
                              f"{_esc(cve)} - {_esc(f.get('name', ''))} "
                              f"({_esc(f.get('severity', 'INFO'))})")
                if f.get("note"):
                    console.print(f"     [dim]{_esc(f['note'])}[/dim]")
        return False

    def do_fuzz(self, arg: str) -> bool:
        """Active web fuzzing on loaded scan's HTTP services."""
        if not self._require_scan():
            return False
        include_sqli = "--sqli-time" in arg
        with self._guarded("fuzz", self.scan_result.target) as ok:
            if not ok:
                return False
            from ..active.web_fuzz import fuzz_scan
            console.print("[bold]Web fuzzing…[/bold]")
            results = fuzz_scan(self._open_scan_dict(), include_sqli_time=include_sqli)
        if not results:
            console.print("[green]No web vulns found via fuzz.[/green]")
            return False
        for ip, findings in results.items():
            for f in findings:
                console.print(f"  💥 [bold red]{_esc(ip)}:{_esc(f.get('port', '?'))}[/bold red] "
                              f"{_esc(f.get('vuln'))} ({_esc(f.get('severity'))})")
                if f.get("evidence"):
                    console.print(f"     [dim]{_esc(str(f['evidence'])[:100])}[/dim]")
        return False

    def do_sshcreds(self, arg: str) -> bool:
        """Credentialed SSH scan: `sshcreds user:password [--key keyfile]`"""
        if not self._require_scan():
            return False
        try:
            parts = split_args(arg)
        except ValueError as e:
            console.print(f"[red]Could not parse:[/red] {_esc(e)}")
            return False
        if not parts:
            console.print("[red]Usage:[/red] sshcreds user:password [--key keyfile]")
            return False
        creds_str = parts[0]
        key = _option_value(parts, "--key")
        if ":" in creds_str:
            user, pw = creds_str.split(":", 1)
        else:
            user, pw = creds_str, None
        with self._guarded("sshcreds", self.scan_result.target) as ok:
            if not ok:
                return False
            from ..credentialed.creds_scan import credentialed_scan_hosts
            creds = {"username": user, "password": pw, "key_filename": key}
            console.print(f"[bold]Credentialed SSH scan ({_esc(user)}@…)[/bold]")
            results = credentialed_scan_hosts(self.scan_result.hosts, creds)
        for ip, data in results.items():
            console.print(f"\n  [bold cyan]{_esc(ip)}[/bold cyan]")
            console.print(f"    Packages: {_esc(data.get('system_package_count', 0))}")
            console.print(f"    CVEs found: {_esc(data.get('total_cves', 0))}")
            for cve in data.get("cve_findings", [])[:5]:
                console.print(f"      {_esc(cve.get('package'))} {_esc(cve.get('version'))}: "
                              f"{_esc(cve.get('cve_count'))} CVE(s)")
        if not self.scan_result.extra_findings:
            self.scan_result.extra_findings = {}
        self.scan_result.extra_findings["credentialed"] = results
        self._dirty = True
        console.print("[dim]Added to the scan in memory — `save` to keep it.[/dim]")
        return False

    def do_winrm(self, arg: str) -> bool:
        """Credentialed WinRM scan: `winrm user:password`"""
        if not self._require_scan():
            return False
        try:
            parts = split_args(arg)
        except ValueError as e:
            console.print(f"[red]Could not parse:[/red] {_esc(e)}")
            return False
        if not parts:
            console.print("[red]Usage:[/red] winrm user:password")
            return False
        creds_str = parts[0]
        if ":" in creds_str:
            user, pw = creds_str.split(":", 1)
        else:
            user, pw = creds_str, ""
        with self._guarded("winrm", self.scan_result.target) as ok:
            if not ok:
                return False
            from ..credentialed.winrm_scan import winrm_scan_hosts
            creds = {"username": user, "password": pw, "transport": "ntlm"}
            console.print(f"[bold]Credentialed WinRM scan ({_esc(user)}@…)[/bold]")
            results = winrm_scan_hosts(self.scan_result.hosts, creds)
        for ip, data in results.items():
            console.print(f"\n  [bold cyan]{_esc(ip)}[/bold cyan]")
            console.print(f"    Products: {_esc(data.get('product_count', 0))}")
            console.print(f"    Hotfixes: {_esc(data.get('hotfix_count', 0))}")
            console.print(f"    CVEs: {_esc(data.get('total_cves', 0))}")
        return False

    def do_plugins(self, arg: str) -> bool:
        """List installed plugins from metadata — nothing is imported."""
        from ..runtime.plugins import list_plugins
        found = list_plugins()
        probes, reports = found.get("probes", []), found.get("reports", [])
        if not probes and not reports:
            console.print("[dim]No plugins installed.[/dim]")
            return False
        for kind, items in (("probe", probes), ("report", reports)):
            for p in items:
                trust = ("[green]trusted[/green]" if p.get("trusted") else
                         "[red]UNTRUSTED (not in site-packages — will not load)[/red]")
                console.print(f"  {kind}: [cyan]{_esc(p.get('name'))}[/cyan] "
                              f"[dim]{_esc(p.get('value'))} from "
                              f"{_esc(p.get('dist') or '?')}[/dim]  {trust}")
        return False

    def do_quit(self, arg: str) -> bool:
        if self._dirty:
            console.print("[yellow]Note: the scan in memory has unsaved changes "
                          "(`save` to keep them).[/yellow]")
        console.print("[dim]Bye.[/dim]")
        return True

    do_exit = do_quit
    do_q = do_quit
    do_EOF = do_quit


def launch_shell() -> int:
    from ..core.stdio import ensure_utf8_stdio
    ensure_utf8_stdio()
    ExploticaShell().cmdloop()
    return 0
