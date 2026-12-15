"""TUI configuration — user-editable action presets.

Actions are loaded from `~/.config/explotica/actions.json` (or the path in
$EXPLOTICA_TUI_CONFIG). If the file doesn't exist on first launch, a default
set is written there so the user has something to edit.

Edit the file in any text editor while the TUI is closed. Add, remove, or
modify entries. Format:

  {
    "host_actions": [
      {
        "key": "v",
        "label": "✅ Verify probes",
        "flags": ["--ports", "top1000", "--verify-cves", "--no-arp"],
        "description": "Shellshock/BlueKeep/Log4Shell/ProxyShell/Apache"
      },
      ...
    ]
  }

Each action's `flags` get appended to the explotica subprocess command for
the selected host(s). Use `--from-json-merge` as a sentinel to skip target
and re-enrich the existing scan instead. `flags` may be a JSON list (preferred)
or one string, which is split shell-style. `"{prompt:NAME}"` tokens are asked
for when the action runs. Any action that would run active or intrusive checks
asks for authorization before it starts.
"""

from __future__ import annotations

import json
import logging
import os
import shlex
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


# ── Default actions (used to seed the config on first run) ───────────────
DEFAULT_HOST_ACTIONS = [
    {
        "key": "a",
        "label": "🔥 Full re-scan (all the things)",
        "flags": ["--ports", "top1000", "--all-the-things", "--turbo"],
        "description": "Every module incl. INTRUSIVE attacks (lockout risk). "
                       "Authorized scans only."
    },
    {
        "key": "v",
        "label": "✅ Verify probes (Shellshock/BlueKeep/Log4Shell/ProxyShell/Apache)",
        "flags": ["--ports", "top1000", "--verify-cves", "--verify-cves-v2",
                   "--no-arp"],
        "description": "Hand-written confirm-don't-exploit probes"
    },
    {
        "key": "d",
        "label": "🔎 Deep scan (vuln + nmap + searchsploit)",
        "flags": ["--ports", "top1000", "--vuln-scan", "--deep", "--use-nmap",
                   "--use-searchsploit", "--epss-kev", "--no-arp"],
        "description": "Standard pentest baseline"
    },
    {
        "key": "r",
        "label": "🏷️ Rich intel only (TLS/HTTP/SMB)",
        "flags": ["--ports", "top1000", "--rich-intel", "--deep", "--no-arp"],
        "description": "Identify what this host is + how it's configured"
    },
    {
        "key": "c",
        "label": "🔓 Default credential check",
        "flags": ["--ports", "top1000", "--check-default-creds", "--no-arp"],
        "description": "FTP anon, admin/admin, Redis no-auth, etc."
    },
    {
        "key": "f",
        "label": "💉 Web fuzz (path/XSS/CRLF/SSRF)",
        "flags": ["--ports", "top100", "--web-fuzz", "--no-arp"],
        "description": "One diagnostic payload per category"
    },
    {
        "key": "p",
        "label": "📊 Compute priorities (re-score existing data)",
        "flags": ["--from-json-merge", "--prioritize"],
        "description": "Smart score: CVSS+EPSS+KEV+exposure"
    },
    {
        "key": "o",
        "label": "🎯 OS fingerprint (deep)",
        "flags": ["--ports", "top1000", "--os-fp-db", "--rich-intel", "--no-arp"],
        "description": "Multi-signal OS classification"
    },
    {
        "key": "s",
        "label": "🔍 Quick scan (top 100 ports)",
        "flags": ["--ports", "top100", "--vuln-scan", "--no-arp"],
        "description": "Fast triage — ~10-30 seconds"
    },
    {
        "key": "F",
        "label": "🌐 Full-coverage (passive intel + active probes)",
        "flags": ["--ports", "top1000", "--full-coverage", "--ultra", "--no-arp"],
        "description": "Includes nmap vuln scripts, CVE verify and ICS probes; "
                       "no credential/fuzz attacks"
    },
    {
        "key": "K",
        "label": "🏢 AS-REP roast (Kerberos)",
        "flags": ["--from-json-merge", "--ad-enum", "{prompt:domain}",
                   "--asrep-roast"],
        "description": "Extract hashcat-format hashes"
    },
    {
        "key": "x",
        "label": "⚙️ Custom flags…",
        "flags": None,
        "description": "Prompts for free-form scan flags"
    },
]


def config_path() -> Path:
    """Where the TUI config lives.

    Order of preference:
      1. $EXPLOTICA_TUI_CONFIG environment variable
      2. $XDG_CONFIG_HOME/explotica/actions.json
      3. ~/.config/explotica/actions.json
    """
    env = os.environ.get("EXPLOTICA_TUI_CONFIG")
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "explotica" / "actions.json"
    return Path.home() / ".config" / "explotica" / "actions.json"


def load_actions() -> list[dict]:
    """Load action presets from the config file, or seed defaults.

    Returns a list of action dicts ready to use by the TUI.
    """
    p = config_path()
    if not p.exists():
        # First run — write defaults so the user sees something to edit
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(
                {"host_actions": DEFAULT_HOST_ACTIONS}, indent=2
            ), encoding="utf-8")
            log.info("seeded default action config at %s", p)
        except OSError as e:
            log.warning("could not write config seed at %s: %s", p, e)
        return list(DEFAULT_HOST_ACTIONS)

    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        actions = data.get("host_actions") or []
        if not actions:
            log.warning("config at %s has no host_actions; using defaults", p)
            return list(DEFAULT_HOST_ACTIONS)
        return actions
    except (json.JSONDecodeError, OSError) as e:
        log.warning("could not parse config %s: %s — using defaults", p, e)
        return list(DEFAULT_HOST_ACTIONS)


def save_actions(actions: list[dict]) -> Path:
    """Persist the actions back to the config file."""
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"host_actions": actions}, indent=2),
                  encoding="utf-8")
    return p


def reset_to_defaults() -> Path:
    """Restore the default actions; returns the config path."""
    return save_actions(DEFAULT_HOST_ACTIONS)


# ── Validation ───────────────────────────────────────────────────────────
def split_flags(text: str) -> list[str]:
    """Split a flag string shell-style.

    On Windows backslashes are kept literally (paths like C:\\scans\\x.json),
    while quotes still group words. Raises ValueError on unbalanced quotes.
    """
    lex = shlex.shlex(text, posix=True)
    lex.whitespace_split = True
    lex.commenters = ""
    if os.name == "nt":
        lex.escape = ""
    return list(lex)


def normalize_action(raw: object) -> tuple[Optional[dict], Optional[str]]:
    """Validate one action entry. Returns (action, None) or (None, reason).

    The normalized action always has a one-character `key`, a str `label`
    and `description`, and `flags` that is either None (prompt for custom
    flags) or a list of strings. A string `flags` value is split shell-style
    instead of being exploded into single characters.
    """
    if not isinstance(raw, dict):
        return None, "entry is not a JSON object"
    key = raw.get("key")
    if (not isinstance(key, str) or len(key) != 1 or key.isspace()
            or not key.isprintable()):
        return None, f"invalid key {key!r} (must be one printable character)"
    flags = raw.get("flags")
    norm: Optional[list[str]]
    if flags is None:
        norm = None
    elif isinstance(flags, str):
        try:
            norm = split_flags(flags)
        except ValueError as e:
            return None, f"action {key!r}: cannot parse flags string ({e})"
    elif isinstance(flags, (list, tuple)):
        if not all(isinstance(f, (str, int, float)) for f in flags):
            return None, f"action {key!r}: every flag must be a string"
        norm = [str(f) for f in flags]
    else:
        return None, f"action {key!r}: 'flags' must be a list, a string or null"
    if norm is not None and not norm:
        return None, f"action {key!r}: 'flags' is empty"
    return {
        "key": key,
        "label": str(raw.get("label") or key),
        "flags": norm,
        "description": str(raw.get("description") or ""),
    }, None


def load_actions_checked() -> tuple[list[dict], list[str]]:
    """Load + validate actions. Returns (actions, warnings for the user).

    Invalid entries are skipped (with a warning); duplicate keys keep the
    first entry. If nothing valid remains, the defaults are used.
    """
    warnings: list[str] = []
    p = config_path()
    raw: list = []
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            raw = data.get("host_actions") if isinstance(data, dict) else None
            if not isinstance(raw, list):
                warnings.append(f"{p}: no 'host_actions' list — using defaults")
                raw = []
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            warnings.append(f"{p}: unreadable ({e}) — using defaults")
            raw = []
    else:
        raw = load_actions()   # seeds the file on first run
    actions: list[dict] = []
    seen: set[str] = set()
    for i, entry in enumerate(raw, 1):
        act, err = normalize_action(entry)
        if err:
            warnings.append(f"action #{i} skipped: {err}")
            continue
        if act["key"] in seen:
            warnings.append(f"action #{i} skipped: key {act['key']!r} is "
                            "already used")
            continue
        seen.add(act["key"])
        actions.append(act)
    if not actions:
        actions = [normalize_action(a)[0] for a in DEFAULT_HOST_ACTIONS]
    return actions, warnings
