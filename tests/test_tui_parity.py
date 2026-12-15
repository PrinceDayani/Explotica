"""TUI/CLI parity guard.

The TUI is an argv builder that shells out to the CLI, so every user-facing
module should be reachable from it — otherwise a capability exists but is
undiscoverable from the TUI.

What is checked (no regex over source text — a flag mentioned in a comment
proves nothing):
  * The CLI side comes from the real parser (`cli.build_parser()`) and from
    the safety classification tables (PASSIVE/ACTIVE/INTRUSIVE_CHECKS), so
    value options such as --ad-enum or --web-flow are covered too.
  * The TUI side is its registry of flags it can put on a child command line
    (`tui.TUI_EMITTABLE_FLAGS` / `tui.SETUP_FLAGS`), and the Setup screen's
    argv builder is *run* to prove each Setup flag is really emitted and
    parses with the CLI.

A new CLI module must either be wired into the TUI or listed in CLI_ONLY
below with a reason. That forces a deliberate choice instead of silent drift.
"""

from __future__ import annotations

import argparse

from explotica.cli import build_parser
from explotica.safety_kit.safety import (ACTIVE_CHECKS, INTRUSIVE_CHECKS,
                                         PASSIVE_CHECKS)
from explotica.ui import tui

# CLI options intentionally not offered by the TUI → why.
CLI_ONLY = {
    "--async-io": "performance plumbing (implied by --full-coverage)",
    "--auto-fallback": "nmap fallback sub-toggle of --vuln-scan",
    "--sqli-time": "sub-toggle of --web-fuzz, not a standalone module",
    "--exclude-filtered": "output filter",
    "--open-only": "output filter",
    "--no-banners": "speed toggle",
    "--list-network": "alternate entry point (palette: List local subnets)",
    "--platform-caps": "alternate entry point",
    "--shell": "alternate entry point",
    "--interactive": "alternate entry point (wizard)",
    "--verbose": "console verbosity of the child (its output is captured)",
    "--log-json": "logging format",
    "--strict-scope": "default on",
    "--use-cred-vault": "credential-vault profile, CLI only",
    "--resume": "run control",
    "--allow-large-target": "run control",
}


def _parser() -> argparse.ArgumentParser:
    return build_parser()


def _long_option(action: argparse.Action) -> str | None:
    longs = [o for o in action.option_strings if o.startswith("--")]
    return longs[0] if longs else None


def _cli_store_true_flags() -> set[str]:
    out = set()
    for a in _parser()._actions:
        if isinstance(a, argparse._StoreTrueAction):
            opt = _long_option(a)
            if opt:
                out.add(opt)
    return out


def _cli_option_strings() -> set[str]:
    return {o for a in _parser()._actions for o in a.option_strings}


def _flag_for_dest(dest: str) -> str | None:
    for a in _parser()._actions:
        if a.dest == dest:
            return _long_option(a)
    return None


def test_every_boolean_cli_flag_is_reachable_from_tui():
    missing = _cli_store_true_flags() - tui.TUI_EMITTABLE_FLAGS - set(CLI_ONLY)
    assert not missing, (
        "These boolean CLI flags can't be set from the TUI. Wire them into "
        "explotica/ui/tui.py (e.g. SETUP_MODULES / SETUP_TOGGLES) or, if "
        f"genuinely CLI-only, add them to CLI_ONLY with a reason: {sorted(missing)}"
    )


def test_every_classified_check_is_reachable_from_tui():
    # Source of truth for "what is a check": the safety tables (they drive
    # the authorization gate and safe-mode), not a scrape of cli.py.
    missing = []
    for dest in {**PASSIVE_CHECKS, **ACTIVE_CHECKS, **INTRUSIVE_CHECKS}:
        flag = _flag_for_dest(dest)
        if flag is None:            # classification drift: not this test's job
            continue
        if flag not in tui.TUI_EMITTABLE_FLAGS and flag not in CLI_ONLY:
            missing.append(flag)
    assert not missing, ("Checks with no TUI control (add a Setup widget or "
                         f"list in CLI_ONLY): {sorted(missing)}")


# Example values for Setup value inputs, keyed by flag.
_SAMPLE_VALUES = {
    "--udp-source-port": "53", "--udp-data-length": "24",
    "--udp-decoys": "10.0.0.7,10.0.0.8", "--ssh-creds": "u:p",
    "--ssh-key": "id_rsa", "--winrm-creds": "u:p", "--ad-enum": "corp.local",
    "--ad-creds": "u:p", "--ad-dc": "dc1.corp.local",
    "--db-creds": "mysql:u:p", "--snmp-community": "c", "--kube-token": "t",
    "--web-login": "http://10.0.0.1/login", "--web-login-creds": "u:p",
    "--compliance": "cis", "--check-cloud": "acme", "--web-flow": "flow.json",
}


def _all_setup_argvs() -> list[list[str]]:
    """One argv per profile with every checkbox ticked and input filled."""
    checked = ({c for c, *_ in tui.SETUP_MODULES}
               | {c for c, *_ in tui.SETUP_TOGGLES})
    values = {iid: _SAMPLE_VALUES.get(flag, "x")
              for iid, flag, *_ in tui.SETUP_VALUE_INPUTS}
    argvs = []
    for rid, _label, _flags in tui.SETUP_PROFILES:
        for speed, _l, _f in tui.SETUP_SPEEDS:
            form = {"target_type": "rb-cidr", "target": "10.0.0.0/24",
                    "ports": "rb-top100", "speed": speed, "profile": rid,
                    "checked": checked, "values": values}
            argvs.append(tui.build_setup_argv(form, json_out="o.json",
                                              html_out="o.html"))
    argvs.append(tui.build_setup_argv(
        {"target_type": "rb-auto", "ports": "rb-custom",
         "custom_ports": "22,80", "profile": "rb-discover"}))
    argvs.append(tui.build_setup_argv(
        {"target_type": "rb-domain", "target": "example.com",
         "profile": "rb-discover"}))
    return argvs


def test_setup_screen_really_emits_every_registered_flag():
    emitted = {tok for argv in _all_setup_argvs() for tok in argv
               if tok.startswith("--")}
    not_emitted = tui.SETUP_FLAGS - emitted
    assert not not_emitted, f"Registered but never emitted: {sorted(not_emitted)}"


def test_setup_argvs_parse_with_the_real_cli():
    parser = _parser()
    for argv in _all_setup_argvs():
        parser.parse_args(argv)     # SystemExit on any bad flag/value


def test_enrich_actions_parse_with_the_real_cli():
    parser = _parser()
    for a in tui.ENRICH_ACTIONS.values():
        argv = ["--from-json", "x.json", *a.flags, "--json", "y.json"]
        if a.value_flag:
            argv += [a.value_flag, _SAMPLE_VALUES.get(a.value_flag, "x")]
        parser.parse_args(argv)
    parser.parse_args(["10.0.0.1", *tui.DEFAULT_RESCAN_FLAGS])


def test_tui_never_emits_a_flag_the_cli_lacks():
    stale = tui.TUI_EMITTABLE_FLAGS - _cli_option_strings()
    assert not stale, f"The TUI emits flags the CLI doesn't have: {sorted(stale)}"


def test_cli_only_list_is_honest():
    cli = _cli_option_strings()
    stale = set(CLI_ONLY) - cli
    assert not stale, f"CLI_ONLY references removed flags: {sorted(stale)}"
    wired = set(CLI_ONLY) & tui.TUI_EMITTABLE_FLAGS
    assert not wired, f"CLI_ONLY flags the TUI does emit: {sorted(wired)}"


def test_safety_controls_are_reachable():
    # B4: safe-mode must be settable from the TUI; --yes is only ever added
    # by the TUI after its own confirmation dialog.
    assert "--safe-mode" in tui.SETUP_FLAGS
    assert "--yes" in tui.TUI_EMITTABLE_FLAGS
    assert "--yes" not in tui.SETUP_FLAGS


def test_recently_added_clusters_are_wired():
    for flag in ("--bloodhound", "--adcs-audit", "--ticket-risk",
                 "--jwt-crack", "--graphql-audit", "--dom-xss", "--idor-test",
                 "--web-security", "--web-appscan", "--syn-scan", "--osint",
                 "--plugins", "--web-flow", "--asrep-roast"):
        assert flag in tui.SETUP_FLAGS, f"{flag} should be in Scan Setup"
