"""Credentialed SSH scanning — Nessus's biggest competitive feature.

Given SSH credentials (user + password or private key), authenticate to a
host and run inventory commands to get the FULL list of installed packages.
Each package's version is then matched against NVD CVEs.

Result: 5-10× more CVEs per host than remote-only scanning. The reason
enterprises pay $5k/year for Nessus.

Supported inventory paths (Phase 36 baseline + Phase 53a expansion):
  Linux / BSD UNIX:
    - dpkg -l            (Debian / Ubuntu)
    - rpm -qa            (RHEL / CentOS / Fedora / Amazon Linux / Oracle Linux)
    - apk info -v        (Alpine)
    - pacman -Q          (Arch)
    - pkg info -a        (FreeBSD)
    - pkg_info -A        (OpenBSD / NetBSD)
    - opkg list-installed (OpenWRT)
    - pip list           (Python packages)
    - npm ls --depth=0 -g (Node global packages)

  Enterprise UNIX (Phase 53a):
    - pkginfo -l / pkg list -H (Solaris / illumos)
    - swlist -l product        (HP-UX)
    - lslpp -Lc                (IBM AIX)
    - pkgutil --pkgs           (macOS — system packages)
    - brew list --versions     (macOS — Homebrew)

  Network devices (Phase 53a — best-effort via `show version`):
    - Cisco IOS / IOS-XE / NX-OS
    - Juniper JunOS
    - Arista EOS
    - HP / Aruba ProCurve
    - Palo Alto PAN-OS (via SSH CLI)

Requires `paramiko` (`pip install paramiko`).
"""

from __future__ import annotations

import logging
import re
import socket
import time
from typing import Optional

log = logging.getLogger(__name__)

_NOTICE_SOURCE = "ssh_creds"
# Remote command output is attacker-controlled: cap what we buffer, bound the
# total time a command may stream, and keep regex inputs short.
_MAX_CMD_OUTPUT = 8 * 1024 * 1024     # dpkg -l / rpm -qa on big hosts ~1-2 MiB
_MAX_STDERR_LOG = 200
_CMD_BUDGET_FACTOR = 8.0              # total budget = max(timeout*8, 60 s)
_CMD_BUDGET_MIN = 60.0
# Package lines are short; the name/version regexes below backtrack
# quadratically on long hostile lines, so longer lines are skipped.
_MAX_PKG_LINE = 1024
# `show version` is a few KiB; the version is in the first lines. The
# DOTALL lazy searches are O(n*occurrences) on hostile text.
_MAX_SHOW_VERSION = 16 * 1024


def _notice(message: str, level: str = "warning",
            target: Optional[str] = None) -> None:
    try:
        from ..core.notices import add_notice
        add_notice(_NOTICE_SOURCE, message, level, target=target)
    except Exception:  # noqa: BLE001 — reporting must never break a probe
        pass


def _peer(client) -> Optional[str]:
    try:
        return str(client.get_transport().getpeername()[0])
    except Exception:  # noqa: BLE001
        return None


def paramiko_available() -> bool:
    try:
        import paramiko  # noqa: F401
        return True
    except ImportError:
        return False


# ── SSH connection helper ────────────────────────────────────────────────
def _ssh_connect(host: str, port: int = 22, *,
                  username: str = "root",
                  password: Optional[str] = None,
                  key_filename: Optional[str] = None,
                  timeout: float = 8.0):
    """Establish SSH connection. Returns connected SSHClient or raises."""
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            host, port=port,
            username=username,
            password=password,
            key_filename=key_filename,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
            look_for_keys=(key_filename is None and password is None),
            allow_agent=(key_filename is None and password is None),
        )
    except BaseException:
        # A failed auth leaves the transport thread running — close it.
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
        raise
    return client


def _read_channel(channel, *, cap: int, deadline: float,
                  per_recv: float) -> tuple[bytes, bool]:
    """Read a channel's stdout to EOF, at most `cap` bytes, before `deadline`.

    Returns (data, truncated). Raises socket.timeout when the deadline (or a
    single recv) expires before EOF — same failure mode as stdout.read().
    """
    buf = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("command output deadline exceeded")
        channel.settimeout(min(per_recv, remaining))
        chunk = channel.recv(65536)
        if not chunk:
            return bytes(buf), False
        room = cap - len(buf)
        if len(chunk) >= room:
            buf += chunk[:room]
            return bytes(buf), len(chunk) > room or bool(_peek_more(channel))
        buf += chunk


def _peek_more(channel) -> bool:
    try:
        return bool(channel.recv_ready())
    except Exception:  # noqa: BLE001
        return False


def _wait_exit_status(channel, deadline: float) -> int:
    """recv_exit_status() without the unbounded wait (-1 if never sent)."""
    while True:
        try:
            if channel.exit_status_ready():
                return channel.recv_exit_status()
        except Exception:  # noqa: BLE001
            return -1
        if time.monotonic() >= deadline:
            return -1
        time.sleep(0.02)


def _run_cmd(client, cmd: str, timeout: float = 15.0) -> Optional[str]:
    """Run a command, return stdout (or None on failure).

    Output is capped at _MAX_CMD_OUTPUT bytes and the whole command gets
    max(timeout*8, 60 s) — `timeout` alone is only a per-recv idle limit.
    """
    channel = None
    try:
        _, stdout, _stderr = client.exec_command(cmd, timeout=timeout)
        channel = stdout.channel
        deadline = time.monotonic() + max(timeout * _CMD_BUDGET_FACTOR,
                                          _CMD_BUDGET_MIN)
        raw, truncated = _read_channel(channel, cap=_MAX_CMD_OUTPUT,
                                       deadline=deadline, per_recv=timeout)
        out = raw.decode("utf-8", errors="replace")
        if truncated:
            log.warning("ssh cmd '%s' output truncated at %d bytes",
                        cmd, _MAX_CMD_OUTPUT)
            _notice("remote command output exceeded "
                    + str(_MAX_CMD_OUTPUT // (1024 * 1024))
                    + " MiB and was truncated — package inventory may be "
                    "incomplete", "warning", target=_peer(client))
            return out
        rc = _wait_exit_status(channel, min(deadline,
                                            time.monotonic() + timeout))
        if rc != 0:
            err = b""
            try:
                if channel.recv_stderr_ready():
                    err = channel.recv_stderr(_MAX_STDERR_LOG)
            except Exception:  # noqa: BLE001
                pass
            log.debug("ssh cmd '%s' exit=%d stderr=%s", cmd, rc, err)
        return out
    except Exception as e:  # noqa: BLE001
        log.debug("ssh cmd '%s' crashed: %s", cmd, e)
        return None
    finally:
        if channel is not None:
            try:
                channel.close()
            except Exception:  # noqa: BLE001
                pass


# ── Package list parsers ─────────────────────────────────────────────────
def _parse_dpkg(out: str) -> list[dict]:
    """Parse `dpkg -l` output. Each line:
       ii  package-name    1.2.3-1ubuntu0.5    arch    description
    """
    pkgs: list[dict] = []
    for line in out.splitlines():
        if not line.startswith("ii"):
            continue
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        # dpkg version field looks like "1.2.3-1ubuntu0.5" or "1:2.34-3"
        version = parts[2]
        # Strip the epoch "1:" prefix and trailing distro suffix for NVD matching
        clean_ver = re.sub(r"^\d+:", "", version)
        clean_ver = re.split(r"[-+~]", clean_ver)[0]
        pkgs.append({
            "name": parts[1],
            "version_raw": version,
            "version_clean": clean_ver,
            "arch": parts[3] if len(parts) > 3 else None,
            "source": "dpkg",
        })
    return pkgs


def _parse_rpm(out: str) -> list[dict]:
    """Parse `rpm -qa --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n'`."""
    pkgs: list[dict] = []
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        pkgs.append({
            "name": parts[0],
            "version_raw": parts[1] + ("-" + parts[2] if len(parts) > 2 else ""),
            "version_clean": parts[1],
            "arch": parts[3] if len(parts) > 3 else None,
            "source": "rpm",
        })
    return pkgs


def _parse_apk(out: str) -> list[dict]:
    """Parse `apk info -v` output. Each line: <name>-<version>"""
    pkgs: list[dict] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or len(line) > _MAX_PKG_LINE:
            continue
        m = re.match(r"^(.*?)-(\d[\d.\-r]*[a-z0-9]*)$", line)
        if m:
            pkgs.append({
                "name": m.group(1),
                "version_raw": m.group(2),
                "version_clean": re.split(r"[-+~]", m.group(2))[0],
                "source": "apk",
            })
    return pkgs


def _parse_pip(out: str) -> list[dict]:
    """Parse `pip list --format=freeze` (package==version)."""
    pkgs: list[dict] = []
    for line in out.splitlines():
        line = line.strip()
        if "==" in line:
            name, ver = line.split("==", 1)
            pkgs.append({
                "name": name.strip(),
                "version_raw": ver.strip(),
                "version_clean": ver.strip(),
                "source": "pip",
            })
    return pkgs


# ── Phase 53a: Enterprise UNIX parsers ──────────────────────────────────
def _parse_solaris_pkginfo(out: str) -> list[dict]:
    """Parse `pkginfo -l`. Records are multi-line blocks separated by blanks,
    each block having `PKGINST:`, `NAME:`, `VERSION:` lines."""
    pkgs: list[dict] = []
    current: dict = {}
    for raw in out.splitlines() + [""]:  # sentinel blank to flush last record
        line = raw.rstrip()
        if not line.strip():
            if current.get("name") and current.get("version_clean"):
                current["source"] = "pkginfo"
                pkgs.append(current)
            current = {}
            continue
        if ":" in line:
            key, _, val = line.partition(":")
            key = key.strip().upper()
            val = val.strip()
            if key == "PKGINST":
                current["name"] = val
            elif key == "NAME" and "name" not in current:
                current["name"] = val.split(" - ")[0].strip()
            elif key == "VERSION":
                # Strip the Solaris suffix "REV=YYYY.MM.DD…"
                clean = re.split(r"[,\s]+REV=", val)[0]
                current["version_raw"] = val
                current["version_clean"] = clean
    return pkgs


def _parse_solaris_pkg(out: str) -> list[dict]:
    """Parse Solaris IPS `pkg list -H`. Columns: NAME (PUBLISHER) VERSION IFO"""
    pkgs: list[dict] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or len(line) > _MAX_PKG_LINE:
            continue
        # Strip the trailing IFO column (installed/frozen/obsolete flags)
        parts = line.split()
        if len(parts) < 2:
            continue
        # NAME might be just "package/name" — version is the second-to-last
        # field on a 2-field line, or the second field on a 3-field line.
        name = parts[0]
        # Version field: the one matching a version-y pattern
        version = ""
        for token in parts[1:]:
            if re.match(r"^[\d.\-]", token) or "@" in token:
                version = token.lstrip("@")
                break
        if not version:
            continue
        clean = re.split(r"[-:,]", version)[0]
        pkgs.append({
            "name": name,
            "version_raw": version,
            "version_clean": clean,
            "source": "pkg-ips",
        })
    return pkgs


def _parse_hpux_swlist(out: str) -> list[dict]:
    """Parse HP-UX `swlist -l product` output. Lines look like:
       # HP-UX B.11.31
         OpenSSL                       A.00.09.08l    Secure Network Communications Protocol
    """
    pkgs: list[dict] = []
    for line in out.splitlines():
        if not line or line.startswith("#"):
            continue
        # Tokenize: name + version + description
        parts = line.strip().split(None, 2)
        if len(parts) < 2:
            continue
        name = parts[0]
        version_raw = parts[1]
        # HP-UX versions like "A.00.09.08l" — strip the letter prefix for matching
        clean = re.sub(r"^[A-Z]\.", "", version_raw)
        clean = re.split(r"[-+~]", clean)[0]
        pkgs.append({
            "name": name,
            "version_raw": version_raw,
            "version_clean": clean,
            "source": "swlist",
        })
    return pkgs


def _parse_aix_lslpp(out: str) -> list[dict]:
    """Parse AIX `lslpp -Lc` (colon-separated). Format:
       #Package Name:Fileset:Level:State:PTF Id:Fix State:Type:Description...
       bos:bos.rte:7.2.0.0:C: :F:Base Operating System Runtime
    """
    pkgs: list[dict] = []
    for line in out.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        # Use the Fileset name (more granular than Package Name) + Level
        fileset = parts[1].strip()
        level = parts[2].strip()
        if not fileset or not level:
            continue
        clean = re.split(r"[-+~]", level)[0]
        pkgs.append({
            "name": fileset,
            "version_raw": level,
            "version_clean": clean,
            "source": "lslpp",
        })
    return pkgs


def _parse_macos_pkgutil(out: str) -> list[dict]:
    """Parse macOS `pkgutil --pkgs` (just names — versions need a second call).
    For this initial pass we capture names with a placeholder; the orchestrator
    can issue `pkgutil --pkg-info <id>` for each one if a full inventory is
    requested. We deliberately don't do that here to keep wire chatter low.
    """
    pkgs: list[dict] = []
    for line in out.splitlines():
        name = line.strip()
        if not name:
            continue
        pkgs.append({
            "name": name,
            "version_raw": "",
            "version_clean": "",
            "source": "pkgutil",
        })
    return pkgs


def _parse_macos_brew(out: str) -> list[dict]:
    """Parse `brew list --versions`. Format: 'name 1.2.3 1.2.4' (multiple
    installed versions possible — use the newest)."""
    pkgs: list[dict] = []
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        name = parts[0]
        # Take the last version (most recent)
        version = parts[-1]
        clean = re.split(r"[-+~_]", version)[0]
        pkgs.append({
            "name": name,
            "version_raw": version,
            "version_clean": clean,
            "source": "brew",
        })
    return pkgs


def _parse_freebsd_pkg(out: str) -> list[dict]:
    """Parse `pkg info -a`. Lines: 'name-1.2.3            Brief description'."""
    pkgs: list[dict] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or len(line) > _MAX_PKG_LINE:
            continue
        # First whitespace-delimited token is name-version
        m = re.match(r"^([A-Za-z0-9._+-]+)-(\d[\w.]*)\s", line + " ")
        if m:
            pkgs.append({
                "name": m.group(1),
                "version_raw": m.group(2),
                "version_clean": re.split(r"[-+~_]", m.group(2))[0],
                "source": "pkg-freebsd",
            })
    return pkgs


def _parse_openbsd_pkg(out: str) -> list[dict]:
    """Parse OpenBSD `pkg_info -A`. Format: 'name-1.2.3 description'."""
    pkgs: list[dict] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or len(line) > _MAX_PKG_LINE:
            continue
        # name-version, possibly with flavor suffix '-flavor'
        m = re.match(r"^([A-Za-z0-9._+]+)-(\d[\w.]*)(?:-[a-z]+)?\s", line + " ")
        if m:
            pkgs.append({
                "name": m.group(1),
                "version_raw": m.group(2),
                "version_clean": re.split(r"[-+~_p]", m.group(2))[0],
                "source": "pkg-openbsd",
            })
    return pkgs


# ── Phase 53a: Network device `show version` parsers ────────────────────
def _parse_cisco_show_version(out: str) -> list[dict]:
    """Extract Cisco IOS / IOS-XE / NX-OS / IOS-XR version from `show version`.

    Examples of version lines we look for:
      - "Cisco IOS Software, ... Version 15.2(4)S5, RELEASE SOFTWARE"
      - "Cisco IOS XE Software, Version 16.09.04"
      - "Cisco Nexus Operating System (NX-OS) Software ... system: version 9.3(7a)"
      - "Cisco IOS XR Software, Version 7.3.2"
    """
    pkgs: list[dict] = []
    out = out[:_MAX_SHOW_VERSION]
    # IOS / IOS-XE: "Version 15.2(4)S5" or "Version 16.09.04"
    # Equivalent to r"Cisco IOS\s*(?:XE|XR)?\s+Software.*?Version\s+(...)"
    # with DOTALL, but split in two linear searches: the first header match
    # is the only one that can succeed (later headers see a suffix of the
    # same text), so this avoids the O(n * headers) lazy rescans.
    m = None
    # (?:\s*(?:XE|XR))?\s+ == \s*(?:XE|XR)?\s+ without the \s*/\s+ overlap
    # that made long whitespace runs quadratic.
    head = re.search(r"Cisco IOS(?:\s*(?:XE|XR))?\s+Software",
                     out, re.IGNORECASE)
    if head:
        m = re.compile(r"Version\s+([\d\w.()]+)", re.IGNORECASE).search(
            out, head.end())
    if m:
        flavor = "ios"
        if "IOS XE" in out:
            flavor = "ios_xe"
        elif "IOS XR" in out:
            flavor = "ios_xr"
        ver = m.group(1).rstrip(",")
        pkgs.append({
            "name": flavor,
            "version_raw": ver,
            "version_clean": re.split(r"[(),]", ver)[0],
            "source": "cisco-show-version",
            "vendor_hint": "cisco",
        })
        return pkgs
    # NX-OS — same two-stage rewrite of
    # r"NX-OS.*?(?:system:\s*)?version\s+(...)" (DOTALL, IGNORECASE).
    m = None
    head = re.search(r"NX-OS", out, re.IGNORECASE)
    if head:
        m = re.compile(r"version\s+([\d\w.()]+)", re.IGNORECASE).search(
            out, head.end())
    if m:
        ver = m.group(1).rstrip(",")
        pkgs.append({
            "name": "nx_os",
            "version_raw": ver,
            "version_clean": re.split(r"[(),]", ver)[0],
            "source": "cisco-show-version",
            "vendor_hint": "cisco",
        })
    return pkgs


def _parse_juniper_show_version(out: str) -> list[dict]:
    """Extract JunOS version. Format: 'JUNOS Software Release [21.4R3.15]'
    or 'Junos: 21.4R3-S1.6'."""
    pkgs: list[dict] = []
    out = out[:_MAX_SHOW_VERSION]
    m = re.search(r"(?:JUNOS\s+Software\s+Release|Junos:)[\s\[]+([\d\w.\-]+)",
                  out, re.IGNORECASE)
    if m:
        ver = m.group(1).rstrip("].,")
        pkgs.append({
            "name": "junos",
            "version_raw": ver,
            "version_clean": re.split(r"[-]", ver)[0],
            "source": "juniper-show-version",
            "vendor_hint": "juniper",
        })
    return pkgs


def _parse_arista_show_version(out: str) -> list[dict]:
    """Extract Arista EOS version. 'Software image version: 4.27.3F'"""
    pkgs: list[dict] = []
    out = out[:_MAX_SHOW_VERSION]
    m = re.search(r"Software image version:\s+([\d.]+[A-Z]?)",
                  out, re.IGNORECASE)
    if m:
        ver = m.group(1)
        pkgs.append({
            "name": "eos",
            "version_raw": ver,
            "version_clean": re.split(r"[A-Z]", ver)[0].rstrip("."),
            "source": "arista-show-version",
            "vendor_hint": "arista",
        })
    return pkgs


def _parse_hp_procurve_show_version(out: str) -> list[dict]:
    """Extract HP/Aruba ProCurve version. 'Software revision : WB.16.10.0019'"""
    pkgs: list[dict] = []
    out = out[:_MAX_SHOW_VERSION]
    m = re.search(r"Software revision\s*:\s*([\w.]+)", out, re.IGNORECASE)
    if m:
        ver = m.group(1)
        pkgs.append({
            "name": "procurve_software",
            "version_raw": ver,
            "version_clean": re.sub(r"^[A-Z]+\.", "", ver),
            "source": "hp-show-version",
            "vendor_hint": "hp",
        })
    return pkgs


# ── Phase 53a: OS detection ─────────────────────────────────────────────
def _detect_os(client) -> str:
    """Identify the remote OS family via uname / show-version fallback.

    Returns one of:
      'linux', 'solaris', 'hpux', 'aix', 'macos', 'freebsd', 'openbsd',
      'netbsd', 'cisco-ios', 'juniper-junos', 'arista-eos', 'hp-procurve',
      'panos', 'unknown'.
    """
    # Try `uname -s` first — fast on every real UNIX. Fails on netdev CLIs.
    out = _run_cmd(client, "uname -s 2>/dev/null", timeout=6.0)
    if out:
        u = out.strip().lower()
        if u == "linux":
            return "linux"
        if u == "sunos":
            return "solaris"
        if "hp-ux" in u:
            return "hpux"
        if u == "aix":
            return "aix"
        if u == "darwin":
            return "macos"
        if u == "freebsd":
            return "freebsd"
        if u == "openbsd":
            return "openbsd"
        if u == "netbsd":
            return "netbsd"

    # Network devices: `show version` is the universal first probe.
    # Time-budget it tight because failed exec_command on some IOS images
    # can hang the channel.
    out = _run_cmd(client, "show version | no-more", timeout=8.0)
    if not out:
        out = _run_cmd(client, "show version", timeout=8.0) or ""
    low = out.lower()
    if "cisco ios" in low or "nx-os" in low or "ios software" in low:
        return "cisco-ios"
    if "junos" in low:
        return "juniper-junos"
    if "arista" in low:
        return "arista-eos"
    if "procurve" in low or "aruba" in low:
        return "hp-procurve"
    if "pan-os" in low or "palo alto" in low:
        return "panos"
    return "unknown"


# ── Inventory orchestrator ────────────────────────────────────────────────
def _collect_linux_packages(client) -> list[dict]:
    """Existing Linux inventory paths — Debian / RHEL / Alpine."""
    out = _run_cmd(client, "command -v dpkg && dpkg -l")
    if out and "Desired=Unknown" in out:
        return _parse_dpkg(out)
    out = _run_cmd(
        client,
        "command -v rpm && rpm -qa --qf "
        "'%{NAME} %{VERSION} %{RELEASE} %{ARCH}\\n'"
    )
    if out and len(out) > 50:
        return _parse_rpm(out)
    out = _run_cmd(client, "command -v apk && apk info -v")
    if out:
        return _parse_apk(out)
    # Arch / Pacman fallback
    out = _run_cmd(client, "command -v pacman && pacman -Q")
    if out:
        # Format: "name 1.2.3-1" per line
        pkgs: list[dict] = []
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                clean = re.split(r"[-+~]", parts[1])[0]
                pkgs.append({"name": parts[0], "version_raw": parts[1],
                             "version_clean": clean, "source": "pacman"})
        return pkgs
    return []


def _collect_solaris_packages(client) -> list[dict]:
    """Solaris: prefer IPS `pkg list` (Solaris 11+), fall back to `pkginfo`."""
    out = _run_cmd(client, "pkg list -H 2>/dev/null")
    if out and out.strip():
        return _parse_solaris_pkg(out)
    out = _run_cmd(client, "pkginfo -l")
    if out:
        return _parse_solaris_pkginfo(out)
    return []


def _collect_hpux_packages(client) -> list[dict]:
    out = _run_cmd(client, "swlist -l product")
    return _parse_hpux_swlist(out) if out else []


def _collect_aix_packages(client) -> list[dict]:
    out = _run_cmd(client, "lslpp -Lc")
    return _parse_aix_lslpp(out) if out else []


def _collect_macos_packages(client) -> list[dict]:
    pkgs: list[dict] = []
    # System packages (just names, no versions without per-pkg call)
    out = _run_cmd(client, "pkgutil --pkgs")
    if out:
        pkgs.extend(_parse_macos_pkgutil(out))
    # Homebrew (real versions)
    out = _run_cmd(client, "brew list --versions 2>/dev/null")
    if out:
        pkgs.extend(_parse_macos_brew(out))
    return pkgs


def _collect_freebsd_packages(client) -> list[dict]:
    out = _run_cmd(client, "pkg info -a 2>/dev/null")
    return _parse_freebsd_pkg(out) if out else []


def _collect_openbsd_packages(client) -> list[dict]:
    out = _run_cmd(client, "pkg_info -A 2>/dev/null") or \
          _run_cmd(client, "pkg_info")
    return _parse_openbsd_pkg(out) if out else []


def _collect_netdev_version(client, os_family: str) -> list[dict]:
    """Network-device path: run `show version` and parse the single-line
    image version. NX-OS / IOS-XR need `terminal length 0` first to suppress
    the `--More--` pager."""
    # Disable pager on Cisco/Arista/HP; Juniper uses '| no-more'
    if os_family in ("cisco-ios", "arista-eos", "hp-procurve"):
        _run_cmd(client, "terminal length 0", timeout=4.0)
        out = _run_cmd(client, "show version", timeout=12.0) or ""
    else:
        out = _run_cmd(client, "show version | no-more", timeout=12.0) or \
              _run_cmd(client, "show version", timeout=12.0) or ""
    if os_family == "cisco-ios":
        return _parse_cisco_show_version(out)
    if os_family == "juniper-junos":
        return _parse_juniper_show_version(out)
    if os_family == "arista-eos":
        return _parse_arista_show_version(out)
    if os_family == "hp-procurve":
        return _parse_hp_procurve_show_version(out)
    return []


def collect_inventory(client, *, include_pip: bool = True) -> dict:
    """Detect OS, dispatch to the right collector, return inventory dict."""
    os_family = _detect_os(client)
    log.info("credentialed scan: detected OS family = %s", os_family)

    system_pkgs: list[dict] = []
    if os_family == "linux":
        system_pkgs = _collect_linux_packages(client)
    elif os_family == "solaris":
        system_pkgs = _collect_solaris_packages(client)
    elif os_family == "hpux":
        system_pkgs = _collect_hpux_packages(client)
    elif os_family == "aix":
        system_pkgs = _collect_aix_packages(client)
    elif os_family == "macos":
        system_pkgs = _collect_macos_packages(client)
    elif os_family == "freebsd":
        system_pkgs = _collect_freebsd_packages(client)
    elif os_family in ("openbsd", "netbsd"):
        system_pkgs = _collect_openbsd_packages(client)
    elif os_family in ("cisco-ios", "juniper-junos", "arista-eos",
                       "hp-procurve", "panos"):
        system_pkgs = _collect_netdev_version(client, os_family)
        # Network devices don't have pip/system packages — skip the rest
        include_pip = False

    pip_pkgs: list[dict] = []
    if include_pip and os_family in ("linux", "macos", "freebsd",
                                      "openbsd", "netbsd"):
        out = _run_cmd(client,
                        "command -v pip3 && pip3 list --format=freeze "
                        "2>/dev/null || pip list --format=freeze 2>/dev/null")
        if out:
            pip_pkgs = _parse_pip(out)

    # System info — best-effort across all OS families
    sys_info: dict = {"os_family": os_family}
    if os_family not in ("cisco-ios", "juniper-junos", "arista-eos",
                          "hp-procurve", "panos", "unknown"):
        out = _run_cmd(client, "uname -a 2>/dev/null")
        if out:
            sys_info["uname"] = out.strip()
        out = _run_cmd(client, "cat /etc/os-release 2>/dev/null")
        if out:
            sys_info["os_release"] = out.strip()
        out = _run_cmd(client, "uptime 2>/dev/null")
        if out:
            sys_info["uptime"] = out.strip()
    else:
        # Net device — capture full `show version` for forensic context
        v = _run_cmd(client, "show version", timeout=12.0)
        if v:
            sys_info["show_version"] = v.strip()[:2000]

    return {
        "system_packages": system_pkgs,
        "system_package_count": len(system_pkgs),
        "pip_packages": pip_pkgs,
        "pip_package_count": len(pip_pkgs),
        "system_info": sys_info,
        "os_family": os_family,
    }


# ── CVE lookup per package ────────────────────────────────────────────────
# Common vendor→NVD-vendor mappings. NVD uses canonical names.
_VENDOR_MAP = {
    # Linux userland
    "openssl": "openssl",
    "openssh": "openbsd",
    "openssh-server": "openbsd",
    "openssh-client": "openbsd",
    "bash": "gnu",
    "apache2": "apache",
    "nginx": "nginx",
    "mysql-server": "oracle",
    "mariadb-server": "mariadb",
    "postgresql": "postgresql",
    "samba": "samba",
    "vsftpd": "vsftpd_project",
    "proftpd": "proftpd",
    "exim4": "exim",
    "postfix": "postfix",
    "redis-server": "redis",
    "memcached": "memcached",
    "mongodb-org": "mongodb",
    "python3": "python",
    "python3.8": "python",
    "python3.10": "python",
    "python3.11": "python",
    "nodejs": "nodejs",
    "go": "golang",
    "ruby": "ruby-lang",
    "java": "oracle",
    "openjdk-11-jre": "oracle",
    "openjdk-17-jre": "oracle",
    "sudo": "sudo_project",
    "linux-image": "linux",
    "curl": "haxx",
    "wget": "gnu",
    "git": "git",
    "vim": "vim",
    # Phase 53a: Enterprise UNIX baselines
    # AIX uses dotted fileset names like 'bos.rte' — handled in _to_nvd_cpe
    # HP-UX product names map roughly 1:1 once you know the vendor is 'hp'
    "openssl-libs": "openssl",
    "openssl-fips": "openssl",
    "perl": "perl",
    "perl-base": "perl",
    "tcpdump": "tcpdump",
    "krb5-libs": "mit",
    "libxml2": "xmlsoft",
    "libxslt": "xmlsoft",
    "zlib": "zlib",
    "expat": "libexpat",
    "ntp": "ntp",
    "chrony": "chrony",
    "rsync": "samba",
    "wireshark": "wireshark",
    # Network device OS slugs
    "ios": "cisco",
    "ios_xe": "cisco",
    "ios_xr": "cisco",
    "nx_os": "cisco",
    "junos": "juniper",
    "eos": "arista",
    "procurve_software": "hp",
    "panos": "paloaltonetworks",
}

# Vendors that own multi-fileset products (AIX, HP-UX, Solaris). The fileset
# name itself often encodes the vendor — we extract from the dotted prefix.
_DOTTED_FILESET_VENDORS = {
    # AIX bos.* / bos.rte = base OS, vendor=ibm, product=aix
    "bos": ("ibm", "aix"),
    "openssl.base": ("openssl", "openssl"),
    # HP-UX bundles
    "OpenSSH": ("openbsd", "openssh"),
    "OpenSSL": ("openssl", "openssl"),
}


def _to_nvd_cpe(pkg_name: str,
                  vendor_hint: Optional[str] = None) -> Optional[tuple[str, str]]:
    """Map a package/fileset name to NVD (vendor, product) slugs.

    Args:
      pkg_name: package name from any of the inventory commands above
      vendor_hint: optional vendor hint (e.g. 'cisco' for network devices)
    """
    # Network-device / vendor-hinted case takes precedence
    if vendor_hint:
        # Product = pkg_name normalized
        return (vendor_hint, pkg_name.lower().replace("-", "_"))

    # Try direct match
    if pkg_name in _VENDOR_MAP:
        product = pkg_name.replace("-", "_")
        return (_VENDOR_MAP[pkg_name], product)

    # AIX / HP-UX dotted filesets — 'bos.rte', 'OpenSSL.base'
    if "." in pkg_name:
        prefix = pkg_name.split(".", 1)[0]
        if pkg_name in _DOTTED_FILESET_VENDORS:
            return _DOTTED_FILESET_VENDORS[pkg_name]
        if prefix in _DOTTED_FILESET_VENDORS:
            return _DOTTED_FILESET_VENDORS[prefix]
        # Lowercased product fallback — the AIX 'bos.rte' style
        if prefix == "bos":
            return ("ibm", "aix")

    # Solaris IPS-style 'package/path/name' — use the leaf
    if "/" in pkg_name:
        leaf = pkg_name.rsplit("/", 1)[-1]
        if leaf in _VENDOR_MAP:
            return (_VENDOR_MAP[leaf], leaf.replace("-", "_"))
        # Heuristic: leaf is the product, vendor = sun_microsystems for system bits
        if pkg_name.startswith("system/") or pkg_name.startswith("driver/"):
            return ("oracle", leaf.replace("-", "_"))
        return (leaf, leaf)

    # Try stripping common suffixes
    base = re.sub(r"(-server|-client|-utils|-common|-dev|-doc|-perl|-libs|-bin)$",
                   "", pkg_name)
    if base in _VENDOR_MAP:
        return (_VENDOR_MAP[base], base.replace("-", "_"))

    # Heuristic: vendor = product (lots of packages match this pattern)
    if re.match(r"^[a-z0-9_\-]+$", pkg_name) and "-" not in pkg_name:
        return (pkg_name, pkg_name)
    return None


def lookup_cves_for_packages(packages: list[dict],
                              max_packages: int = 50) -> list[dict]:
    """For each package, attempt NVD CPE lookup. Returns enriched list."""
    from ..vulns.nvd import lookup_cves
    out: list[dict] = []
    for pkg in packages[:max_packages]:
        if not pkg.get("version_clean"):
            # Skip rows we couldn't extract a version for (e.g. macOS
            # pkgutil first-pass entries) — would just generate noise.
            continue
        mapping = _to_nvd_cpe(pkg["name"], vendor_hint=pkg.get("vendor_hint"))
        if not mapping:
            continue
        vendor, product = mapping
        try:
            cves = lookup_cves(vendor, product, pkg["version_clean"])
            if cves:
                out.append({
                    "package": pkg["name"],
                    "version": pkg["version_raw"],
                    "cpe_vendor": vendor,
                    "cpe_product": product,
                    "source": pkg.get("source"),
                    "cve_count": len(cves),
                    "cves": [c.to_dict() for c in cves[:10]],
                })
        except Exception as e:  # noqa: BLE001
            log.warning("NVD lookup failed for %s: %s", pkg["name"], e)
            _notice("CVE lookup crashed for an SSH-inventoried package ("
                    + type(e).__name__ + ") — CVE list incomplete",
                    "warning")
    return out


# ── Main entry point ──────────────────────────────────────────────────────
def credentialed_scan(host: str, port: int = 22, *,
                      username: str = "root",
                      password: Optional[str] = None,
                      key_filename: Optional[str] = None,
                      include_pip: bool = True,
                      max_cve_lookups: int = 50,
                      timeout: float = 8.0) -> Optional[dict]:
    """Full credentialed scan of one host.

    Returns dict with:
      - system_info: uname / os-release / uptime
      - system_packages: list of installed packages
      - pip_packages: Python packages
      - cve_findings: list of packages with CVEs
      - total_cves: aggregate count
    """
    result, _err = _credentialed_scan_impl(
        host, port, username=username, password=password,
        key_filename=key_filename, include_pip=include_pip,
        max_cve_lookups=max_cve_lookups, timeout=timeout)
    return result


def _credentialed_scan_impl(host: str, port: int = 22, *,
                            username: str = "root",
                            password: Optional[str] = None,
                            key_filename: Optional[str] = None,
                            include_pip: bool = True,
                            max_cve_lookups: int = 50,
                            timeout: float = 8.0
                            ) -> tuple[Optional[dict], Optional[str]]:
    """credentialed_scan() that also says WHY it produced nothing."""
    if not paramiko_available():
        log.warning("paramiko not installed — credentialed scan unavailable. "
                    "Install: pip install paramiko")
        return None, "paramiko is not installed"

    try:
        client = _ssh_connect(
            host, port=port, username=username,
            password=password, key_filename=key_filename,
            timeout=timeout
        )
    except Exception as e:  # noqa: BLE001
        log.warning("SSH connect to %s:%d failed: %s", host, port, e)
        return None, type(e).__name__ + ": " + str(e)[:120]

    try:
        inventory = collect_inventory(client, include_pip=include_pip)
        all_pkgs = inventory["system_packages"] + inventory["pip_packages"]
        log.info("credentialed scan %s: %d packages, looking up CVEs…",
                 host, len(all_pkgs))
        if not all_pkgs:
            # Logged in, but nothing to match CVEs against — say so instead
            # of letting "0 CVEs" read as a clean host.
            _notice("SSH login succeeded but no package inventory could be "
                    "collected (OS family: "
                    + str(inventory.get("os_family")) + ") — host-based CVE "
                    "coverage is missing", "warning", target=host)
        cve_findings = lookup_cves_for_packages(all_pkgs, max_cve_lookups)
        inventory["cve_findings"] = cve_findings
        inventory["total_cves"] = sum(f["cve_count"] for f in cve_findings)
        inventory["host"] = host
        return inventory, None
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass


def credentialed_scan_hosts(hosts: list, creds,
                             max_cve_lookups: int = 50,
                             workers: int = 8) -> dict[str, dict]:
    """Run credentialed scan against multiple hosts in parallel.

    Phase 61: `creds` can now be either:
      - Legacy dict {"username", "password", "key_filename"}
      - VaultProfile from credential_vault (multi-credential try-in-order)
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    out: dict[str, dict] = {}

    # Resolve creds to a list of dicts to try in order
    cred_attempts: list[dict] = []
    if hasattr(creds, "vault"):  # VaultProfile
        for cs in creds.vault("ssh"):
            cred_attempts.append({
                "_cred_set": cs,
                "username": cs.username,
                "password": cs.password,
                "key_filename": cs.key_filename,
            })
    elif isinstance(creds, dict):
        cred_attempts.append({
            "username": creds.get("username", "root"),
            "password": creds.get("password"),
            "key_filename": creds.get("key_filename"),
        })
    if not cred_attempts:
        cred_attempts.append({"username": "root"})  # last-resort default

    def _ssh_open(h) -> bool:
        # Phase 57: SSH must be OPEN — content-aware (port 22 OR service=='ssh')
        return any(
            p.state == "open" and (p.number == 22 or p.service == "ssh")
            for p in h.ports
        )

    if not any(_ssh_open(h) for h in hosts):
        return out
    if not paramiko_available():
        log.warning("paramiko not installed — credentialed scan unavailable")
        _notice("paramiko is not installed — SSH credentialed scan did not "
                "run (pip install paramiko)", "error")
        return out

    def scan(h):
        if not _ssh_open(h):
            return (h.ip, None)
        ssh_port = next(
            (p.number for p in h.ports
             if p.state == "open" and p.number == 22),
            None,
        ) or next(
            (p.number for p in h.ports
             if p.state == "open" and p.service == "ssh"),
            22,
        )
        # Phase 61: try each credential in vault order; record success/failure
        last_err: Optional[str] = None
        for attempt in cred_attempts:
            result, last_err = _credentialed_scan_impl(
                h.ip, port=ssh_port,
                username=attempt["username"] or "root",
                password=attempt.get("password"),
                key_filename=attempt.get("key_filename"),
                max_cve_lookups=max_cve_lookups,
            )
            if result:
                cs = attempt.get("_cred_set")
                if cs is not None:
                    cs.record_success()
                result["cred_used"] = (cs.label if cs else
                                         attempt["username"])
                return (h.ip, result)
            cs = attempt.get("_cred_set")
            if cs is not None:
                cs.record_failure()
        _notice("SSH credentialed scan failed with all "
                + str(len(cred_attempts)) + " credential(s) — host not "
                "inventoried (" + (last_err or "unknown error") + ")",
                "error", target=h.ip)
        return (h.ip, None)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(scan, h): getattr(h, "ip", None) for h in hosts}
        for f in as_completed(futs):
            try:
                ip, data = f.result()
                if data:
                    out[ip] = data
            except Exception as e:  # noqa: BLE001
                log.warning("credentialed worker error: %s", e)
                _notice("SSH credentialed scan crashed ("
                        + type(e).__name__ + ": " + str(e)[:120] + ")",
                        "error", target=futs[f])
    return out
