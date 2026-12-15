"""Searchsploit integration — Exploit-DB lookups for identified products.

Searchsploit is the offline mirror of Exploit-DB shipped with Kali (and
installable via apt elsewhere). Given a product name + version, it returns
known exploits with title, path, type, platform, and EDB ID.

Why this matters: CVE lookups give you VULNERABILITIES (a flaw exists).
Searchsploit gives you EXPLOITS (working code that abuses the flaw). For
authorized testing, an exploit reference is far more actionable than a
CVE alone.

Output format (`searchsploit -j <query>`):
{
  "RESULTS_EXPLOIT": [
    {"Title": "...", "EDB-ID": "12345", "Path": "...",
     "Type": "remote", "Platform": "linux", ...},
    ...
  ],
  "RESULTS_SHELLCODE": [...]
}
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import shutil
import subprocess
from concurrent.futures import Future
from threading import Lock
from typing import Optional

from ..core.models import Exploit, Host, Port

log = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_EXPLOIT_FIELDS = {f.name for f in dataclasses.fields(Exploit)}


def searchsploit_available() -> bool:
    return shutil.which("searchsploit") is not None


# In-process cache — same (product, version) across hosts → one searchsploit call
_inflight_lock = Lock()
_inflight: dict[str, Future] = {}


def _lookup_uncached(query: str, timeout: int = 30) -> list[Exploit]:
    """Run searchsploit -j <query> and parse the JSON output."""
    cmd = ["searchsploit", "-j", query]
    log.info("searchsploit: %s", query)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        log.warning("searchsploit timed out for %s", query)
        try:
            from ..core.notices import add_notice
            add_notice("searchsploit", "searchsploit timed out; exploit "
                       "availability for the listed products is unknown",
                       "warning", target=query)
        except Exception:  # noqa: BLE001
            pass
        return []
    except FileNotFoundError:
        log.warning("searchsploit not installed — skipping")
        return []

    if proc.returncode != 0 and not proc.stdout:
        log.debug("searchsploit non-zero exit for %s: %s",
                  query, proc.stderr[:120])
        return []

    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as e:
        log.debug("searchsploit JSON parse failed for %s: %s", query, e)
        return []

    results: list[Exploit] = []
    for entry in data.get("RESULTS_EXPLOIT", []):
        edb_id = entry.get("EDB-ID")
        url = f"https://www.exploit-db.com/exploits/{edb_id}" if edb_id else None
        kwargs = {
            "title": entry.get("Title", "(no title)"),
            "edb_id": str(edb_id) if edb_id else None,
            "path": entry.get("Path"),
            "type": entry.get("Type"),
            "platform": entry.get("Platform"),
            "author": entry.get("Author"),
            "date": entry.get("Date_Published") or entry.get("Date"),
            "url": url,
            "source": "searchsploit",
        }
        # searchsploit's "Codes" ("CVE-2021-41773;OSVDB-…") links an exploit
        # to specific CVEs; prioritize.py uses that to boost only those CVEs.
        # Stored only if the Exploit model has a `cves` field.
        if "cves" in _EXPLOIT_FIELDS:
            kwargs["cves"] = sorted({m.group(0).upper() for m in
                                     _CVE_RE.finditer(str(entry.get("Codes") or ""))})
        results.append(Exploit(**kwargs))
    return results


# NVD CPE product slugs / nmap product strings → the names Exploit-DB titles
# actually use. searchsploit requires every query term to appear in a title,
# so "http_server 2.4.49" finds nothing while "Apache 2.4.49" does.
_SEARCH_NAMES: dict[str, str] = {
    "http_server": "Apache",
    "apache httpd": "Apache",
    "apache": "Apache",
    "internet_information_services": "IIS",
    "microsoft iis httpd": "IIS",
    "dropbear_ssh": "Dropbear",
    "dropbear sshd": "Dropbear",
    "filezilla_server": "FileZilla Server",
    "pure-ftpd": "Pure-FTPd",
    "openssh": "OpenSSH",
    "proftpd": "ProFTPd",
    "vsftpd": "vsftpd",
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "postgresql": "PostgreSQL",
    "exim": "Exim",
    "exim smtpd": "Exim",
    "postfix": "Postfix",
    "postfix smtpd": "Postfix",
    "nginx": "nginx",
    "lighttpd": "lighttpd",
    "samba smbd": "Samba",
    "libssh": "libssh",
}


def search_terms(product: str, version: Optional[str] = None) -> str:
    """Build a searchsploit query from a product name + version.

    Uses the human product name and the BASE numeric version: "8.2p1" →
    "8.2", "2.4.41 Ubuntu" → "2.4.41", "10.6.12-MariaDB" → "10.6.12".
    """
    key = (product or "").strip().lower()
    name = _SEARCH_NAMES.get(key) or key.replace("_", " ").strip()
    base = ""
    if version:
        m = re.match(r"\s*v?(\d+(?:\.\d+)*)", version)
        base = m.group(1) if m else ""
    return f"{name} {base}".strip()


def lookup_exploits(product: str, version: Optional[str] = None,
                    timeout: int = 30) -> list[Exploit]:
    """Search Exploit-DB via searchsploit. Returns matching Exploit objects.

    Cached in-process so repeated lookups across hosts cost one query.
    """
    if not product:
        return []
    if not searchsploit_available():
        return []

    query = search_terms(product, version)
    if not query:
        return []

    with _inflight_lock:
        fut = _inflight.get(query)
        owner = False
        if fut is None:
            fut = Future()
            _inflight[query] = fut
            owner = True

    if owner:
        try:
            result = _lookup_uncached(query, timeout=timeout)
            fut.set_result(result)
        except Exception as e:
            fut.set_exception(e)

    try:
        return fut.result(timeout=60)
    except Exception as e:
        log.warning("searchsploit inflight error for %s: %s", query, e)
        return []


def enrich_port_with_exploits(port: Port, timeout: int = 30) -> None:
    """Look up exploits for a port's identified product, populate port.exploits."""
    if not port.product_name:
        return
    exploits = lookup_exploits(
        port.product_name,
        version=port.product_version,
        timeout=timeout,
    )
    if not exploits:
        return
    # Dedup by EDB-ID
    seen = {e.edb_id for e in port.exploits if e.edb_id}
    for e in exploits:
        if e.edb_id and e.edb_id in seen:
            continue
        port.exploits.append(e)
        if e.edb_id:
            seen.add(e.edb_id)


def enrich_host_with_exploits(host: Host, timeout: int = 30) -> None:
    """Walk a host's ports, look up exploits for each fingerprinted product.

    Phase 56 state contract: only iterate OPEN ports. Closed/filtered
    ports cannot have a fingerprinted product, so searchsploit lookups
    against them are wasted subprocess spawns.
    """
    for p in host.open_ports():
        try:
            enrich_port_with_exploits(p, timeout=timeout)
        except Exception as e:
            log.debug("searchsploit enrich %s:%d failed: %s",
                      host.ip, p.number, e)
