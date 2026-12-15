"""WinRM credentialed scanning — Windows fleet inspection.

Same idea as creds_scan.py but for Windows. Uses pywinrm to authenticate
via NTLM or Kerberos to the Windows Remote Management service (port 5985
HTTP, 5986 HTTPS). Once connected, runs WMI/PowerShell queries to get:

  - Installed products (Get-WmiObject Win32_Product)
  - Installed updates / hotfixes (Get-HotFix)
  - Installed Windows features (Get-WindowsFeature)
  - Running services (Get-Service)
  - OS version + edition (Get-CimInstance Win32_OperatingSystem)

Each result feeds into NVD CPE lookup for CVE matching.

Requires `pywinrm` (pip install pywinrm).
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Optional

log = logging.getLogger(__name__)

_NOTICE_SOURCE = "winrm_creds"
# pywinrm's output loop retries OperationTimeout forever and has no byte cap,
# so each query runs in a daemon worker with an overall budget. Win32_Product
# enumeration is legitimately slow (minutes on MSI-heavy hosts) — hence 300 s.
_PS_QUERY_BUDGET = 300.0
_MAX_PS_OUTPUT = 8 * 1024 * 1024


def _notice(message: str, level: str = "warning",
            target: Optional[str] = None) -> None:
    try:
        from ..core.notices import add_notice
        add_notice(_NOTICE_SOURCE, message, level, target=target)
    except Exception:  # noqa: BLE001 — reporting must never break a probe
        pass


def winrm_available() -> bool:
    try:
        import winrm  # noqa: F401
        return True
    except ImportError:
        return False


# ── WinRM session ─────────────────────────────────────────────────────────
def _winrm_session(host: str, *,
                    port: int = 5985,
                    username: str,
                    password: str,
                    use_ssl: bool = False,
                    transport: str = "ntlm",
                    timeout: float = 15.0):
    """Establish a WinRM session. transport: ntlm / kerberos / basic / ssl."""
    import winrm
    scheme = "https" if use_ssl or port == 5986 else "http"
    if port not in (5985, 5986):
        # Custom port — explicit
        endpoint = f"{scheme}://{host}:{port}/wsman"
    else:
        endpoint = f"{scheme}://{host}:{port}/wsman"
    # pywinrm requires read_timeout > operation_timeout > 0; small/odd
    # `timeout` values used to produce 0 or negative operation timeouts.
    op_timeout = max(1, int(timeout) - 2)
    read_timeout = max(op_timeout + 1, int(timeout))
    session = winrm.Session(
        endpoint,
        auth=(username, password),
        transport=transport,
        # Per-session (requests verify=False) — never a global SSL default.
        server_cert_validation="ignore",
        read_timeout_sec=read_timeout,
        operation_timeout_sec=op_timeout,
    )
    return session


def _run_ps_bounded(session, script: str, budget: float):
    """session.run_ps() with an overall time budget.

    Returns the pywinrm Response. Raises TimeoutError when the budget is
    exceeded (the daemon worker is abandoned) or re-raises the worker's error.
    """
    box: dict = {}

    def _worker() -> None:
        try:
            box["r"] = session.run_ps(script)
        except BaseException as e:  # noqa: BLE001 — handed to the caller
            box["e"] = e

    t = threading.Thread(target=_worker, name="winrm-ps", daemon=True)
    t.start()
    t.join(budget)
    if t.is_alive():
        raise TimeoutError(f"no complete reply within {budget:.0f}s")
    if "e" in box:
        raise box["e"]
    return box.get("r")


def _decode_capped(data, cap: int) -> str:
    data = (data or b"")[:cap]
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8", errors="replace")
    return str(data)


def _run_ps(session, script: str, *, budget: Optional[float] = None,
            errors: Optional[list] = None) -> Optional[str]:
    """Run a PowerShell script through the session. Returns stdout or None.

    `errors`, when given, collects a short reason for every failure so the
    caller can tell "query failed" apart from "query returned nothing".
    """
    try:
        r = _run_ps_bounded(session, script,
                            _PS_QUERY_BUDGET if budget is None else budget)
        if r.status_code == 0:
            return _decode_capped(r.std_out, _MAX_PS_OUTPUT)
        log.debug("PS failed (%s): %s", r.status_code,
                  _decode_capped(r.std_err, 300))
        if errors is not None:
            errors.append("exit status " + str(r.status_code))
        return None
    except Exception as e:  # noqa: BLE001
        log.debug("PS exec crashed: %s", e)
        if errors is not None:
            errors.append(type(e).__name__ + ": " + str(e)[:120])
        return None


# ── Inventory queries ─────────────────────────────────────────────────────
PS_INVENTORY_QUERIES = {
    "installed_products": (
        "Get-CimInstance -ClassName Win32_Product -ErrorAction SilentlyContinue "
        "| Select-Object Name, Version, Vendor "
        "| ConvertTo-Csv -NoTypeInformation"
    ),
    "hotfixes": (
        "Get-HotFix -ErrorAction SilentlyContinue "
        "| Select-Object HotFixID, Description, InstalledOn "
        "| ConvertTo-Csv -NoTypeInformation"
    ),
    "os_info": (
        "Get-CimInstance Win32_OperatingSystem "
        "| Select-Object Caption, Version, BuildNumber, OSArchitecture, "
        "InstallDate, LastBootUpTime "
        "| ConvertTo-Csv -NoTypeInformation"
    ),
    "windows_features": (
        # Only works on Server SKUs
        "Get-WindowsFeature -ErrorAction SilentlyContinue "
        "| Where-Object Installed -eq $true "
        "| Select-Object Name, DisplayName "
        "| ConvertTo-Csv -NoTypeInformation"
    ),
    "services": (
        "Get-Service "
        "| Where-Object Status -eq Running "
        "| Select-Object Name, DisplayName, Status "
        "| ConvertTo-Csv -NoTypeInformation"
    ),
}


def _parse_csv(csv_text: str) -> list[dict]:
    """Parse PowerShell ConvertTo-Csv output into list of dicts."""
    if not csv_text:
        return []
    import csv
    from io import StringIO
    rows: list[dict] = []
    try:
        reader = csv.DictReader(StringIO(csv_text))
        for row in reader:
            # Strip quotes / whitespace from values
            cleaned = {k: (v or "").strip() for k, v in row.items() if k}
            if any(cleaned.values()):
                rows.append(cleaned)
    except csv.Error as e:
        log.debug("CSV parse failed: %s", e)
    return rows


# ── Vendor mapping (Windows-specific) ────────────────────────────────────
_WIN_VENDOR_MAP = {
    "microsoft visual c++": ("microsoft", "visual_c++"),
    "microsoft .net": ("microsoft", ".net_framework"),
    "microsoft sql server": ("microsoft", "sql_server"),
    "google chrome": ("google", "chrome"),
    "mozilla firefox": ("mozilla", "firefox"),
    "adobe acrobat": ("adobe", "acrobat_reader_dc"),
    "adobe reader": ("adobe", "acrobat_reader"),
    "java": ("oracle", "jre"),
    "openjdk": ("oracle", "openjdk"),
    "vmware tools": ("vmware", "tools"),
    "virtualbox": ("oracle", "virtualbox"),
    "7-zip": ("7-zip", "7-zip"),
    "winrar": ("rarlab", "winrar"),
    "putty": ("simon_tatham", "putty"),
    "filezilla": ("filezilla-project", "filezilla"),
    "notepad++": ("notepad-plus-plus", "notepad++"),
    "wireshark": ("wireshark", "wireshark"),
    "git": ("git", "git"),
    "python": ("python", "python"),
    "nodejs": ("nodejs", "nodejs"),
    "node.js": ("nodejs", "nodejs"),
    "openssl": ("openssl", "openssl"),
    "openssh": ("openbsd", "openssh"),
    "apache http server": ("apache", "http_server"),
    "nginx": ("nginx", "nginx"),
    "mysql server": ("oracle", "mysql"),
    "postgresql": ("postgresql", "postgresql"),
    "mariadb server": ("mariadb", "mariadb"),
    "mongodb": ("mongodb", "mongodb"),
    "redis": ("redis", "redis"),
    "docker desktop": ("docker", "desktop"),
    "kubernetes": ("kubernetes", "kubernetes"),
}


def _name_to_cpe(name: str) -> Optional[tuple[str, str]]:
    """Map a Win32_Product Name field to NVD (vendor, product) slugs."""
    if not name:
        return None
    lower = name.lower()
    for key, (vendor, product) in _WIN_VENDOR_MAP.items():
        if key in lower:
            return (vendor, product)
    # Heuristic: vendor=product, lowercase, alphanumeric only
    clean = re.sub(r"[^a-z0-9_]+", "_", lower).strip("_")
    if clean and len(clean) >= 3 and len(clean) <= 40:
        return (clean, clean)
    return None


def _clean_version(version: str) -> str:
    """Strip build numbers / suffixes for cleaner CPE matching."""
    # Win versions look like "10.0.19041" or "1.2.3.4567"
    m = re.match(r"(\d+\.\d+(?:\.\d+)?)", version or "")
    return m.group(1) if m else (version or "")


# ── CVE lookup ────────────────────────────────────────────────────────────
def lookup_cves_for_windows_products(products: list[dict],
                                       max_lookups: int = 50) -> list[dict]:
    """For each Win32_Product entry, attempt NVD CVE lookup."""
    from ..vulns.nvd import lookup_cves
    out: list[dict] = []
    for prod in products[:max_lookups]:
        name = prod.get("Name", "")
        version = _clean_version(prod.get("Version", ""))
        mapping = _name_to_cpe(name)
        if not mapping or not version:
            continue
        vendor, product = mapping
        try:
            cves = lookup_cves(vendor, product, version)
            if cves:
                out.append({
                    "product_name": name,
                    "version": version,
                    "vendor_raw": prod.get("Vendor", ""),
                    "cpe_vendor": vendor,
                    "cpe_product": product,
                    "cve_count": len(cves),
                    "cves": [c.to_dict() for c in cves[:10]],
                })
        except Exception as e:  # noqa: BLE001
            log.warning("NVD lookup failed for %s: %s", name, e)
            _notice("CVE lookup crashed for a WinRM-inventoried product ("
                    + type(e).__name__ + ") — CVE list incomplete",
                    "warning")
    return out


# ── Patch / hotfix correlation ────────────────────────────────────────────
def correlate_hotfixes_with_cves(hotfixes: list[dict],
                                   os_info: list[dict]) -> dict:
    """Coarse correlation — show what hotfixes are installed; let user
    cross-reference against known KB→CVE mappings (we don't ship the full
    map here)."""
    kb_ids = [h.get("HotFixID", "") for h in hotfixes if h.get("HotFixID")]
    return {
        "installed_kbs": sorted(set(kb_ids)),
        "kb_count": len(set(kb_ids)),
        "os_caption": os_info[0].get("Caption") if os_info else None,
        "os_build": os_info[0].get("BuildNumber") if os_info else None,
        "note": ("KB→CVE correlation requires the Microsoft Security Update "
                 "Guide JSON feed; cross-reference manually for now."),
    }


# ── Main entry ────────────────────────────────────────────────────────────
def winrm_credentialed_scan(host: str, *,
                             port: int = 5985,
                             username: str,
                             password: str,
                             use_ssl: bool = False,
                             transport: str = "ntlm",
                             timeout: float = 20.0,
                             max_cve_lookups: int = 50) -> Optional[dict]:
    """Full credentialed scan of a Windows host over WinRM."""
    if not winrm_available():
        log.warning("pywinrm not installed. Install: pip install pywinrm")
        _notice("pywinrm is not installed — WinRM credentialed scan did not "
                "run (pip install pywinrm)", "error", target=host)
        return None

    try:
        sess = _winrm_session(host, port=port, username=username,
                               password=password, use_ssl=use_ssl,
                               transport=transport, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        log.warning("WinRM connect %s failed: %s", host, e)
        _notice("WinRM session setup failed (" + type(e).__name__ + ": "
                + str(e)[:120] + ") — host not inventoried", "error",
                target=host)
        return None

    inv: dict = {"host": host, "transport": transport, "queries": {}}
    query_errors: dict[str, str] = {}
    for name, script in PS_INVENTORY_QUERIES.items():
        errs: list = []
        out = _run_ps(sess, script, errors=errs)
        if out:
            inv["queries"][name] = _parse_csv(out)
        elif errs:
            query_errors[name] = errs[0]
    if query_errors:
        inv["query_errors"] = query_errors
    if len(query_errors) == len(PS_INVENTORY_QUERIES):
        # Session() does not authenticate — a bad password / unreachable
        # WinRM only shows up here, as every query failing.
        first = next(iter(query_errors.values()))
        _notice("WinRM credentialed scan failed: every inventory query "
                "failed (" + first + ") — host not inventoried", "error",
                target=host)
    elif "installed_products" in query_errors:
        _notice("WinRM installed-product query failed ("
                + query_errors["installed_products"] + ") — CVE matching "
                "for this host is incomplete", "warning", target=host)

    products = inv["queries"].get("installed_products", [])
    hotfixes = inv["queries"].get("hotfixes", [])
    os_info = inv["queries"].get("os_info", [])

    inv["product_count"] = len(products)
    inv["hotfix_count"] = len(hotfixes)

    if products:
        log.info("WinRM scan %s: %d products, looking up CVEs…",
                 host, len(products))
        inv["cve_findings"] = lookup_cves_for_windows_products(
            products, max_lookups=max_cve_lookups
        )
        inv["total_cves"] = sum(f["cve_count"] for f in inv["cve_findings"])

    if hotfixes:
        inv["hotfix_summary"] = correlate_hotfixes_with_cves(hotfixes, os_info)

    return inv


def winrm_scan_hosts(hosts: list, creds: dict,
                      workers: int = 4) -> dict[str, dict]:
    """Run WinRM scan against multiple hosts in parallel.

    Only scans hosts that have port 5985 or 5986 open.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    out: dict[str, dict] = {}

    def scan(h):
        # Phase 57: check state==open, not just "port number is present in list"
        # (which would include closed/filtered ports now that Phase 56 emits all)
        port = None
        if any(p.number == 5985 and p.state == "open" for p in h.ports):
            port = 5985
        elif any(p.number == 5986 and p.state == "open" for p in h.ports):
            port = 5986
        if not port:
            return (h.ip, None)
        return (h.ip, winrm_credentialed_scan(
            h.ip, port=port,
            username=creds.get("username", "Administrator"),
            password=creds.get("password", ""),
            use_ssl=(port == 5986),
            transport=creds.get("transport", "ntlm"),
        ))

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(scan, h): getattr(h, "ip", None) for h in hosts}
        for f in as_completed(futs):
            try:
                ip, data = f.result()
                if data:
                    out[ip] = data
            except Exception as e:  # noqa: BLE001
                log.warning("winrm worker error: %s", e)
                _notice("WinRM credentialed scan crashed ("
                        + type(e).__name__ + ": " + str(e)[:120] + ")",
                        "error", target=futs[f])
    return out
