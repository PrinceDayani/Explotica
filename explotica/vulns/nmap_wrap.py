"""Thin wrapper around the `nmap` binary for service/vuln detection.

We invoke nmap with `-sV --script vuln -oX -` and parse the XML output to
pull out:
  - service product/version (more reliable than our regex banners)
  - vulnerabilities reported by NSE scripts: vulners, plus every script
    that uses nmap's vulns library (smb-vuln-*, ssl-heartbleed, http-vuln-*,
    rdp-vuln-*, …) — only blocks whose State is VULNERABLE are counted

Why shell-out and not python-nmap or python-libnmap:
  - those packages haven't kept up with nmap >= 7.9x in some distros,
  - shelling out keeps our dependency surface tiny,
  - the XML schema is stable.

Requirements:
  - nmap must be installed and on PATH.
  - Some NSE vuln scripts need raw sockets (root) just like our ARP scan.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from ..core.models import CVE, Host, Port

log = logging.getLogger(__name__)


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_STATE_RE = re.compile(r"^\s*State:\s*(.+?)\s*$", re.I)
_RISK_RE = re.compile(r"Risk factor:\s*(CRITICAL|HIGH|MEDIUM|LOW|NONE)", re.I)
_CVSS_RE = re.compile(r"CVSS(?:v[234](?:\.\d)?)?:?\s*(\d{1,2}(?:\.\d)?)", re.I)
_HOST_BLOCK_RE = re.compile(r"<host\b.*?</host>", re.S)


def _is_vulnerable_state(state: str) -> bool:
    """nmap's vulns library states: VULNERABLE, LIKELY VULNERABLE,
    VULNERABLE (Exploitable), VULNERABLE (DoS), NOT VULNERABLE, UNKNOWN."""
    st = state.upper()
    return "VULNERABLE" in st and "NOT VULNERABLE" not in st


def _cve_entry(cve_id: str, cvss: Optional[float], sid: str,
               risk: Optional[str] = None, note: str = "") -> dict:
    if cvss is not None:
        severity = _severity_from_score(cvss)
    elif risk:
        severity = risk.upper()
    else:
        severity = "UNKNOWN"
    summary = f"reported by nmap {sid}"
    if note:
        summary += f": {note}"
    return {"id": cve_id.upper(), "cvss": cvss, "summary": summary[:280],
            "severity": severity}


def _parse_vulners_output(sid: str, output: str) -> list[dict]:
    """vulners lines look like '<tab>CVE-2020-15778<tab>6.8<tab>https://…'
    or 'PRION:CVE-2020-15778 6.8 …'. Take the CVE id + the first CVSS-range
    number after it."""
    out: list[dict] = []
    for line in output.splitlines():
        tokens = line.replace("\t", " ").split()
        if not tokens:
            continue
        m = _CVE_RE.search(tokens[0])
        if not m:
            continue
        cvss = None
        for tok in tokens[1:]:
            try:
                v = float(tok)
            except ValueError:
                continue
            if 0.0 <= v <= 10.0:
                cvss = v
                break
        out.append(_cve_entry(m.group(0), cvss, sid))
    return out


def _parse_vulns_lib_output(sid: str, output: str) -> tuple[list[dict], list[dict]]:
    """Parse output of scripts that use nmap's `vulns` library
    (smb-vuln-*, ssl-heartbleed, http-vuln-*, rdp-vuln-*, …).

    Only blocks whose State is VULNERABLE / LIKELY VULNERABLE count; a
    'NOT VULNERABLE' block that merely mentions a CVE in its references is
    ignored. Returns (cve_entries, non_cve_findings).
    """
    cves: list[dict] = []
    findings: list[dict] = []
    blocks: list[dict] = []
    cur: Optional[dict] = None
    title_candidate = ""
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        sm = _STATE_RE.match(line)
        if sm:
            cur = {"state": sm.group(1), "title": title_candidate,
                   "ids": [], "risk": None, "cvss": None}
            blocks.append(cur)
            continue
        if cur is None:
            if line.upper().rstrip(":") not in ("VULNERABLE", "NOT VULNERABLE",
                                                 "LIKELY VULNERABLE"):
                title_candidate = line
            continue
        if line.upper().startswith("IDS:"):
            cur["ids"].extend(m.group(0) for m in _CVE_RE.finditer(line))
            continue
        rm = _RISK_RE.search(line)
        if rm:
            cur["risk"] = rm.group(1)
        cm = _CVSS_RE.search(line)
        if cm and cur["cvss"] is None:
            try:
                v = float(cm.group(1))
                if 0.0 <= v <= 10.0:
                    cur["cvss"] = v
            except ValueError:
                pass
        if line.upper().rstrip(":") in ("VULNERABLE", "LIKELY VULNERABLE",
                                        "NOT VULNERABLE"):
            # start of the next block — its title follows
            title_candidate = ""
            cur = None
            continue
        if not cur["title"] and not line.lower().startswith(
                ("disclosure", "references", "risk factor", "description")):
            cur["title"] = line
    for b in blocks:
        if not _is_vulnerable_state(b["state"]):
            continue
        note = f"{b['state']} — {b['title']}".strip(" —")
        if b["ids"]:
            for cid in b["ids"]:
                cves.append(_cve_entry(cid, b["cvss"], sid, b["risk"], note))
        else:
            findings.append({"script": sid, "state": b["state"],
                             "title": b["title"], "risk": b["risk"]})
    return cves, findings


def _dedupe_cves(entries: list[dict]) -> list[dict]:
    by_id: dict[str, dict] = {}
    for e in entries:
        cur = by_id.get(e["id"])
        if cur is None:
            by_id[e["id"]] = e
        elif cur.get("cvss") is None and e.get("cvss") is not None:
            by_id[e["id"]] = e
    return list(by_id.values())


def _host_ip(host_el) -> Optional[str]:
    for kind in ("ipv4", "ipv6"):
        el = host_el.find(f"./address[@addrtype='{kind}']")
        if el is not None and el.get("addr"):
            return el.get("addr")
    return None


def _parse_xml_multi_ex(xml_str: str) -> tuple[dict[str, dict[int, dict]],
                                                set[str], bool]:
    """Parse nmap XML → ({ip: {port: info}}, ips_seen, complete).

    If the document is truncated (nmap killed on timeout), salvage every
    complete <host>…</host> block — nmap writes a host only once it is done,
    so those blocks are final.
    """
    out: dict[str, dict[int, dict]] = {}
    seen: set[str] = set()
    if not xml_str or not xml_str.strip():
        return out, seen, False
    complete = True
    try:
        root = ET.fromstring(xml_str)
        host_els = root.findall("host")
    except ET.ParseError as e:
        complete = False
        log.warning("nmap XML incomplete (%s); salvaging finished hosts", e)
        host_els = []
        for block in _HOST_BLOCK_RE.findall(xml_str):
            try:
                host_els.append(ET.fromstring(block))
            except ET.ParseError:
                continue
    for host_el in host_els:
        ip = _host_ip(host_el)
        if not ip:
            continue
        seen.add(ip)
        if host_el.get("timedout") == "true":
            _notice("nmap hit its per-host timeout on some hosts; their nmap "
                    "results are partial", "warning", target=ip)
        host_ports = _parse_host_ports(host_el)
        if host_ports:
            out[ip] = host_ports
    return out, seen, complete


def _parse_xml_multi(xml_str: str) -> dict[str, dict[int, dict]]:
    """Parse nmap XML into {ip: {port_number: {service, version, cves}}}.

    Handles multi-host output and truncated (partial) documents.
    """
    return _parse_xml_multi_ex(xml_str)[0]


def _parse_host_ports(host_el) -> dict[int, dict]:
    """Extract port info from one <host> element (open ports only)."""
    out: dict[int, dict] = {}
    for port_el in host_el.findall("./ports/port"):
        try:
            portid = int(port_el.get("portid", "0"))
        except ValueError:
            continue
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        entry: dict = {"cves": [], "service": None, "version": None,
                       "product": None, "script_findings": []}
        svc = port_el.find("service")
        if svc is not None:
            entry["service"] = svc.get("name")
            entry["product"] = svc.get("product")
            entry["version"] = svc.get("version")

        cves: list[dict] = []
        for script in port_el.findall("script"):
            sid = script.get("id", "")
            soutput = script.get("output", "") or ""
            if sid == "vulners":
                cves.extend(_parse_vulners_output(sid, soutput))
            elif "State:" in soutput or "state:" in soutput:
                found, other = _parse_vulns_lib_output(sid, soutput)
                cves.extend(found)
                entry["script_findings"].extend(other)
        entry["cves"] = _dedupe_cves(cves)
        out[portid] = entry
    return out


def _notice(message: str, level: str = "warning",
            target: Optional[str] = None) -> None:
    try:
        from ..core.notices import add_notice
        add_notice("nmap", message, level, target=target)
    except Exception:  # noqa: BLE001
        pass


def _output_text(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def run_nmap(ip: str, ports: list[int], timeout: int = 180) -> dict[int, dict]:
    """Single-host nmap. `timeout` is the per-host budget in seconds."""
    if not ports:
        return {}
    findings = run_nmap_multi([ip], ports, timeout=timeout)
    return findings.get(ip, {})


def _run_nmap_group(ips: list[str], port_arg: str, per_host_timeout: int,
                    ipv6: bool) -> tuple[dict[str, dict[int, dict]], set[str]]:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt",
                                      delete=False) as f:
        for ip in ips:
            f.write(f"{ip}\n")
        hostfile = f.name

    cmd = ["nmap"]
    if ipv6:
        cmd.append("-6")
    cmd += [
        "-Pn",                  # skip ping — we already verified up
        "-n",                   # no DNS
        "-sV",                  # service/version detection
        # Run BOTH category scripts and the standalone vulners script.
        # vulners.com aggregates NVD + ExploitDB + Metasploit + vendor advisories.
        "--script", "vuln,vulners",
        # mincvss=0 → don't filter out lower-severity findings. We want
        # EVERYTHING, then sort by severity ourselves.
        "--script-args", "vulners.mincvss=0",
        "--version-intensity", "5",
        "-T4",                  # aggressive timing template
        "--min-parallelism", "32",
        # Per-host budget: one slow host can't eat the others' time.
        "--host-timeout", f"{max(1, int(per_host_timeout))}s",
        "-p", port_arg,
        "-iL", hostfile,
        "-oX", "-",
    ]
    # Wall-clock budget for the whole run: per-host budget × hosts, plus
    # slack for nmap start-up / NSE loading.
    total_timeout = max(1, int(per_host_timeout)) * len(ips) + 30
    log.info("nmap one-shot: %d host(s), ports %s, budget %ds (%ds/host)",
             len(ips), port_arg[:80], total_timeout, per_host_timeout)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=total_timeout
        )
        stdout, returncode, stderr = proc.stdout, proc.returncode, proc.stderr
        timed_out = False
    except subprocess.TimeoutExpired as e:
        stdout, returncode, stderr = _output_text(e.stdout), None, ""
        timed_out = True
    except FileNotFoundError:
        _notice("nmap was requested but the binary is not on PATH; nmap "
                "service/vuln results are missing", "error")
        return {}, set()
    finally:
        try:
            Path(hostfile).unlink(missing_ok=True)
        except Exception:
            pass

    findings, seen, complete = _parse_xml_multi_ex(stdout or "")
    if timed_out:
        log.warning("nmap timed out after %ds; parsed %d/%d host(s) from "
                    "partial output", total_timeout, len(seen), len(ips))
        _notice(f"nmap timed out (budget {per_host_timeout}s per host); "
                "results are partial — hosts it had not finished have no "
                "nmap data", "warning")
    elif returncode not in (0, None) and not stdout:
        log.warning("nmap one-shot failed: %s", (stderr or "")[:300])
        _notice("nmap exited with an error and produced no output; nmap "
                "results are missing", "error")
    elif not complete and stdout:
        _notice("nmap XML output was truncated; only finished hosts were "
                "parsed", "warning")
    missing = [ip for ip in ips if ip not in seen]
    if missing and (stdout or timed_out):
        for ip in missing:
            _notice("nmap returned no result for some hosts (host timeout or "
                    "interrupted run)", "warning", target=ip)
    return findings, seen


def run_nmap_multi(ips: list[str], ports: list[int],
                   timeout: int = 240) -> dict[str, dict[int, dict]]:
    """ONE-SHOT nmap against many hosts.

    `timeout` is a PER-HOST budget in seconds (matches --nmap-timeout's
    documented meaning): nmap gets --host-timeout <timeout>s and the whole
    run is bounded by timeout × len(ips). On a timeout the partial XML is
    still parsed, so every host nmap finished keeps its results.
    """
    if not ips or not ports:
        return {}
    if not nmap_available():
        log.warning("nmap not installed — skipping nmap step")
        _notice("nmap was requested but is not installed; nmap service/vuln "
                "results are missing", "error")
        return {}
    port_arg = ",".join(str(p) for p in sorted(set(ports)))

    v4: list[str] = []
    v6: list[str] = []
    for ip in ips:
        try:
            (v6 if ipaddress.ip_address(ip.split("%")[0]).version == 6
             else v4).append(ip)
        except ValueError:
            v4.append(ip)      # hostname — let nmap resolve it

    out: dict[str, dict[int, dict]] = {}
    for group, is_v6 in ((v4, False), (v6, True)):
        if not group:
            continue
        findings, _ = _run_nmap_group(group, port_arg, timeout, is_v6)
        out.update(findings)
    return out


def _merge_port(p: Port, info: dict) -> None:
    if info.get("product") and not p.product_name:
        p.product_name = info["product"].lower()
        p.product_vendor = p.product_name  # best guess
    if info.get("version") and not p.product_version:
        p.product_version = info["version"]
    existing = {c.id for c in p.cves}
    for c in info.get("cves", []):
        if c["id"] in existing:
            continue
        existing.add(c["id"])
        p.cves.append(CVE(
            id=c["id"],
            severity=c.get("severity", "UNKNOWN"),
            cvss=c.get("cvss"),
            summary=c.get("summary"),
            source="nmap",
        ))
    p.cves.sort(key=lambda x: -(x.cvss or 0))


def enrich_host_with_nmap(host_ip: str, ports: list[Port], timeout: int = 180) -> None:
    """Run nmap against host, merge product/version and CVEs into Port objects.

    Only OPEN ports are passed to nmap or receive its results.
    """
    open_ports = [p for p in ports or [] if p.state == "open"]
    if not open_ports:
        return
    findings = run_nmap(host_ip, [p.number for p in open_ports],
                        timeout=timeout)
    by_number = {p.number: p for p in open_ports}
    for portnum, info in findings.items():
        p = by_number.get(portnum)
        if p is not None:
            _merge_port(p, info)


def enrich_hosts_with_nmap(hosts: list[Host],
                            ports_per_host: Optional[dict[str, list[int]]] = None,
                            timeout: int = 240) -> None:
    """Plural — run nmap ONCE for all hosts, merge findings into each host.

    Args:
      hosts: Host objects whose ports will be enriched.
      ports_per_host: optional override mapping ip → [port nums]. If None,
        uses every open port on every host (union).
      timeout: per-host nmap budget in seconds (total = timeout × hosts).
    """
    if not hosts:
        return
    wanted: dict[str, set[int]] = {}
    for h in hosts:
        open_nums = {p.number for p in h.ports if p.state == "open"}
        if ports_per_host is not None:
            open_nums &= set(ports_per_host.get(h.ip, []))
        if open_nums:
            wanted[h.ip] = open_nums
    if not wanted:
        return
    ips = [h.ip for h in hosts if h.ip in wanted]
    all_ports = sorted({n for nums in wanted.values() for n in nums})

    findings = run_nmap_multi(ips, all_ports, timeout=timeout)
    if not findings:
        return

    host_by_ip = {h.ip: h for h in hosts}
    for ip, port_findings in findings.items():
        host = host_by_ip.get(ip)
        if host is None or ip not in wanted:
            continue
        # The port union is scanned on every host; only merge results into
        # ports that were open AND requested for THIS host.
        by_number = {p.number: p for p in host.ports
                     if p.state == "open" and p.number in wanted[ip]}
        for portnum, info in port_findings.items():
            p = by_number.get(portnum)
            if p is not None:
                _merge_port(p, info)
