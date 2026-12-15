# Explotica

**Comprehensive network vulnerability scanner** — discovery, port scanning, service
fingerprinting, CVE matching, and OWASP-class web application scanning, all in
one tool. Built in Python with state-of-the-art async I/O.

> ⚠️ **Authorized use only.** Scanning systems you do not own or have explicit
> permission to test is illegal in most jurisdictions. Read the
> [Authorization Policy](#authorization-policy) before first use.

[![Phase](https://img.shields.io/badge/phase-76-blue)](https://github.com/PrinceDayani/Explotica)
[![License](https://img.shields.io/badge/license-personal-orange)](#license)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)

---

## What it does

| Capability | Details |
|---|---|
| **Discovery** | ARP sweep (LAN), ICMP echo, TTL fingerprinting |
| **Port scanning** | TCP connect, async I/O, masscan-class SYN scanning, state-aware (open/closed/filtered) |
| **Service identification** | Content-based banner cascade — 14+ protocols, 30+ service fingerprints |
| **CVE matching** | NVD passive lookup + EPSS scores + CISA KEV catalog + 41 hand-written verification probes |
| **Database fingerprinting** | Full native protocols: MySQL (handshake+auth+query), MSSQL TDS 7.4, PostgreSQL, Oracle TNS, MongoDB, Redis, Memcached, Elasticsearch, CouchDB, InfluxDB |
| **Credentialed scanning** | SSH (9 OS families: Linux/Solaris/HP-UX/AIX/macOS/FreeBSD/OpenBSD/network devices), WinRM, SNMP v1/v2c/v3 |
| **Active checks** | nmap NSE wrapper, searchsploit, default credentials, subdomain takeover (77 service fingerprints) |
| **Web app scanning** | OWASP-class: form discovery + per-input fuzz (SQLi/XSS/SSRF/traversal) + OpenAPI discovery + session-aware |
| **Container scanning** | Docker daemon enum + 8-rule CIS Benchmark audit + Trivy DB integration + Kubernetes pod enum + kubelet exposure detection |
| **Industrial Control Systems** | Modbus, BACnet, DNP3, S7, EthIP, OPC-UA, IEC-104, CIP, Niagara Fox, CODESYS, FINS |
| **Active Directory** | BloodHound-class enumeration, AS-REP roast (RC4/AES128/AES256 hashcat output), Kerberoast |
| **Network topology** | Recursive subnet discovery via SNMP route tables + traceroute |
| **Output** | JSON, HTML (Cytoscape graph), PDF, Markdown, BloodHound JSON |
| **Interfaces** | CLI, Textual TUI, FastAPI dashboard, REPL shell, wizard mode |

## Installation

### Quick start (Kali / Ubuntu / Debian)

```bash
git clone https://github.com/PrinceDayani/Explotica
cd Explotica
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### Optional system tools

For maximum coverage, install:

```bash
# nmap (for --use-nmap NSE scripts)
sudo apt install nmap

# net-snmp (fallback for SNMP v3 walks)
sudo apt install snmp

# searchsploit (Exploit-DB references)
sudo apt install exploitdb

# trivy (container image vulnerability scanning)
# Follow https://aquasecurity.github.io/trivy/
```

### Browser-based crawling (optional)

```bash
playwright install chromium
```

### Database driver dependencies (optional, per database)

```bash
pip install pymysql      # MySQL/MariaDB auth
pip install psycopg2     # PostgreSQL auth
pip install pymssql      # MSSQL auth
pip install pymongo      # MongoDB auth
pip install redis        # Redis (passive enrichment)
```

## Authorization Policy

**Before you scan anything:**

1. ✅ Confirm you have **explicit written permission** from the asset owner
2. ✅ Document the scope in writing (target IP ranges, allowed times, allowed checks)
3. ✅ Notify your security team / incident response before starting
4. ✅ Read the warnings about active checks (`--check-default-creds`,
   `--check-takeover`, `--web-fuzz`, `--ad-enum`, `--asrep-roast`)

**Active checks that could cause harm:**

| Flag | Risk |
|---|---|
| `--check-default-creds` | Account lockout on multiple failed attempts |
| `--asrep-roast` | Generates failed authentication logs |
| `--check-takeover` | Sends HTTP requests to potentially-third-party services |
| `--web-fuzz` / `--web-appscan` | May trigger WAF blocks, fill error logs, lock accounts |
| `--syn-scan` (raw sockets) | IDS detection; may be illegal without authorization |
| `--container-scan` (Trivy) | Pulls image data from registries |

**Use `--safe-mode` to allow only passive and benign active checks.** Every
CLI option is classified PASSIVE / ACTIVE / INTRUSIVE
(`explotica/safety_kit/safety.py`); safe-mode blocks every INTRUSIVE check —
default creds, fuzzing, AS-REP, credentialed logins, nmap `vuln` scripts, ICS
probes, CVE verification probes, SYN/evasion scans — even when a preset such
as `--all-the-things` turned it on. Safe-mode is also available as a toggle in
the TUI, the shell and the web dashboard.

**Scope.** `--strict-scope` (default on) refuses to probe anything outside the
target. An unparseable target is an error, never "scan everything"; domains
named with `--ad-enum` / `--ad-dc` are added to the scope explicitly. Blocked
probes are listed under *Notices* in every output.

**Secrets.** Any credential option (`--ssh-creds`, `--winrm-creds`,
`--ad-creds`, `--db-creds`, `--kube-token`, `--snmp-community`,
`--web-login-creds`) accepts `env:NAME` to read the value from the
environment instead of the command line, where every local user can see it.

## Quick examples

```bash
# Discovery only — fastest, safest
explotica 192.168.1.0/24 --no-arp

# Vulnerability scan with CVE matching
explotica 192.168.1.0/24 --vuln-scan --epss-kev --json scan.json

# Deep scan with active version probes + nmap NSE
explotica 192.168.1.0/24 --deep --use-nmap --use-searchsploit

# Full-coverage everything (authorized use only — INTRUSIVE, see below)
explotica 10.0.0.0/24 --full-coverage --json scan.json

# Interrupted? Ctrl+C saves partial results; continue where it stopped
explotica 10.0.0.0/24 --full-coverage --json scan.json --resume

# Database-aware scan with credentials
explotica 192.168.1.0/24 --db-fingerprint \
  --db-creds "mysql:root:s3cret,postgres:admin:p4ss" \
  --json scan.json

# Web application scan
explotica example.com --web-appscan --sqli-time --json scan.json

# Container + K8s
explotica 10.0.0.0/24 --container-scan --kube-token "$KUBE_TOKEN"

# Re-analyze existing scan (no network)
explotica --from-json scan.json --prioritize --report-html report.html
```

## Interfaces

### CLI

```bash
explotica --help
```

~110 options grouped by phase. `--full-coverage` is a *maximum coverage*
preset, not a safe one: it runs nmap `vuln` NSE scripts, ICS probes and CVE
verification probes, and sends target data to NVD, Shodan and crt.sh. Combine
it with `--safe-mode` to keep only the non-intrusive parts.

Exit codes: `0` complete, `1` incomplete (a requested check failed — see the
*Notices* section of the output/JSON), `2` usage error, `130` interrupted
(partial results saved; `--resume` continues).

### Textual TUI

```bash
explotica-tui              # start empty: Setup (S) a scan or open History (L)
explotica-tui scan.json    # open an existing scan
```

6-tab interactive view (Hosts/CVEs/Ports/Exploits/Compliance/Extra). Per-host
action menu with a concurrent process tracker; running scans can be stopped.
Edit action presets in `~/.config/explotica/actions.json`.

### REPL shell

```bash
explotica --shell
```

Scan, load, query and report from a prompt; `help` lists every command and
`scans` browses saved scans. Tab completion needs readline (built in on
Linux/macOS; on Windows `pip install pyreadline3`).

### Web dashboard

```bash
explotica-dashboard scan.json                       # serve an existing scan
explotica 10.0.0.0/24 --json s.json --dashboard     # scan, then serve it
```

FastAPI + Cytoscape network graph at `http://127.0.0.1:8765`, plus a control
panel that launches scans. It binds to loopback, checks the Host header (no
DNS rebinding) and requires a per-server token on every action, so other web
pages can't drive it. Requires `pip install explotica[dashboard]`.

### Wizard

```bash
explotica --interactive
```

Tiered prompts for new users. Generates a CLI invocation you can save.

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for diagrams.

```
Discovery → Port scan → Banner cascade → Service fingerprint
                                       ↓
                          CVE match (NVD) + EPSS + KEV
                                       ↓
        ┌──────────────────────────────┼──────────────────────────────┐
   Active probes              Enrichment                    Risk scoring
   (--deep)                   (--rich-intel)                 (--prioritize)
        │                              │                              │
        └──────────────────────────────┼──────────────────────────────┘
                                       ↓
                          Output (JSON / HTML / PDF / MD)
```

## Production deployment

### Memory

For a /24 with full port range (`--ports all`), peak memory ~600 MB. Bump
`ulimit -n` to 8192+ on Linux to avoid file-descriptor exhaustion under
high concurrency (`--ultra` or `--turbo`).

### Speed and load

There is no global packet-rate limiter. Control load with `--workers`,
`--port-timeout` and `--banner-timeout`; the `--aggressive` / `--ultra` /
`--turbo` presets only change values you didn't set explicitly.

### Cache

CVE / EPSS / KEV / Shodan data is cached for 24 hours under
`~/.cache/explotica/`. Delete to force refresh.

### Logging

```bash
export EXPLOTICA_LOG_LEVEL=DEBUG  # or INFO/WARNING/ERROR
export EXPLOTICA_LOG_FILE=/var/log/explotica.log
```

### Scheduled scans

Use the daemon mode for continuous monitoring:

```bash
explotica-daemon --target 192.168.1.0/24 --interval 6h \
  --scan-args="--ports top1000 --vuln-scan --epss-kev" \
  --slack-webhook "$SLACK_URL"
```

History lives in SQLite (`~/.cache/explotica/monitor.db`, override with
`EXPLOTICA_CACHE_DIR`). Each cycle alerts on new open ports, new CVEs per
host/port, closed ports and resolved CVEs; failed or interrupted scans are
never diffed (they'd look like everything closed) and raise a failure alert
instead. Undelivered alerts are retried on the next cycle. Active
`--scan-args` need `--yes` on the daemon (it runs unattended).

## Plugins

Probe plugins are installed packages exposing the `explotica.probes`
entry point; run them with `--plugins`. See
[explotica/runtime/plugins.py](explotica/runtime/plugins.py).

```toml
# my-plugin/pyproject.toml
[project.entry-points."explotica.probes"]
my_probe = "my_plugin.probes:MyProbe"
```

```python
class MyProbe:
    name = "my-probe"
    ports = (8888,)
    def probe(self, host, port, timeout=3.0):   # -> dict | None
        ...
```

Only distributions installed in site-packages are loaded — an entry point
found elsewhere on `sys.path` (e.g. the current directory) is skipped.

## Limitations vs Nessus

| Capability | Explotica | Nessus Pro |
|---|---|---|
| Discovery / port scan | ✅ (faster) | ✅ |
| CVE plugin coverage | ~5–10k effective | 200,000+ |
| Authenticated scanning | 12+ targets | Many more (databases, Solaris+AIX++) |
| Compliance content | 18 rules | 100+ audit policies |
| Web app scanning | OWASP-class basics | Tenable WAS ($$$) |
| Container scanning | Docker + K8s + Trivy | Yes (registry + runtime) |
| AD enumeration | BloodHound-class | Plugin-based |
| ICS scanning | 16 protocols | Tenable.ot ($$$) |
| Network spider | ✅ | ❌ |
| Honeypot detection | ✅ | ❌ |
| Free + open source | ✅ | ❌ |
| Enterprise support | ❌ | ✅ |

## Contributing

This is a personal project but PRs are welcome. Please:

1. Run the test suite: `pytest tests/`
2. Follow the existing module style (see `explotica/scanner.py`)
3. Add tests for new functionality
4. Update CHANGELOG.md

## License

Personal-use project (see `license` in `pyproject.toml`).

## Disclaimer

This tool is provided for **authorized security testing only**. The authors
accept no liability for misuse. Network scanning of systems you do not own
or have explicit permission to test is illegal in many jurisdictions
including under the Computer Fraud and Abuse Act (US), the Computer Misuse
Act (UK), and similar laws worldwide. **You are solely responsible for
ensuring you have authorization before using this tool.**
