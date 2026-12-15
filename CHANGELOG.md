# Changelog

All notable changes to Explotica are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] — Phase 76: Gap audit — functional, logic, UI/UX fixes

A full audit (~120 findings across CLI, orchestrator, TUI, shell, wizard,
web dashboard, reports, daemon, discovery, fingerprinting, CVE matching and
safety guardrails) and the fixes for it.

### Fixed — data loss and crashes
- Windows: every scan launched by the web dashboard, TUI or daemon crashed on
  a cp1252 pipe *after* scanning and lost its JSON. UTF-8 stdio at every entry
  point, UTF-8 child environment, and `--json` is written **before** rendering.
- IPv6 / hostname targets crashed every renderer (`int(o) for o in
  ip.split(".")`); one `ip_sort_key` everywhere.
- Ctrl+C now stops a scan: queued hosts are cancelled, every phase checks the
  shutdown token, a partial result with a `shutdown` notice is saved, exit 130,
  `--resume` continues from the checkpoint. A second Ctrl+C really exits.

### Fixed — wrong results
- TTL OS guess (every host was "network device"), Windows closed ports
  reported as filtered, silently dropped ports under socket exhaustion,
  MariaDB reported as MySQL 5.5.5, OpenSSH CPE, NVD failures looking like "no
  CVEs", BlueKeep version range, IPMI anonymous-login bits, SNMP request
  lengths, nmap vuln-script parsing, weak-evidence CRITICAL verdicts, EPSS-less
  CVSS 9.8 ranked LOW, `--idor-test` reading keys the crawler never wrote.
- NVD matching now runs after nmap / auto-fallback / database fingerprinting.

### Changed — safety
- Every CLI option is classified PASSIVE / ACTIVE / INTRUSIVE / config; a test
  fails until a new option is classified. `--safe-mode` is an allowlist that
  blocks every intrusive check (it covered 5 before) and can't be undone by a
  preset; it's available in the TUI, shell and dashboard.
- Scope fails closed (bad targets are errors, IPv6/URL/space-separated
  targets parse) and is enforced on every host and the network spider.
- The authorization gate covers `--auto` and `--from-json`, and front-ends
  confirm authorization themselves before passing `--yes` to child scans.
- Web dashboard: Host-header allowlist (DNS rebinding), per-server token +
  Origin check on actions, target-size cap, explicit authorization for
  intrusive profiles, cancel, bundled Cytoscape (no CDN).
- Secrets: any credential option accepts `env:NAME`; front-ends pass secrets
  through the environment instead of the process list. The credential vault is
  DPAPI-encrypted at rest on Windows.
- Plugins load only from site-packages; listing never imports plugin code.

### Changed — behaviour
- `ScanResult.notices` + a *Notices* section everywhere: failed lookups,
  skipped modules and scope blocks are visible; exit code 1 when incomplete.
- `--auto` and `--from-json` honour every flag (35 were dropped); the README's
  `--from-json scan.json --prioritize` works.
- Speed presets never override explicit values; `--all-the-things` is a
  superset of `--full-coverage`; `--full-coverage` defaults to `-p top1000`
  (which now includes 3306/3389/5432/8080/…).
- Retired the malformed Heartbleed / MS17-010 hand-built probes in favour of
  `--use-nmap` (ssl-heartbleed / smb-vuln-ms17-010) and `--rich-intel` SMBv1.
- Daemon: open-port/CVE-per-host diffs, resolved CVEs, partial scans rejected,
  persisted alert retry, failure alerts, `--interval 6h`, `explotica-daemon`.

### Changed — TUI
- Opens with no scan (Setup / History); every hotkey works (18 were dead);
  no crash on scan start, palette, IPv6 hosts, markup in banners or corrupt
  history; scans can be stopped (`x`) and quitting with scans running asks
  first; results from the file the child actually wrote; extra_findings and
  notices merged; intrusive actions confirmed in a dialog before `--yes`;
  safe-mode toggle (`M`); secrets in password fields and passed via env.

### Added
- `--resume`, `--allow-large-target`, `--plugins`, `--web-flow FILE`
  (session_flows, previously unreachable), `--web-login` / `--web-login-creds`.
- `core/stdio.py`, `core/childproc.py`, `core/notices.py`, `core/hostkey.py`,
  `core/port_lists.py`.

## [Unreleased] — Phase 73: Advanced web-application cluster

Closes six limitations-doc gaps, all offline-verified (no mock data):

### Added
- `explotica/active/jwt_audit.py` — active JWT manipulation: offline HMAC
  secret cracking, alg:none / kid / jku / RS256->HS256 confusion forgeries,
  claim tampering, exp/nbf review. `live_acceptance_test()` is the only network
  path (acceptance judged solely from real server status).
- `explotica/active/graphql_audit.py` — query depth/cost analysis, schema
  cycle detection (unbounded-nesting DoS) + deep-query PoC generation,
  alias-amplification detection, sensitive-field surfacing, and "Did you
  mean…?" suggestion harvesting (works when introspection is disabled).
- `explotica/active/dom_xss.py` — taint-based DOM XSS via Playwright
  instrumentation (canary sources -> dangerous-sink hooks); data-flow vs
  callback-confirmed execution. Skips with a reason when Playwright is absent.
- `explotica/active/session_flows.py` — stateful session engine: cookie jar +
  per-response anti-CSRF token re-extraction (rotation handling) + multi-step
  flow executor (login->cart->checkout) with variable capture; real
  socket/TLS transport.
- `explotica/active/idor_audit.py` — deepened IDOR: reference typing +
  predictability, two-context confirmation (victim vs attacker vs
  denied-baseline) that rejects soft-403s and the attacker's own object.
- `explotica/active/web_cluster.py` — per-port orchestrator tying the above to
  live HTTP(S) ports.
- CLI: `--jwt-crack`, `--graphql-audit`, `--dom-xss`, `--idor-test`.

### Tests
- 96 new offline tests (JWT crack/forgery, GraphQL cycles/cost, DOM-XSS taint
  logic, CSRF rotation + flow state, IDOR classification). Suite: 346 passing.

## [Unreleased] — Phase 70: Active Directory deep-audit cluster

Closes four limitations-doc gaps with real, offline-verified implementations
(no mock/placeholder data):

### Added
- `explotica/ad/ldap_client.py` — pure-Python authenticated LDAP v3 client:
  BER codec, RFC 4515 filter compiler, simple + NTLMv2 (SASL GSS-SPNEGO) bind,
  paged search, and objectSid/objectGUID/FILETIME/UAC decoders. In-module MD4
  (OpenSSL 3 dropped it from hashlib). The keystone every credentialed AD
  capability needed.
- `explotica/ad/secdesc.py` — MS-DTYP security-descriptor/DACL/ACE parser
  mapping access masks + object-type GUIDs to BloodHound edges (GenericAll,
  WriteDacl, WriteOwner, ForceChangePassword, AddMember, AllExtendedRights,
  GetChanges/All -> synthesized DCSync, ReadGMSAPassword, WriteSPN).
- `explotica/ad/bloodhound.py` — real BloodHound-CE collector/exporter with
  genuine SIDs, group membership, ACL edges, GPOs, and an honest
  `partial_export_from_enum()` for the unauth path that refuses to fabricate
  SIDs.
- `explotica/ad/adcs.py` — ADCS ESC1-ESC8 audit over real msPKI attributes +
  enrollment ACLs; ESC8 web-enrollment network probe; ESC6 flagged for
  CA-registry verification (not falsely claimed).
- `explotica/ad/ticket_risk.py` — Golden/Silver ticket *enabler* detection
  (krbtgt password age, RC4-only service keys), honestly scoped as risk
  detection, not active-forgery detection.
- CLI: `--ad-creds`, `--ad-dc`, `--ad-ssl`, `--bloodhound[-out]`,
  `--adcs-audit`, `--ticket-risk`, with rich summary reporting.

### Changed
- `ad_enum.to_bloodhound_format` now delegates to the honest partial exporter
  instead of fabricating `S-1-5-21-PLACEHOLDER-<hash>` SIDs.

### Tests
- 82 new offline tests (BER/MD4/NTLMv2 vectors, ACE->edge mapping incl. DCSync,
  ESC condition logic, ticket-risk thresholds, no-fabrication guards). Suite:
  250 passing.

## [0.8.0] — Phase 62: Production Readiness

### Added
- `README.md` — full installation, usage, and architecture documentation
- `pyproject.toml` — proper PEP 517 packaging with `pip install -e .`
- `CHANGELOG.md` — release history
- `tests/` folder — pytest suite with 50+ unit tests covering safety,
  models, port classifier, ports, banners
- `explotica/safety.py` — scope enforcement (block probes outside declared
  target range), authorization gate (interactive confirmation for active
  checks), safe-mode (disable all damaging checks), rate limiter
- `explotica/logging_config.py` — env-driven log configuration
  (`EXPLOTICA_LOG_LEVEL`, `EXPLOTICA_LOG_FILE`, `EXPLOTICA_LOG_FORMAT`),
  with plain + JSON output formats
- `explotica/shutdown.py` — graceful shutdown on Ctrl+C, emergency dump
  of in-flight scan data to JSON before exit
- Entry points in `pyproject.toml`: `explotica`, `explotica-tui`,
  `explotica-dashboard`, `explotica-shell`

### Changed
- Optional dependencies organized into extras (`pip install explotica[all]`,
  `[databases]`, `[dashboard]`, `[tui]`, etc.)
- Bumped version to 0.8.0 across the codebase

### Production safety
- Scope enforcement: `--strict-scope` (default) refuses to probe IPs
  outside the declared `--target`. Use `--no-strict-scope` to allow.
- Authorization banner shown before any active checks
- `EXPLOTICA_I_AM_AUTHORIZED=1` env var bypasses banner (for CI/scheduled runs)

## [0.7.0] — Phase 61: Integration

### Added
- Wired all Phase 58/59/60 modules into `scanner.run_scan` + CLI
- 8 new CLI flags: `--db-fingerprint`, `--db-creds`, `--use-cred-vault`,
  `--snmp-inventory`, `--web-appscan`, `--container-scan`, `--kube-token`,
  `--subdomain-enum`

### Changed
- `db_fingerprint.fingerprint_mysql` → uses full `mysql_protocol` path
- `db_fingerprint.fingerprint_mssql` → uses full TDS 7.4 protocol
- `network_spider.snmp_walk_routes` → uses native multi-PDU `bulk_walk`
- `kerberoast.asrep_roast_user` → uses proper ASN.1 parser + multi-cipher
  hashcat formatter (correctly handles RC4/AES128/AES256)
- `ics.probe_ics_host` → dispatches to extended ICS protocols
  (OPC-UA, IEC-104, CIP, Niagara, CODESYS, FINS, Profinet)
- `takeover.TAKEOVER_FINGERPRINTS` → 77 services (was 10)
- `creds_scan.credentialed_scan_hosts` → accepts `VaultProfile` with
  priority-ordered credential rotation

## [0.7.0-pre] — Phases 58, 59, 60

### Added
- Phase 58: `credential_vault.py` (priority-ordered credential storage),
  cache TTL 1-day enforcement in `nvd.py`, EPSS combined risk scoring +
  trend analysis, `db_dispatch.json` data-driven dispatcher
- Phase 59: `mysql_protocol.py` (full handshake + capability negotiation +
  auth + COM_QUERY), `mssql_protocol.py` (full TDS 7.4 PRELOGIN + TLS upgrade +
  LOGIN7 + token-stream parsing), `snmp_native.py` (true multi-PDU
  GetBulkRequest walk)
- Phase 60: `ics_extended.py` (10 new ICS protocols),
  `kerberos_advanced.py` (proper ASN.1 DER parser + per-etype hashcat
  formatting), `subdomain_extended.py` (75-service takeover DB +
  permutation engine)

## [0.6.0] — Phases 53b, 53c, 54, 55, 57b

### Added
- Phase 53b: `db_fingerprint.py` — 9 database product families
- Phase 53c: `snmp_inventory.py` — SNMP v1/v2c/v3 walks
- Phase 54: `web_appscan.py` — OWASP-class form fuzzer + OpenAPI discovery
- Phase 55: `container_scan.py` — Docker + K8s + CIS audit + Trivy
- Phase 57b: completed User-Agent unification across all modules

## [0.5.0] — Phases 53a, 56, 57

### Added
- Phase 53a: SSH OS-dispatch for 9 OS families (Linux + Solaris + HP-UX +
  AIX + macOS + FreeBSD + OpenBSD + 4 network-device OSes)
- Phase 56: Scanner core honesty — full port range default, state-aware
  classification (open/closed/filtered), content-based banner cascade
- Phase 57: `constants.py` + `port_classifier.py` — single source of
  truth for port classification

## [0.4.0] — Phases 50, 51, 52

### Added
- Phase 50: TUI host action menu + concurrent process tracker
- Phase 51: Full scan setup screen + command palette
- Phase 52: TUI honesty — configurable actions, visible errors, diagnostics

## [0.3.0] — Phases 36–49

### Added
- Phases 36–49: Credentialed SSH/WinRM, OS fingerprint DB, 41 verify probes,
  compliance frameworks, web fuzzing, wizard, shell, network spider, TUI

## [0.2.0] — Phases 10–35

### Added
- Phases 10–35: Rich intel, protocol probes, web crawl, service probes,
  OSINT, network fabric, async I/O, SYN scan, dashboard, AD enum, Playwright,
  monitoring daemon, plugins, default creds, takeover, cloud, ICS,
  prioritization, Kerberos, SMTP, PDF/MD reports, honeypot detection

## [0.1.0] — Phases 1–9

### Added
- Initial scaffold: discovery, port scanning, banner grabbing
- Phase 1–9: NVD CVE matching, active probes, nmap NSE, multi-subnet auto,
  parallel probes, perf optimization, searchsploit, NVD cache + keepalive
