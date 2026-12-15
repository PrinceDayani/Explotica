"""TCP port scanner — state-aware, full-range capable.

Phase 56 rewrite. Three core changes from the original threaded scanner:

  1. **Every probe returns a Port.** open / closed / filtered / unknown,
     never None. The caller decides what to keep.
  2. **State derived from errno**, not just `connect_ex == 0`. We can tell
     'connection refused' (= closed, host is alive) from 'timeout'
     (= filtered, firewall dropped it).
  3. **state_reason** captured for every classification so the JSON output
     explains itself: "RST received", "timeout 0.4s", "ICMP host-unreachable",
     etc. Auditable scan results.

`scan_ports()` defaults to the asyncio-backed path (5000 concurrent connects)
because at 65535 ports the thread-pool model is too slow no matter how many
workers you spawn — kernel context-switch cost dominates around 2000 threads.
The sync path is retained for environments where asyncio is unavailable
(unlikely) or for small port sets where the overhead of running a loop is
larger than the wins.

Port → IANA service name is a SEPARATE concern from open/closed/filtered.
The hardcoded `IANA_SERVICE_HINTS` dict is ONLY used as a tertiary guess
(after banner-grabbing and service fingerprinting fail). When used, the
resulting Port has `iana_guess=True` so downstream code can flag it.
"""

from __future__ import annotations

import asyncio
import errno
import functools
import ipaddress
import logging
import os
import socket
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Optional

from ..core.models import Port

log = logging.getLogger(__name__)

_IS_WINDOWS = sys.platform == "win32"


# ── Port preset lists ─────────────────────────────────────────────────────
# The "top 100" preset stays available as an explicit fast-triage option.
# Default behavior changed in Phase 56 — `scan_ports(ports=None)` now scans
# the FULL 1-65535 range.
TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 113, 135, 139, 143, 161, 199, 389,
    427, 443, 444, 445, 465, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873,
    990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755,
    1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
    5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900,
    6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100,
    9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
]

ALL_TCP_PORTS = list(range(1, 65536))


# ── IANA hints — ONLY used as a labeled guess ─────────────────────────────
# When banner-grabbing + service fingerprinting both fail, we fall back to
# this table to give a HINT of what the port USUALLY runs. The resulting Port
# is flagged `iana_guess=True` so the JSON / TUI / dashboard never present
# this as evidence-based identification.
IANA_SERVICE_HINTS = {
    7: "echo", 9: "discard", 13: "daytime", 17: "qotd", 19: "chargen",
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    37: "time", 42: "nameserver", 43: "whois", 49: "tacacs", 53: "dns",
    67: "dhcps", 68: "dhcpc", 69: "tftp", 70: "gopher", 79: "finger",
    80: "http", 88: "kerberos", 102: "iso-tsap", 110: "pop3", 111: "sunrpc",
    113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    162: "snmptrap", 177: "xdmcp", 179: "bgp", 199: "smux", 201: "appletalk",
    264: "bgmp", 318: "tsp", 381: "hp-collector", 383: "hp-managed-node",
    389: "ldap", 411: "directconnect", 412: "directconnect", 443: "https",
    445: "smb", 464: "kpasswd", 465: "smtps", 497: "retrospect", 500: "isakmp",
    512: "exec", 513: "rlogin", 514: "syslog", 515: "lpd", 520: "rip",
    521: "ripng", 540: "uucp", 546: "dhcpv6c", 547: "dhcpv6s", 548: "afp",
    554: "rtsp", 563: "nntps", 587: "smtp-submission", 591: "filemaker",
    593: "ms-rpc-http", 631: "ipp", 636: "ldaps", 639: "msdp", 646: "ldp",
    691: "ms-exch-routing", 860: "iscsi", 873: "rsync", 902: "vmware",
    989: "ftps-data", 990: "ftps", 993: "imaps", 995: "pop3s",
    1025: "msrpc", 1026: "msrpc", 1027: "msrpc", 1028: "msrpc",
    1080: "socks", 1099: "rmi-registry", 1194: "openvpn", 1214: "kazaa",
    1241: "nessus", 1311: "rxmon", 1337: "elite", 1352: "lotusnotes",
    1433: "mssql", 1434: "mssql-monitor", 1500: "vlsi-lm", 1521: "oracle",
    1604: "icabrowser", 1701: "l2tp", 1720: "h323", 1723: "pptp",
    1755: "ms-streaming", 1812: "radius", 1813: "radius-acct",
    1883: "mqtt", 1900: "ssdp", 1985: "hsrp", 2000: "cisco-sccp",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm",
    2087: "whm-ssl", 2095: "webmail", 2096: "webmail-ssl", 2121: "ftp-alt",
    2181: "zookeeper", 2222: "directadmin", 2375: "docker", 2376: "docker-tls",
    2379: "etcd", 2380: "etcd-peer", 2483: "oracle", 2484: "oracle-ssl",
    2638: "sybase", 2701: "sccm", 2702: "sccm", 2745: "bagle",
    2967: "symantec-av", 3000: "ppp", 3050: "interbase", 3074: "xbox",
    3124: "http-proxy", 3127: "mydoom", 3128: "squid-http", 3222: "glbp",
    3260: "iscsi-tgt", 3268: "globalcat-ldap", 3269: "globalcat-ldaps",
    3283: "apple-remote-desktop", 3306: "mysql", 3389: "rdp", 3478: "stun",
    3493: "nut", 3527: "ms-messageserver", 3632: "distccd", 3689: "daap",
    3690: "svn", 3702: "ws-discovery", 3724: "blizzard-games",
    3784: "bfd-control", 3785: "bfd-echo", 3868: "diameter", 3998: "dnx",
    4000: "remoteanything", 4045: "lockd", 4111: "xgrid", 4444: "krb524",
    4500: "ipsec-nat-t", 4664: "google-desktop", 4672: "emule",
    4899: "radmin", 4949: "munin", 5000: "upnp", 5001: "iperf",
    5004: "rtp", 5005: "rtp", 5009: "airport-admin", 5050: "yahoo-msg",
    5051: "ita-agent", 5060: "sip", 5061: "sips", 5093: "sentinel-lm",
    5101: "yahoo-msg", 5190: "aol", 5222: "xmpp-client", 5223: "xmpp-client-ssl",
    5269: "xmpp-server", 5353: "mdns", 5355: "llmnr", 5357: "wsdapi",
    5432: "postgres", 5500: "vnc-http", 5631: "pcanywhere",
    5666: "nrpe", 5672: "amqp", 5800: "vnc-http", 5900: "vnc",
    5984: "couchdb", 6000: "x11", 6001: "x11", 6002: "x11", 6003: "x11",
    6379: "redis", 6443: "kube-apiserver", 6514: "syslog-tls",
    6660: "irc", 6661: "irc", 6662: "irc", 6663: "irc", 6664: "irc",
    6665: "irc", 6666: "irc", 6667: "irc", 6668: "irc", 6669: "irc",
    6679: "irc-ssl", 6697: "irc-ssl", 6881: "bittorrent", 6969: "tracker",
    7000: "cassandra", 7001: "weblogic", 7002: "weblogic-ssl",
    7070: "realserver", 7077: "spark", 7100: "font-service", 7474: "neo4j",
    7547: "tr-069", 7777: "cbt", 7778: "interwise", 8000: "http-alt",
    8008: "http-alt", 8009: "ajp13", 8080: "http-proxy", 8081: "http-alt",
    8083: "mqtt-ws", 8086: "influxdb", 8087: "influxdb", 8088: "radan-http",
    8089: "splunk", 8090: "atlassian-confluence", 8140: "puppet",
    8161: "activemq-ui", 8200: "vault", 8222: "vmware-ws", 8333: "bitcoin",
    8400: "cvd", 8443: "https-alt", 8500: "consul", 8530: "wsus",
    8531: "wsus-ssl", 8649: "ganglia", 8686: "jmx", 8888: "http-alt",
    8983: "solr", 9000: "cslistener", 9001: "tor", 9042: "cassandra-native",
    9090: "websm", 9091: "xmltec-xmlmail", 9092: "kafka", 9100: "jetdirect",
    9160: "cassandra-thrift", 9200: "elasticsearch", 9300: "elasticsearch",
    9389: "adws", 9418: "git", 9443: "https-alt", 9595: "pds",
    9999: "abyss", 10000: "webmin", 10050: "zabbix-agent",
    10051: "zabbix-trapper", 10250: "kubelet", 10255: "kubelet-ro",
    10443: "https-alt", 11211: "memcached", 11215: "memcached",
    11371: "openpgp", 12345: "netbus", 13720: "netbackup", 13721: "netbackup",
    15000: "hydap", 16080: "osxws", 16992: "amt", 16993: "amt-tls",
    17500: "dropbox-lan", 17988: "msrpc", 19150: "gkrellm",
    19531: "systemd-journal", 19999: "dnp", 20000: "dnp",
    22222: "easyengine", 23023: "logmein", 23424: "novar",
    25565: "minecraft", 25672: "rabbitmq", 27015: "halflife",
    27017: "mongodb", 27018: "mongodb-shard", 27019: "mongodb-config",
    28017: "mongodb-http", 31337: "elite", 32400: "plex",
    32764: "router-backdoor", 32768: "filenet-tms", 33848: "jenkins",
    37777: "dahua-dvr", 41794: "crestron-cip", 47808: "bacnet",
    49152: "msrpc-ephem", 49153: "msrpc-ephem", 49154: "msrpc-ephem",
    49155: "msrpc-ephem", 49156: "msrpc-ephem", 49157: "msrpc-ephem",
    50000: "sap", 50050: "cobalt-strike", 51820: "wireguard",
    54321: "back-orifice", 55443: "centos-php", 55553: "metasploit",
    55554: "metasploit", 60000: "shoutcast", 64738: "mumble",
}


# ── State classification from errno ───────────────────────────────────────
# Prefix of state_reason for probes that never reached the network because
# THIS machine ran out of sockets / ephemeral ports / buffers. Those ports
# are neither open nor closed — they were not measured.
RESOURCE_REASON_PREFIX = "resource-exhausted"

_RESOURCE_ERRNOS = frozenset(
    e for e in (
        getattr(errno, "EMFILE", None), getattr(errno, "ENFILE", None),
        getattr(errno, "ENOBUFS", None), getattr(errno, "ENOMEM", None),
        getattr(errno, "EADDRINUSE", None), getattr(errno, "EADDRNOTAVAIL", None),
    ) if e is not None
)
# Windows socket / Win32 codes (exception.winerror, or connect_ex() results)
_WIN_REFUSED = frozenset({10061, 1225})       # WSAECONNREFUSED, ERROR_CONNECTION_REFUSED
_WIN_TIMEOUT = frozenset({10060, 121})        # WSAETIMEDOUT, ERROR_SEM_TIMEOUT
_WIN_HOST_UNREACH = frozenset({10065, 1232})  # WSAEHOSTUNREACH, ERROR_HOST_UNREACHABLE
_WIN_NET_UNREACH = frozenset({10051, 1231})   # WSAENETUNREACH, ERROR_NETWORK_UNREACHABLE
_WIN_RESET = frozenset({10054, 64})           # WSAECONNRESET, ERROR_NETNAME_DELETED
_WIN_RESOURCE = frozenset({
    10024,  # WSAEMFILE
    10055,  # WSAENOBUFS
    10048,  # WSAEADDRINUSE  (ephemeral port exhaustion on bind)
    10049,  # WSAEADDRNOTAVAIL
    1450,   # ERROR_NO_SYSTEM_RESOURCES
    8,      # ERROR_NOT_ENOUGH_MEMORY
    14,     # ERROR_OUTOFMEMORY
})


def is_resource_failure(reason: Optional[str]) -> bool:
    """True when a probe's state_reason says it was never really sent."""
    return bool(reason) and reason.startswith(RESOURCE_REASON_PREFIX)


def _errno_name(err: int) -> str:
    return errno.errorcode.get(err, str(err))


def _errno_to_state(err: Optional[int]) -> tuple[str, str]:
    """Map socket errno (or 0 = open) to (state, human-reason) pair.

    The big practical distinction is between:
      - ECONNREFUSED → RST received → port is CLOSED (host alive, no service)
      - ETIMEDOUT / EHOSTUNREACH / ENETUNREACH → silent drop → FILTERED
      - 0 → connected → OPEN
      - local resource exhaustion (EMFILE / ENOBUFS / EADDRINUSE …) →
        UNKNOWN with a "resource-exhausted" reason (caller retries)
      - Anything else (EACCES, EAFNOSUPPORT, etc.) → UNKNOWN error state

    `None` (an OSError without an errno) is UNKNOWN — never "open".
    Knowing closed-vs-filtered is the same signal nmap uses to map firewalls.
    """
    if err is None:
        return ("unknown", "socket error without errno")
    if err == 0:
        return ("open", "tcp-connect succeeded")
    if err == errno.ECONNREFUSED or err in _WIN_REFUSED:
        return ("closed", "RST received")
    if err in (errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK) \
            or err in _WIN_TIMEOUT:
        return ("filtered", "connect timeout")
    if err == errno.EHOSTUNREACH or err in _WIN_HOST_UNREACH:
        return ("filtered", "ICMP host-unreachable")
    if err == errno.ENETUNREACH or err in _WIN_NET_UNREACH:
        return ("filtered", "ICMP net-unreachable")
    if hasattr(errno, "EHOSTDOWN") and err == errno.EHOSTDOWN:
        return ("filtered", "host-down")
    if err == errno.ECONNRESET or err in _WIN_RESET:
        return ("closed", "connection-reset")
    if err in _RESOURCE_ERRNOS or (_IS_WINDOWS and err in _WIN_RESOURCE):
        return ("unknown", f"{RESOURCE_REASON_PREFIX}: {_errno_name(err)}")
    # Anything else — administratively prohibited, address-family-not-supported,
    # permission denied, etc.
    return ("unknown", f"errno={err}")


def classify_oserror(exc: BaseException) -> tuple[str, str]:
    """(state, reason) for an exception raised by socket()/connect()."""
    if isinstance(exc, ConnectionRefusedError):
        return ("closed", "RST received")
    if isinstance(exc, TimeoutError):          # also socket.timeout
        return ("filtered", "connect timeout")
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        if winerror in _WIN_RESOURCE:
            return ("unknown", f"{RESOURCE_REASON_PREFIX}: winerror {winerror}")
        state, reason = _errno_to_state(winerror)
        if state != "unknown":
            return (state, reason)
    if not isinstance(exc, OSError):
        return ("unknown", f"error: {type(exc).__name__}")
    return _errno_to_state(exc.errno)


# ── Platform socket tuning (Windows closed-port detection) ────────────────
# Windows answers a RST to its SYN by RE-SENDING the SYN (≈0.5 s apart, two
# more times) and reports WSAECONNREFUSED only after ~2 s. With the default
# 0.4 s probe timeout every closed port therefore looked "filtered".
# TCP_NOSYNRETRIES (ws2ipdef.h, value 9) turns off SYN retransmission for
# this socket, so a RST surfaces as "refused" immediately. Below
# _FAST_RST_MAX_TIMEOUT no SYN retransmission could happen inside the probe
# window anyway (Windows' initial SYN RTO is >= 1 s), so nothing is lost.
_WIN_TCP_NOSYNRETRIES = getattr(socket, "TCP_NOSYNRETRIES", 9)
_FAST_RST_MAX_TIMEOUT = 2.5
_nosynretries_ok: Optional[bool] = None


def _tune_probe_socket(sock: socket.socket, timeout: float) -> None:
    global _nosynretries_ok
    if (not _IS_WINDOWS or _nosynretries_ok is False
            or timeout >= _FAST_RST_MAX_TIMEOUT):
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, _WIN_TCP_NOSYNRETRIES, 1)
        _nosynretries_ok = True
    except OSError as e:
        _nosynretries_ok = False
        log.warning("TCP_NOSYNRETRIES unsupported (%s): closed ports may be "
                    "reported as filtered at timeouts < 2.5 s", e)
        _notice("port-scan",
                "Windows TCP_NOSYNRETRIES is unavailable on this build: "
                "closed TCP ports may be reported as 'filtered' at short "
                "--port-timeout values (use >= 2.5 s for accurate "
                "closed/filtered separation)", "warning")


def _notice(source: str, message: str, level: str = "warning",
            target: Optional[str] = None) -> None:
    try:
        from ..core.notices import add_notice
        add_notice(source, message, level, target=target)
    except Exception:  # noqa: BLE001 — reporting must never break a scan
        log.debug("could not record notice: %s", message)


# ── Address handling (IPv4 / IPv6 / hostname) ─────────────────────────────
@functools.lru_cache(maxsize=4096)
def _resolve_stream(host: str) -> tuple[int, str]:
    """(family, address) for a non-literal host. Raises OSError on failure."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"no address for {host}")
    # Prefer IPv4 for dual-stack names (matches discovery.expand_targets)
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
    return infos[0][0], infos[0][4][0]


def _sockaddr(ip: str, port: int) -> tuple[int, tuple]:
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
        if addr.version == 6:
            return socket.AF_INET6, (ip, port, 0, 0)
        return socket.AF_INET, (ip, port)
    except ValueError:
        family, address = _resolve_stream(ip)
        if family == socket.AF_INET6:
            return family, (address, port, 0, 0)
        return family, (address, port)


# ── Process-wide connect budget (socket-exhaustion guard) ─────────────────
# Per-call concurrency multiplies across hosts (the threaded pipeline runs
# one scan_ports() per host; aio runs 32-64 hosts x 1000-2000 ports in one
# loop). On Windows that blew through the ~16k ephemeral ports and every
# overflow became an "unknown" that was silently dropped. One budget caps
# the number of in-flight connects for the whole process.
def _default_connect_cap() -> int:
    env = os.environ.get("EXPLOTICA_MAX_SOCKETS")
    if env:
        try:
            return max(16, int(env))
        except ValueError:
            pass
    if _IS_WINDOWS:
        return 2048
    try:
        import resource
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft in (resource.RLIM_INFINITY, -1) or soft <= 0:
            soft = 65536
        return max(64, min(8192, int(soft) - 256))
    except Exception:  # noqa: BLE001
        return 1024


CONNECT_CAP = _default_connect_cap()
_connect_budget = threading.BoundedSemaphore(CONNECT_CAP)
# Back-off schedule for probes that hit local resource exhaustion
_RESOURCE_RETRY_DELAYS = (0.05, 0.25, 1.0)


def current_shutdown_token():
    """The CURRENT scan's shutdown token (shutdown.reset() replaces the
    object per scan, so callers must fetch it at the start of each scan
    call — never cache it at import time). None if unavailable."""
    try:
        from ..safety_kit.shutdown import get_token
        return get_token()
    except Exception:  # noqa: BLE001 — cancellation support is best-effort
        return None


def _cancelled(token) -> bool:
    return token is not None and token.is_set()


def report_interrupted(ip: str, probed: int, total: int,
                       kind: str = "TCP") -> None:
    """Notice for a port sweep stopped early by a shutdown request."""
    if probed >= total:
        return
    log.warning("%s: %s port scan interrupted after %d/%d ports",
                ip, kind, probed, total)
    _notice("port-scan",
            f"{kind} port scan interrupted by a shutdown request; only part of "
            "the requested ports were probed — unlisted ports were NOT tested",
            "warning", target=f"{ip} ({probed}/{total} ports)")


async def _acquire_connect_slot() -> None:
    delay = 0.001
    while not _connect_budget.acquire(blocking=False):
        await asyncio.sleep(delay)
        delay = min(delay * 2, 0.02)


# ── Synchronous probe (kept for compatibility / small port sets) ─────────
def _probe_tcp_once(ip: str, port: int, timeout: float) -> tuple[str, str]:
    try:
        family, sockaddr = _sockaddr(ip, port)
    except (OSError, UnicodeError, ValueError) as e:
        return ("unknown", f"address resolution failed: {e}")
    _connect_budget.acquire()
    try:
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError as e:
            return classify_oserror(e)
        try:
            _tune_probe_socket(sock, timeout)
            sock.settimeout(timeout)
            err = sock.connect_ex(sockaddr)
        except TimeoutError:
            err = errno.ETIMEDOUT
        except OSError as e:
            return classify_oserror(e)
        finally:
            try:
                sock.close()
            except OSError:
                pass
    finally:
        _connect_budget.release()
    return _errno_to_state(err)


def probe_tcp(ip: str, port: int, timeout: float = 0.8) -> Port:
    """One TCP-connect probe. ALWAYS returns a Port — never None.

    The caller decides whether to keep closed/filtered entries. Probes that
    fail because the local machine ran out of sockets are retried with
    back-off; if they still fail the Port is state "unknown" with a
    "resource-exhausted" reason (never misreported as open/closed).
    """
    state, reason = _probe_tcp_once(ip, port, timeout)
    for delay in _RESOURCE_RETRY_DELAYS:
        if not is_resource_failure(reason):
            break
        time.sleep(delay)
        state, reason = _probe_tcp_once(ip, port, timeout)
    if state == "filtered" and reason == "connect timeout":
        reason = f"timeout {timeout}s"
    return Port(number=port, protocol="tcp",
                state=state, state_reason=reason)


# ── Async probe (the hot path for large port sets) ────────────────────────
async def _async_connect_once(ip: str, port: int,
                               timeout: float) -> tuple[str, str]:
    try:
        family, sockaddr = _sockaddr(ip, port)
    except (OSError, UnicodeError, ValueError) as e:
        return ("unknown", f"address resolution failed: {e}")
    await _acquire_connect_slot()
    sock: Optional[socket.socket] = None
    try:
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.setblocking(False)
            _tune_probe_socket(sock, timeout)
        except OSError as e:
            return classify_oserror(e)
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr),
                                   timeout=timeout)
            return ("open", "tcp-connect succeeded")
        except asyncio.TimeoutError:
            return ("filtered", f"timeout {timeout}s")
        except OSError as e:
            state, reason = classify_oserror(e)
            if state == "filtered" and reason == "connect timeout":
                reason = f"timeout {timeout}s"
            return (state, reason)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        _connect_budget.release()


async def _async_probe_one(ip: str, port: int,
                            timeout: float, token=None) -> Port:
    """One async TCP-connect probe. ALWAYS returns a Port."""
    state, reason = await _async_connect_once(ip, port, timeout)
    for delay in _RESOURCE_RETRY_DELAYS:
        if not is_resource_failure(reason) or _cancelled(token):
            break
        await asyncio.sleep(delay)
        state, reason = await _async_connect_once(ip, port, timeout)
    return Port(number=port, protocol="tcp", state=state, state_reason=reason)


async def _async_scan_all(ip: str, ports: list[int], *,
                           timeout: float,
                           concurrency: int,
                           progress=None, token=None) -> list[Port]:
    """Probe every port in `ports` with bounded concurrency. Returns a Port
    for every probe — open AND closed AND filtered AND unknown.

    When the shutdown `token` is set, probes that have not started yet are
    skipped (in-flight ones finish within `timeout`) and only the ports
    actually probed are returned.
    """
    sem = asyncio.Semaphore(max(1, min(concurrency, CONNECT_CAP)))
    done_count = [0]
    total = len(ports)

    async def probe(p: int) -> Optional[Port]:
        async with sem:
            if _cancelled(token):
                return None
            r = await _async_probe_one(ip, p, timeout, token)
            done_count[0] += 1
            if progress and done_count[0] % 5000 == 0:
                progress(f"scan {ip}: {done_count[0]}/{total} ports")
            return r

    results = await asyncio.gather(*(probe(p) for p in ports))
    return sorted((r for r in results if r is not None),
                  key=lambda r: r.number)


def _run_async_scan(ip: str, ports: list[int],
                     timeout: float, concurrency: int,
                     progress=None, token=None) -> list[Port]:
    """Run the async scan, creating an event loop if one isn't already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_async_scan_all(ip, ports, timeout=timeout,
                                            concurrency=concurrency,
                                            progress=progress, token=token))
    # Called from inside an existing event loop — run in a helper thread
    result: list[Port] = []
    exc: list[BaseException] = []

    def worker():
        try:
            result.extend(asyncio.run(_async_scan_all(
                ip, ports, timeout=timeout,
                concurrency=concurrency, progress=progress, token=token,
            )))
        except BaseException as e:  # noqa: BLE001 — re-raised below
            exc.append(e)

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join()
    if exc:
        raise exc[0]
    return result


def report_unmeasured(ip: str, probed: list[Port]) -> int:
    """Record a notice when probes could not be completed. Returns the count
    of resource-exhausted probes (those are always kept in results)."""
    exhausted = sum(1 for p in probed
                    if p.state == "unknown" and is_resource_failure(p.state_reason))
    other = sum(1 for p in probed
                if p.state == "unknown" and not is_resource_failure(p.state_reason))
    if exhausted:
        log.error("%s: %d TCP probe(s) not completed — local socket "
                  "exhaustion", ip, exhausted)
        _notice("port-scan",
                "TCP probes could not be completed (local socket / ephemeral-"
                "port exhaustion, retried with back-off); those ports are "
                "reported as state 'unknown', not closed — lower --workers or "
                "scan fewer hosts at once and re-scan them",
                "error", target=f"{ip} ({exhausted} ports)")
    if other:
        _notice("port-scan",
                "some TCP probes failed with unclassified socket errors; "
                "those ports are state 'unknown'",
                "warning", target=f"{ip} ({other} ports)")
    return exhausted


# ── Public entry point ────────────────────────────────────────────────────
def scan_ports(ip: str, ports: Optional[list[int]] = None,
               *,
               timeout: float = 0.4,
               workers: int = 2000,
               include_closed: bool = True,
               include_filtered: bool = True,
               include_unknown: bool = False,
               progress=None) -> list[Port]:
    """Scan ports on one host.

    Defaults (Phase 56):
      - `ports=None` → ALL 65535 TCP ports.
      - `timeout=0.4` → tighter than the legacy 0.8s; works on LAN, OK on most
        Internet hosts. Bump to 1.0s for trans-continental scanning.
      - `workers=2000` → asyncio concurrency cap. 2000 is the safe default
        for most kernels (file descriptor limit). `--ultra` orchestration
        bumps this to 5000 in scanner.py.
      - `include_closed=True` and `include_filtered=True` → emit ALL three
        states. Use `--open-only` from CLI for the legacy "open ports only"
        view.

    Args:
      progress: optional callable(message:str) for periodic progress updates.
    """
    if ports is None:
        ports = ALL_TCP_PORTS
    if not ports:
        return []

    # Choose execution path:
    #  - tiny port sets (<200) → sync thread pool is fine and has less overhead
    #  - everything bigger → asyncio
    use_async = len(ports) > 200

    workers = max(1, int(workers or 1))
    # Fetched per call: shutdown.reset() swaps the token object per scan.
    token = current_shutdown_token()
    if use_async:
        probed = _run_async_scan(ip, ports, timeout=timeout,
                                  concurrency=workers, progress=progress,
                                  token=token)
    else:
        probed = _threaded_scan(ip, ports, timeout=timeout,
                                workers=min(workers, 256), token=token)
        probed.sort(key=lambda r: r.number)

    if _cancelled(token):
        report_interrupted(ip, len(probed), len(ports))
    report_unmeasured(ip, probed)
    return filter_ports_by_state(probed, include_closed=include_closed,
                                 include_filtered=include_filtered,
                                 include_unknown=include_unknown)


def _threaded_scan(ip: str, ports: list[int], *, timeout: float,
                   workers: int, token=None) -> list[Port]:
    """Thread-pool sweep that submits lazily, so a shutdown request stops
    new probes immediately; returns the ports probed so far."""
    probed: list[Port] = []
    in_flight: set = set()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for p in ports:
            if _cancelled(token):
                break
            in_flight.add(pool.submit(probe_tcp, ip, p, timeout))
            if len(in_flight) >= workers * 2:
                done, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
                probed.extend(f.result() for f in done)
        if _cancelled(token):
            for f in in_flight:
                f.cancel()
        done, _ = wait(in_flight)
        probed.extend(f.result() for f in done if not f.cancelled())
    return probed


def filter_ports_by_state(probed: list[Port], *, include_closed: bool = True,
                          include_filtered: bool = True,
                          include_unknown: bool = False) -> list[Port]:
    """Apply state filters AFTER probing. We do the work either way — caller
    picks what to surface in the JSON.

    Ports that could not be measured because of local resource exhaustion
    are ALWAYS kept (state "unknown"): dropping them would make a scan that
    never probed a port indistinguishable from one that found it closed.
    """
    out: list[Port] = []
    for p in probed:
        if p.state == "open":
            out.append(p)
        elif p.state == "closed" and include_closed:
            out.append(p)
        elif p.state == "filtered" and include_filtered:
            out.append(p)
        elif p.state == "unknown" and (
                include_unknown or is_resource_failure(p.state_reason)):
            out.append(p)
    return out


# ── IANA-guess tagging (called AFTER fingerprinting fails) ────────────────
def apply_iana_guess(port: Port) -> Port:
    """If a port has no service identified by banner/fingerprint, tag it with
    an IANA hint and `iana_guess=True`. Idempotent — won't overwrite an
    evidence-based service name."""
    if port.service is None and port.state == "open":
        hint = IANA_SERVICE_HINTS.get(port.number)
        if hint:
            port.service = hint
            port.iana_guess = True
    return port
