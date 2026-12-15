"""Host discovery — Layer 2 (ARP) on LANs, Layer 3 (ICMP) for routed targets."""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Iterable

from ..core.models import Host

log = logging.getLogger(__name__)

# Largest range expand_targets() will materialize. An IPv6 /64 is 2^64
# addresses — list(net.hosts()) never returns. IPv4 allows up to a /8.
MAX_IPV6_EXPAND = 65_536
MAX_IPV4_EXPAND = 1 << 24


class TargetTooLargeError(ValueError):
    """A target range is too large to enumerate address-by-address."""


def _import_scapy():
    """Lazy import — scapy is heavy and may not be installed on dev box."""
    try:
        # Silence scapy's runtime WARNING channel BEFORE importing — otherwise
        # the L2 MAC-resolution fallback messages drown out scan output.
        import logging as _logging
        _logging.getLogger("scapy.runtime").setLevel(_logging.ERROR)
        _logging.getLogger("scapy").setLevel(_logging.ERROR)

        from scapy.all import ARP, Ether, srp, IP, ICMP, sr1, conf
        conf.verb = 0
        out = {"ARP": ARP, "Ether": Ether, "srp": srp,
               "IP": IP, "ICMP": ICMP, "sr1": sr1}
        try:
            from scapy.all import IPv6, ICMPv6EchoRequest
            out.update({"IPv6": IPv6, "ICMPv6EchoRequest": ICMPv6EchoRequest})
        except ImportError:
            pass
        return out
    except ImportError as e:
        raise RuntimeError(
            "scapy is required. Install: pip install -r requirements.txt"
        ) from e


def _resolve_name(name: str) -> list[str]:
    """Forward-resolve a hostname (AF_UNSPEC: A and AAAA).

    IPv4 addresses are preferred when a name has both, so dual-stack names
    keep their previous IPv4 behaviour; IPv6-only names now resolve instead
    of being passed through unresolved.
    """
    infos = socket.getaddrinfo(name, None, family=socket.AF_UNSPEC,
                               type=socket.SOCK_STREAM)
    v4 = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
    if v4:
        return v4
    return sorted({i[4][0].split("%", 1)[0] for i in infos
                   if i[0] == socket.AF_INET6})


def _expand_one(target: str, max_addresses: int | None) -> list[str]:
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        # Not an IP/CIDR — treat as a hostname and resolve via DNS.
        try:
            ips = _resolve_name(target)
            if ips:
                return ips
        except (socket.gaierror, UnicodeError):
            pass
        log.warning("Could not resolve hostname %r; passing through as-is",
                    target)
        return [target]
    limit = max_addresses if max_addresses is not None else (
        MAX_IPV6_EXPAND if net.version == 6 else MAX_IPV4_EXPAND)
    if net.num_addresses > limit:
        raise TargetTooLargeError(
            f"target {target} has {net.num_addresses:,} addresses - refusing "
            f"to enumerate more than {limit:,}. Scan a smaller range "
            "(e.g. a /112 for IPv6), or list the specific hosts.")
    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]


def expand_targets(target: str, *, max_addresses: int | None = None) -> list[str]:
    """Accept CIDR ('192.168.1.0/24', '2001:db8::/120'), single IP, hostname,
    or several of those separated by commas / whitespace.

    Hostnames are resolved via DNS (A and AAAA; IPv4 preferred) so internet
    targets can be given by name (e.g. 'scanme.nmap.org'). Falls back to
    passing the raw string through if resolution fails.

    Raises TargetTooLargeError (a ValueError) for a range with more than
    `max_addresses` addresses (default: 65,536 for IPv6, 2^24 for IPv4)
    instead of trying to materialize e.g. the 2^64 hosts of an IPv6 /64.
    """
    pieces = [p for p in re.split(r"[,\s]+", target or "") if p]
    if len(pieces) <= 1:
        return _expand_one((pieces or [target])[0], max_addresses)
    out: list[str] = []
    seen: set[str] = set()
    for piece in pieces:
        for ip in _expand_one(piece, max_addresses):
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
    return out


def assume_up_hosts(target: str) -> list[Host]:
    """Build Host objects for every target IP without probing liveness.

    The '-Pn' path: used when host discovery is skipped (internet hosts behind
    firewalls that silently drop ICMP echo but still serve open ports). Every
    expanded IP is marked is_up=True and handed straight to the port scanner.
    Hostnames are resolved to IPs via expand_targets first.
    """
    return [Host(ip=ip, is_up=True) for ip in expand_targets(target)]


def arp_scan(cidr: str, timeout: float = 2.0) -> list[Host]:
    """ARP sweep — fastest LAN discovery. Returns (ip, mac) pairs.

    Requires Administrator + Npcap on Windows. Raises if scapy not available.
    """
    s = _import_scapy()
    pkt = s["Ether"](dst="ff:ff:ff:ff:ff:ff") / s["ARP"](pdst=cidr)
    start = time.perf_counter()
    answered, _ = s["srp"](pkt, timeout=timeout, verbose=False)
    elapsed_ms = (time.perf_counter() - start) * 1000

    hosts: list[Host] = []
    for _, recv in answered:
        hosts.append(Host(
            ip=recv.psrc,
            mac=recv.hwsrc.lower(),
            is_up=True,
            response_ms=round(elapsed_ms, 1),
        ))
    log.info("ARP scan: %d host(s) on %s", len(hosts), cidr)
    return hosts


def _is_ipv6(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).version == 6
    except ValueError:
        return False


def _echo_packet(s: dict, ip: str):
    """ICMP echo for IPv4, ICMPv6 echo for IPv6 (scapy's IP() is v4-only)."""
    if _is_ipv6(ip):
        if "IPv6" not in s:
            raise RuntimeError("scapy build lacks IPv6 support")
        return s["IPv6"](dst=ip) / s["ICMPv6EchoRequest"]()
    return s["IP"](dst=ip) / s["ICMP"]()


def _reply_ttl(reply) -> int | None:
    for attr in ("ttl", "hlim"):           # IPv4 TTL / IPv6 hop limit
        val = getattr(reply, attr, None)
        if val is not None:
            try:
                return int(val)
            except (TypeError, ValueError):
                return None
    return None


def icmp_ping(ip: str, timeout: float = 1.0) -> Host | None:
    """Single ICMP(v6) echo. Returns Host (with TTL) if alive, else None."""
    s = _import_scapy()
    pkt = _echo_packet(s, ip)
    start = time.perf_counter()
    reply = s["sr1"](pkt, timeout=timeout, verbose=False)
    elapsed_ms = (time.perf_counter() - start) * 1000
    if reply is not None:
        h = Host(ip=ip, is_up=True, response_ms=round(elapsed_ms, 1))
        h.ttl = _reply_ttl(reply)
        return h
    return None


def quick_ttl(ip: str, timeout: float = 0.5) -> int | None:
    """Cheap single ICMP(v6) echo just to grab TTL. None on no response."""
    try:
        s = _import_scapy()
    except RuntimeError:
        return None
    try:
        reply = s["sr1"](_echo_packet(s, ip), timeout=timeout, verbose=False)
        if reply is not None:
            return _reply_ttl(reply)
    except Exception:
        pass
    return None


def icmp_sweep(targets: Iterable[str], timeout: float = 1.0,
               workers: int = 64) -> list[Host]:
    """Concurrent ICMP sweep for routed/Layer-3 ranges where ARP can't reach."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    found: list[Host] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(icmp_ping, ip, timeout): ip for ip in targets}
        for f in as_completed(futs):
            h = f.result()
            if h:
                found.append(h)
    return found


# Reverse lookups run on a small dedicated pool so each call can be given a
# real deadline: socket.setdefaulttimeout() never applied to gethostbyaddr
# (it is a resolver call, not a socket op) and it mutated process-global
# state from worker threads. A lookup that outlives its deadline keeps
# running in the pool but the caller stops waiting for it.
_RDNS_POOL: ThreadPoolExecutor | None = None
_RDNS_LOCK = threading.Lock()


def _rdns_pool() -> ThreadPoolExecutor:
    global _RDNS_POOL
    with _RDNS_LOCK:
        if _RDNS_POOL is None:
            _RDNS_POOL = ThreadPoolExecutor(max_workers=16,
                                            thread_name_prefix="rdns")
        return _RDNS_POOL


def _reverse_lookup(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError, UnicodeError):
        return None


def resolve_hostname(ip: str, timeout: float = 1.0) -> str | None:
    """Reverse DNS — best-effort, returns None on failure or after `timeout`
    seconds (a real per-lookup deadline; no global socket state touched)."""
    try:
        fut = _rdns_pool().submit(_reverse_lookup, ip)
    except RuntimeError:                  # interpreter shutting down
        return None
    try:
        return fut.result(timeout=max(0.01, timeout))
    except FutureTimeout:
        return None
