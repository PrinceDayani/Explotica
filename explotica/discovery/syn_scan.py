"""Stateless SYN scanner — masscan-class speed via raw sockets.

How it works (the masscan trick):
  1. Sender: fire SYN packets as fast as you can, DON'T track TCP state
  2. Receiver: a background sniffer catches incoming SYN-ACK responses
  3. Open port = host returned SYN-ACK; closed = RST; filtered = no reply
  4. No three-way handshake completed → no application-layer connection,
     just discovery. Banner grabbing happens via a separate phase.

The advantage: the kernel doesn't allocate connection-tracking state per
probe. You can sustain hundreds of thousands of pps. The downside: needs
root + raw socket support (Linux/macOS/BSD — Windows needs Npcap).

Falls back to async TCP connect when raw sockets aren't available.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import random
import struct
import time
from collections import defaultdict
from typing import Iterable

log = logging.getLogger(__name__)


def syn_scan_available() -> bool:
    """Check if raw-socket SYN scanning is usable. Requires root + scapy."""
    if os.name == "nt":
        # On Windows, scapy needs Npcap; we don't auto-detect — let it try.
        try:
            import scapy.all  # noqa: F401
            return True
        except ImportError:
            return False
    if os.geteuid() != 0:
        return False
    try:
        import scapy.all  # noqa: F401
        return True
    except ImportError:
        return False


def syn_scan(targets: Iterable[str], ports: list[int], *,
             timeout: float = 4.0, rate_pps: int = 5000,
             retries: int = 1) -> dict[str, list[int]]:
    """Stateless SYN scan many hosts × many ports in parallel.

    Args:
      targets: iterable of target IP strings
      ports: list of TCP port numbers to probe
      timeout: how long to keep the sniffer open after the last send (seconds)
      rate_pps: outbound packets per second cap (avoid drowning the link)
      retries: number of times to repeat the probe set (catches dropped pkts)

    Returns:
      {ip: sorted_list_of_open_ports}
    """
    if not syn_scan_available():
        log.warning("SYN scan requires root + scapy — not available")
        return {}

    # Silence scapy runtime warnings before import (separate channel from verb)
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy").setLevel(logging.ERROR)
    from scapy.all import IP, TCP, conf, AsyncSniffer, send
    conf.verb = 0

    targets = list(targets)
    ports = list(ports)
    log.info("SYN scan: %d host(s) × %d port(s) (%d total probes, %d pps cap)",
             len(targets), len(ports), len(targets) * len(ports), rate_pps)

    open_ports: dict[str, set[int]] = defaultdict(set)

    # Random source port + per-(target, port) keyed sequence numbers (the
    # masscan "SYN cookie" trick): a reply only counts if it comes FROM a
    # probed target, FROM a probed port, TO our source port, and ACKs the
    # exact ISN we sent. Background traffic (other SYN-ACKs seen by the
    # sniffer) can no longer mark ports open.
    src_port = random.randint(20000, 60000)
    secret = os.urandom(16)
    matcher = _ReplyMatcher(targets, ports, src_port, secret)

    # Sniffer captures SYN-ACK responses only
    bpf_filter = ("tcp and (tcp[tcpflags] & (tcp-syn|tcp-ack) == "
                  "(tcp-syn|tcp-ack)) and dst port %d" % src_port)
    sniffer = AsyncSniffer(filter=bpf_filter, store=False,
                           prn=lambda pkt: _on_reply(pkt, open_ports, matcher))
    sniffer.start()

    # Hard wall-clock cap. If we hit this, we stop sending and just collect
    # whatever responses came back. Checked INSIDE the per-port loop — one
    # host with 65k ports used to blow straight through it.
    max_wall_s = max(30.0, 0.05 * len(targets) * len(ports))  # 0.05s/probe budget
    start_wall = time.perf_counter()

    inter = 1.0 / rate_pps if rate_pps > 0 else 0
    aborted_early = False
    sent = 0
    from .ports import current_shutdown_token
    token = current_shutdown_token()      # per call (replaced per scan)
    for _attempt in range(retries):
        if aborted_early:
            break
        for t in targets:
            if aborted_early:
                break
            for p in ports:
                if token is not None and token.is_set():
                    log.warning("SYN scan: shutdown requested, stopping sender")
                    aborted_early = True
                    break
                if time.perf_counter() - start_wall > max_wall_s:
                    log.warning("SYN scan: wall-clock budget exceeded (%.0fs), "
                                "stopping sender", max_wall_s)
                    aborted_early = True
                    break
                pkt = IP(dst=t) / TCP(sport=src_port, dport=p, flags="S",
                                       seq=matcher.isn(t, p))
                try:
                    send(pkt, verbose=False)
                    sent += 1
                except Exception as e:
                    log.debug("syn send %s:%d failed: %s", t, p, e)
                if inter:
                    time.sleep(inter)

    # Drain time (but capped — never wait longer than the budget remainder)
    drain = min(timeout, max(1.0, max_wall_s
                              - (time.perf_counter() - start_wall)))
    if token is not None and token.is_set():
        drain = min(drain, 0.5)
    time.sleep(drain)
    sniffer.stop()

    if aborted_early:
        total_probes = len(targets) * len(ports) * max(1, retries)
        why = ("a shutdown request" if token is not None and token.is_set()
               else f"its {max_wall_s:.0f}s wall-clock budget")
        try:
            from ..core.notices import add_notice
            add_notice("syn-scan",
                       f"SYN scan stopped early ({why}) after {sent}/"
                       f"{total_probes} probes; unsent ports were NOT tested",
                       "warning")
        except Exception:  # noqa: BLE001
            pass

    out = {ip: sorted(found) for ip, found in open_ports.items()}
    total = sum(len(found) for found in out.values())
    log.info("SYN scan complete: %d open port(s) across %d host(s)",
             total, len(out))
    return out


def _norm_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return ip


class _ReplyMatcher:
    """Validates sniffed SYN-ACKs against what we actually probed."""

    def __init__(self, targets: list[str], ports: list[int], src_port: int,
                 secret: bytes):
        self.targets = {_norm_ip(t) for t in targets}
        self.ports = set(ports)
        self.src_port = src_port
        self.secret = secret

    def isn(self, target: str, port: int) -> int:
        h = hashlib.blake2b(_norm_ip(target).encode() + struct.pack(">H", port),
                            key=self.secret, digest_size=4).digest()
        return int.from_bytes(h, "big")

    def matches(self, src_ip: str, sport: int, dport: int, ack: int) -> bool:
        src = _norm_ip(src_ip)
        if src not in self.targets or sport not in self.ports:
            return False
        if dport != self.src_port:
            return False
        return ack == (self.isn(src, sport) + 1) & 0xFFFFFFFF


def _on_reply(pkt, open_ports: dict, matcher) -> None:
    """Sniffer callback. Records a SYN-ACK as open only if it answers one of
    OUR probes (target IP, probed port, our source port, our ISN + 1)."""
    try:
        ip_src = pkt["IP"].src
        tcp = pkt["TCP"]
        sport = int(tcp.sport)
        flags = int(tcp.flags)
        # SYN-ACK = SYN (0x02) + ACK (0x10) = 0x12
        if flags & 0x12 != 0x12:
            return
        if isinstance(matcher, (set, frozenset)):     # legacy call shape
            if sport in matcher:
                open_ports[ip_src].add(sport)
            return
        if matcher.matches(ip_src, sport, int(tcp.dport), int(tcp.ack)):
            open_ports[_norm_ip(ip_src)].add(sport)
    except Exception:
        pass


def syn_scan_one(target: str, ports: list[int], **kwargs) -> list[int]:
    """Convenience wrapper for a single host."""
    result = syn_scan([target], ports, **kwargs)
    return result.get(target, [])
