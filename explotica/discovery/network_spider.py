"""Network spider — recursive subnet discovery.

The web crawler follows hyperlinks. The network spider follows ROUTES.

Algorithm:
  1. Scan the seed subnet (e.g. 192.168.1.0/24)
  2. For each discovered router/gateway:
       a. SNMP-walk ipCidrRouteTable (public/private community)
       b. Pull traceroute hops if available
       c. Extract next-hop subnets
  3. For each newly-discovered subnet that's reachable from us:
       Queue it for scanning
  4. Recurse with depth limit (default 2 hops away)
  5. Build a topology graph: subnets ─ routers ─ subnets

Returns a discovered topology dict that can be fed back into run_scan for
each subnet, or rendered as a graph in the dashboard.
"""

from __future__ import annotations

import ipaddress
import logging
import subprocess
from typing import Optional

log = logging.getLogger(__name__)


# ── SNMP route table extraction ──────────────────────────────────────────
def snmp_walk_routes(host: str, community: str = "public",
                      timeout: float = 4.0) -> list[dict]:
    """Walk SNMP ipRouteTable for routing entries.

    Returns list of {dest, mask, next_hop, type, metric} dicts.

    Phase 61: now uses native snmp_native.bulk_walk for true multi-PDU
    GetBulkRequest walks. The previous single-GetNext approach never
    finished a real route table. Falls back to snmpwalk binary, then
    to a sysDescr probe.
    """
    from ..protocols.snmp_native import bulk_walk

    routes_raw: dict[str, dict] = {}
    try:
        for oid, value in bulk_walk(host, "1.3.6.1.2.1.4.21",
                                       community=community,
                                       timeout=timeout, max_oids=4096):
            # OID format: .1.3.6.1.2.1.4.21.1.<col>.<a>.<b>.<c>.<d>
            parts = oid.split(".")
            if len(parts) < 14:
                continue
            try:
                column = int(parts[-5])
                dest_ip = ".".join(parts[-4:])
            except (ValueError, IndexError):
                continue
            entry = routes_raw.setdefault(dest_ip, {"dest": dest_ip})
            if column == 1:        # ipRouteDest
                entry["dest"] = str(value)
            elif column == 11:     # ipRouteMask
                entry["mask"] = str(value)
            elif column == 7:      # ipRouteNextHop
                entry["next_hop"] = str(value)
            elif column == 3:      # ipRouteMetric1
                entry["metric"] = value
            elif column == 8:      # ipRouteType
                entry["type"] = value
    except Exception as e:
        log.debug("snmp bulk_walk %s failed: %s; trying binary fallback",
                  host, e)
        routes = _snmpwalk_via_shell(host, community, timeout)
        if routes:
            return routes

    if routes_raw:
        return [r for r in routes_raw.values() if r.get("dest")]

    # Sanity probe so caller knows whether SNMP itself is reachable
    from .udp_probes import probe_snmp
    r = probe_snmp(host, community=community, timeout=timeout)
    if r:
        return [{"note": "SNMP responsive but no routes returned",
                  "sysDescr": r.get("sysDescr", "")[:120],
                  "community": community}]
    return []


def _snmpwalk_via_shell(host: str, community: str,
                          timeout: float = 6.0) -> list[dict]:
    """Use the `snmpwalk` binary (net-snmp) if installed."""
    import shutil
    if not shutil.which("snmpwalk"):
        return []
    try:
        out = subprocess.run(
            ["snmpwalk", "-v2c", "-c", community, "-t", "2", "-r", "1",
             host, "1.3.6.1.2.1.4.21"],  # ipRouteTable
            capture_output=True, text=True, timeout=timeout
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    if out.returncode != 0:
        return []
    routes_raw: dict[str, dict] = {}
    for line in out.stdout.splitlines():
        # Example: IP-MIB::ipRouteDest.10.0.0.0 = IpAddress: 10.0.0.0
        parts = line.split("=")
        if len(parts) != 2:
            continue
        key = parts[0].strip()
        val = parts[1].strip()
        # Extract destination IP from the OID suffix
        if ".ipRouteDest." in key or "ipRouteDest" in key:
            if val.startswith("IpAddress:"):
                dest = val.split(":", 1)[1].strip()
                routes_raw.setdefault(dest, {})["dest"] = dest
        elif ".ipRouteMask." in key:
            ip_in_key = key.rsplit("ipRouteMask.", 1)[-1].strip()
            if val.startswith("IpAddress:"):
                routes_raw.setdefault(ip_in_key, {})["mask"] = val.split(":", 1)[1].strip()
        elif ".ipRouteNextHop." in key:
            ip_in_key = key.rsplit("ipRouteNextHop.", 1)[-1].strip()
            if val.startswith("IpAddress:"):
                routes_raw.setdefault(ip_in_key, {})["next_hop"] = val.split(":", 1)[1].strip()
    return [r for r in routes_raw.values() if r.get("dest")]


# ── Traceroute-based hop discovery ───────────────────────────────────────
def traceroute_discover(seed_ip: str, max_hops: int = 12,
                         timeout: float = 1.5) -> list[str]:
    """Run traceroute to discover intermediate router IPs."""
    from .netfabric import traceroute_to
    try:
        hops = traceroute_to(seed_ip, max_hops=max_hops, timeout=timeout)
        return [h["ip"] for h in (hops or []) if h.get("ip")]
    except Exception as e:
        log.debug("traceroute spider failed: %s", e)
        return []


# ── Subnet inference ─────────────────────────────────────────────────────
def _ip_to_implied_subnet(ip: str, prefix: int = 24) -> str:
    """Guess a /24 (or other prefix) containing this IP."""
    try:
        addr = ipaddress.IPv4Address(ip)
        # Mask to the /prefix
        network = ipaddress.IPv4Network(f"{addr}/{prefix}", strict=False)
        return str(network)
    except (ValueError, ipaddress.AddressValueError):
        return ""


def _reachable(ip: str, timeout: float = 1.5) -> bool:
    """Check if a host is reachable via single ICMP echo (using scapy)."""
    try:
        from .discovery import quick_ttl
        return quick_ttl(ip, timeout=timeout) is not None
    except Exception:
        return False


# ── Scope (B1) ───────────────────────────────────────────────────────────
def _spider_scope(seed_target: str, scope):
    """Pick the authorization boundary for this spider run.

    Order: an explicit `scope` argument (Scope or target string) → the
    process-wide active scope (set by the CLI from --target) → the seed
    target itself. Fails CLOSED: if nothing usable exists, no subnet is
    authorized. Returns (Scope | None, source_label).
    """
    from ..safety_kit.safety import Scope, get_active_scope
    if isinstance(scope, Scope):
        return scope, "explicit"
    if isinstance(scope, str) and scope.strip():
        try:
            return Scope.from_target(scope), "explicit"
        except ValueError as e:
            log.error("spider: invalid scope %r: %s", scope, e)
            return None, "invalid"
    active = get_active_scope()
    if active is not None and not active.is_empty():
        return active, "active"
    try:
        return Scope.from_target(seed_target), "seed"
    except ValueError:
        return None, "none"


def _as_network(cidr: str):
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def _network_in_scope(net, scope) -> bool:
    """True only if EVERY address of `net` is inside the scope (a sweep
    touches all of them). Non-strict scopes warn but allow."""
    if scope is None:
        return False
    if scope.is_empty():
        return True
    if any(net.version == n.version and net.subnet_of(n)
           for n in scope.networks):
        return True
    if not getattr(scope, "strict", True):
        log.warning("spider: %s outside scope but allowed (non-strict)", net)
        return True
    return False


def _host_in_scope(ip: str, scope) -> bool:
    if scope is None:
        return False
    return scope.permits(ip)


def _skip(cidr: str, why: str, skipped: list[str]) -> None:
    if cidr not in skipped:
        skipped.append(cidr)
    log.info("spider: skipping %s (%s)", cidr, why)
    try:
        from ..core.notices import add_notice
        add_notice("network-spider",
                   "discovered subnet(s) NOT swept because they are outside "
                   "the authorized scope — add them to --target/scope to "
                   "include them", "info", target=cidr)
    except Exception:  # noqa: BLE001
        pass


# ── Spider orchestrator ──────────────────────────────────────────────────
def spider(seed_target: str, *,
            max_depth: int = 2,
            communities: Optional[list[str]] = None,
            timeout: float = 4.0,
            progress=None,
            scope=None,
            stop_event=None) -> dict:
    """Recursively discover networks reachable from the seed target.

    Every subnet is checked against the authorized scope BEFORE it is
    swept or pinged, and every router before it is SNMP-walked (see
    _spider_scope for where the scope comes from — with no declared scope
    only the seed itself is authorized). Out-of-scope subnets learned from
    routing tables are reported (edges + "skipped_out_of_scope") but never
    touched.

    Returns a topology dict:
      {
        "subnets": [list of CIDR strings swept],
        "routers": [list of router IPs discovered],
        "edges": [(router_ip, subnet_cidr) pairs],
        "depth_reached": int,
        "skipped_out_of_scope": [CIDRs not swept],
        "scope_source": "explicit" | "active" | "seed" | ...,
        "stopped": True when cancelled (results are partial),
      }

    Cancellation: `stop_event` (a threading.Event) or the process shutdown
    token stops the crawl between subnets / routers / SNMP attempts.
    """
    communities = communities or ["public", "private", "community"]
    auth_scope, scope_source = _spider_scope(seed_target, scope)
    discovered_subnets: set[str] = set()
    discovered_routers: set[str] = set()
    skipped: list[str] = []
    edges: list[tuple[str, str]] = []
    queue: list[tuple[str, int]] = [(seed_target, 0)]
    visited: set[str] = set()
    max_depth_reached = 0
    from ..safety_kit.shutdown import get_token
    token = get_token()

    def stopping() -> bool:
        return bool((stop_event is not None and stop_event.is_set())
                    or token.is_set())

    stopped = False
    while queue:
        if stopping():
            stopped = True
            break
        current, depth = queue.pop(0)
        if current in visited or depth > max_depth:
            continue
        visited.add(current)

        net_obj = _as_network(current)
        allowed = (_network_in_scope(net_obj, auth_scope) if net_obj is not None
                   else _host_in_scope(current, auth_scope))
        if not allowed:
            _skip(current, f"outside scope ({scope_source})", skipped)
            continue

        max_depth_reached = max(max_depth_reached, depth)
        discovered_subnets.add(current)

        if progress:
            progress(f"spider: scanning {current} (depth {depth})")

        # Quick scan to find live hosts in this subnet
        from .discovery import arp_scan, expand_targets, icmp_sweep
        try:
            live_hosts = arp_scan(current, timeout=2.0)
        except Exception:
            live_hosts = []
        if not live_hosts:
            try:
                ips = expand_targets(current)
                if len(ips) > 256:
                    try:
                        from ..core.notices import add_notice
                        add_notice("network-spider",
                                   "ICMP sweep limited to the first 256 "
                                   "addresses of large subnets", "info",
                                   target=current)
                    except Exception:  # noqa: BLE001
                        pass
                live_hosts = icmp_sweep(ips[:256], timeout=1.0)
            except Exception as e:
                log.warning("spider: sweep of %s failed: %s", current, e)
                live_hosts = []

        if not live_hosts:
            continue

        # Identify likely routers: gateways from this subnet (usually .1 or .254)
        try:
            net = ipaddress.IPv4Network(current, strict=False)
            gateway_candidates = [str(net.network_address + 1),
                                   str(net.broadcast_address - 1)]
        except (ValueError, ipaddress.AddressValueError):
            gateway_candidates = []

        for h in live_hosts:
            if h.ip in gateway_candidates and _host_in_scope(h.ip, auth_scope):
                discovered_routers.add(h.ip)

        # For each router, SNMP-walk for routes
        for router_ip in list(discovered_routers):
            if stopping():
                stopped = True
                break
            if depth >= max_depth:
                continue
            if not _host_in_scope(router_ip, auth_scope):
                continue
            for community in communities:
                if stopping():
                    stopped = True
                    break
                if progress:
                    progress(f"spider: SNMP walk {router_ip} ({community})")
                routes = snmp_walk_routes(router_ip, community=community,
                                            timeout=timeout)
                if not routes:
                    continue
                for r in routes:
                    dest = r.get("dest", "")
                    mask = r.get("mask", "")
                    if not dest:
                        continue
                    # Skip obviously non-useful routes
                    if dest in ("0.0.0.0", "127.0.0.0", "255.255.255.255"):
                        continue
                    if dest.startswith("224.") or dest.startswith("169.254."):
                        continue
                    try:
                        if mask:
                            net = ipaddress.IPv4Network(f"{dest}/{mask}",
                                                          strict=False)
                        else:
                            # Imply /24 if mask missing
                            net = ipaddress.IPv4Network(f"{dest}/24",
                                                          strict=False)
                    except (ValueError, ipaddress.AddressValueError):
                        continue
                    if net.is_loopback or net.is_multicast:
                        continue
                    cidr = str(net)
                    if cidr in discovered_subnets:
                        continue
                    edges.append((router_ip, cidr))
                    # Scope BEFORE any packet goes to the new subnet (the
                    # reachability ping included).
                    if not _network_in_scope(net, auth_scope):
                        _skip(cidr, f"outside scope ({scope_source})", skipped)
                        continue
                    if not _reachable_subnet(net):
                        log.debug("spider: %s not reachable, skipping", cidr)
                        continue
                    log.info("spider: discovered new subnet %s via %s",
                             cidr, router_ip)
                    queue.append((cidr, depth + 1))
                break  # found a working community, stop trying others

    if stopped:
        try:
            from ..core.notices import add_notice
            add_notice("network-spider", "spider stopped on request; the "
                       "topology is partial", "warning", target=seed_target)
        except Exception:  # noqa: BLE001
            pass
    return {
        "seed": seed_target,
        "stopped": stopped,
        "subnets": sorted(discovered_subnets),
        "routers": sorted(discovered_routers),
        "edges": [{"router": r, "subnet": s} for r, s in edges],
        "depth_reached": max_depth_reached,
        "subnet_count": len(discovered_subnets),
        "router_count": len(discovered_routers),
        "skipped_out_of_scope": sorted(skipped),
        "scope_source": scope_source,
    }


def _reachable_subnet(network: ipaddress.IPv4Network) -> bool:
    """Test if any host in the subnet responds to a quick ping."""
    # Probe gateway position first
    candidates = []
    try:
        candidates.append(str(network.network_address + 1))
        candidates.append(str(network.broadcast_address - 1))
    except Exception:
        pass
    for ip in candidates:
        if _reachable(ip, timeout=1.0):
            return True
    return False
