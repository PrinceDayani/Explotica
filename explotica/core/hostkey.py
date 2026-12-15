"""Stable sort key for host addresses.

Every front-end used to sort hosts with `int(o) for o in ip.split(".")`,
which raises ValueError on IPv6 literals and on unresolved hostnames that
`-Pn` lets through — crashing the render *after* the scan finished. Use this
one key everywhere instead.
"""

from __future__ import annotations

import ipaddress


def ip_sort_key(value: str) -> tuple:
    """Order IPv4 numerically, then IPv6 numerically, then names A→Z.

    Never raises: anything that isn't an IP address sorts as a name.
    """
    text = (value or "").strip()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return (1, 0, 0, text.lower())
    return (0, addr.version, int(addr), "")


def host_sort_key(host) -> tuple:
    """Sort key for objects/dicts that carry an `ip` field."""
    ip = host.get("ip", "") if isinstance(host, dict) else getattr(host, "ip", "")
    return ip_sort_key(ip)
