"""Async I/O primitives — uvloop-accelerated when available.

Phase 57 rewrite. Brought into consistency with Phase 56's sync scanner:

  - async_probe_port: now returns a state-aware Port (open/closed/filtered/
    unknown with state_reason), not Optional[int]. Mirrors ports.probe_tcp.
  - async_grab_banner: uses the SAME content-based cascade as banners.py.
    No more HTTP_PORTS_AIO / HTTPS_PORTS_AIO / QUIET_PORTS_AIO port-keyed
    dispatch — that was the same bug we fixed in the sync path.
  - All HTTP/TLS port hints come from port_classifier (the SINGLE source
    of truth) instead of being redefined per module.

Why async over threads for I/O-bound scanning:
  - Threads: ~256-1000 max before context-switch dominates. GIL-bound.
  - Asyncio: single event loop, 10k+ concurrent connections easily.
  - Add uvloop (Cython asyncio impl) and dispatch overhead drops further.

Usage:
    asyncio.run(async_scan_ports("192.168.1.1", [22, 80, 443]))

Or via the run_scan_async() entrypoint in scanner.py.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from typing import Optional

from ..fingerprint.banners import (_identify_protocol, _clean_text,
                                   looks_like_tls_rejection)
from ..core.constants import USER_AGENT
from ..core.models import Port
from ..core.port_classifier import is_tls
from .ports import (_async_probe_one, _errno_to_state,  # noqa: F401 — re-export
                    current_shutdown_token, filter_ports_by_state,
                    report_interrupted, report_unmeasured)

log = logging.getLogger(__name__)


# ── uvloop install (no-op if not present) ─────────────────────────────────
def install_uvloop() -> bool:
    """Try to install uvloop as the asyncio event loop policy.

    Returns True if uvloop became the loop policy, False otherwise.
    uvloop is a Cython reimplementation of asyncio — typically 2-4x faster
    on real network workloads. Available on Linux/macOS, not Windows.
    """
    try:
        import uvloop  # type: ignore
        uvloop.install()
        log.info("uvloop installed as event loop policy")
        return True
    except ImportError:
        log.debug("uvloop not available — using stdlib asyncio")
        return False


# ── Port probing — state-aware ────────────────────────────────────────────
async def async_probe_port(ip: str, port: int,
                            timeout: float = 0.4) -> Port:
    """Single async TCP-connect probe. ALWAYS returns a Port.

    Delegates to ports._async_probe_one — ONE implementation of the
    state classification (Windows fast-RST socket option, errno/winerror
    mapping, resource-exhaustion retry, process-wide socket budget).
    """
    return await _async_probe_one(ip, port, timeout)


async def async_scan_ports(ip: str, ports: list[int],
                            timeout: float = 0.4,
                            concurrency: int = 2000,
                            include_closed: bool = True,
                            include_filtered: bool = True,
                            *, sem: Optional[asyncio.Semaphore] = None,
                            token=None,
                            ) -> list[Port]:
    """Probe many ports on one host concurrently — returns full Port objects.

    Phase 57: state-aware (matches sync ports.scan_ports). Ports that could
    not be measured because the local machine ran out of sockets are kept
    as state "unknown" and reported via a notice — never dropped. `sem`
    lets async_scan_many share one in-flight cap across all hosts.
    """
    if not ports:
        return []
    if token is None:
        token = current_shutdown_token()
    sem = sem or asyncio.Semaphore(max(1, concurrency))

    async def probe_one(p: int) -> Optional[Port]:
        async with sem:
            if token is not None and token.is_set():
                return None              # shutdown: don't start new probes
            return await _async_probe_one(ip, p, timeout, token)

    results = [r for r in await asyncio.gather(*(probe_one(p) for p in ports))
               if r is not None]
    if token is not None and token.is_set():
        report_interrupted(ip, len(results), len(ports))
    report_unmeasured(ip, results)
    out = filter_ports_by_state(results, include_closed=include_closed,
                                include_filtered=include_filtered,
                                include_unknown=False)
    return sorted(out, key=lambda p: p.number)


# ── Banner grabbing — content-based, NOT port-keyed ──────────────────────
async def _async_passive_read(ip: str, port: int,
                                timeout: float = 1.0) -> Optional[bytes]:
    """Connect and read whatever the server volunteers (SSH/FTP/SMTP/etc.).
    Returns RAW BYTES — caller does the protocol classification."""
    try:
        fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return None
    try:
        data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        data = b""
    finally:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
        except Exception:
            pass
    return data or None


async def _async_http_probe(ip: str, port: int, *, tls: bool,
                              timeout: float = 1.5) -> Optional[bytes]:
    """Async HTTP GET probe — returns raw response bytes."""
    _ok, data = await _async_http_probe_detail(ip, port, tls=tls,
                                               timeout=timeout)
    return data


async def _async_http_probe_detail(ip: str, port: int, *, tls: bool,
                                   timeout: float = 1.5
                                   ) -> tuple[bool, Optional[bytes]]:
    """(connected/handshake_ok, response_bytes). For tls=True, the first
    element tells "speaks TLS but sent nothing" apart from "no TLS"."""
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = None
    try:
        fut = asyncio.open_connection(ip, port, ssl=ctx,
                                       server_hostname=ip if ctx else None)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
    except (asyncio.TimeoutError, OSError, ssl.SSLError, ValueError):
        return (False, None)
    try:
        req = (f"GET / HTTP/1.0\r\nHost: {ip}\r\n"
               f"User-Agent: {USER_AGENT}\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n").encode()
        writer.write(req)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        data = b""
    finally:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
        except Exception:
            pass
    return (True, data or None)


async def async_grab_banner_full(ip: str, port: int,
                                   timeout: float = 1.0
                                   ) -> tuple[Optional[str], Optional[str],
                                                Optional[str], Optional[str],
                                                list[str]]:
    """Async version of banners.grab_banner_full.

    Returns (banner_text, service_from_content, product, version,
              probes_attempted).
    Same cascade as the sync version — passive read → classify → if no
    response, run HTTP/TLS/HTTPS/CRLF cascade based on port HINTS (not gates).
    """
    probes: list[str] = []

    # Step 1: passive read (chatty services: SSH/FTP/SMTP/POP3/IMAP/Redis/...)
    probes.append("passive-read")
    data = await _async_passive_read(ip, port, timeout=min(timeout, 0.8))
    if data:
        svc, prod, ver = _identify_protocol(data)
        return (_clean_text(data), svc, prod, ver, probes)

    # Step 2: cascade by port hint (just for ORDERING) — same logic as the
    # sync banners.grab_banner_full: a plaintext probe that hits a TLS
    # listener falls through to HTTPS, and HTTP-over-TLS is service "https".
    if is_tls(port):
        cascade = ["https-get", "http-get", "crlf-kick"]
    else:
        cascade = ["http-get", "https-get", "crlf-kick"]

    tls_rejected = False
    for probe_name in cascade:
        probes.append(probe_name)
        if probe_name == "http-get":
            data = await _async_http_probe(ip, port, tls=False, timeout=timeout)
            if looks_like_tls_rejection(data):
                tls_rejected = True
                continue
        elif probe_name == "https-get":
            ok, data = await _async_http_probe_detail(ip, port, tls=True,
                                                      timeout=timeout)
            if ok and data:
                svc, prod, ver = _identify_protocol(data)
                if svc == "http":
                    svc = "https"
                return (_clean_text(data), svc or "tls", prod, ver, probes)
            if ok:
                return ("TLS handshake succeeded (no application data)",
                        "tls", None, None, probes)
            continue
        elif probe_name == "crlf-kick":
            # Reuse passive_read with a tiny send — async event loop makes
            # this minimal extra work.
            try:
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                writer.write(b"\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024),
                                                 timeout=timeout)
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                except Exception:
                    pass
            except (asyncio.TimeoutError, OSError):
                data = None
        else:
            data = None
        if data:
            svc, prod, ver = _identify_protocol(data)
            return (_clean_text(data), svc, prod, ver, probes)

    if tls_rejected:
        return ("TLS listener (rejected plaintext; handshake failed)",
                "tls", None, None, probes)
    return (None, None, None, None, probes)


async def async_grab_banner(ip: str, port: int,
                              timeout: float = 1.0) -> Optional[str]:
    """Back-compat single-string banner grab."""
    banner, _, _, _, _ = await async_grab_banner_full(ip, port, timeout=timeout)
    return banner


async def async_grab_all_banners(ip: str, ports: list[int],
                                   timeout: float = 1.0,
                                   concurrency: int = 64
                                   ) -> dict[int, str]:
    """Grab banners for many ports on one host concurrently."""
    full = await async_grab_all_banners_full(ip, ports, timeout=timeout,
                                             concurrency=concurrency)
    return {p: r[0] for p, r in full.items() if r[0]}


async def async_grab_all_banners_full(ip: str, ports: list[int],
                                      timeout: float = 1.0,
                                      concurrency: int = 64
                                      ) -> dict[int, tuple]:
    """Like async_grab_all_banners but keeps (banner, service, product,
    version, probes) per port so content evidence isn't lost."""
    if not ports:
        return {}
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(p: int) -> tuple[int, tuple]:
        async with sem:
            try:
                return (p, await async_grab_banner_full(ip, p, timeout))
            except Exception as e:  # noqa: BLE001 — one port must not kill the host
                log.debug("async banner %s:%d failed: %s", ip, p, e)
                return (p, (None, None, None, None, []))

    results = await asyncio.gather(*(one(p) for p in ports))
    return dict(results)


# ── Full-host async pipeline (port scan + banner grab) ────────────────────
async def async_scan_host(ip: str, ports: list[int], *,
                            port_timeout: float = 0.4,
                            banner_timeout: float = 1.0,
                            port_concurrency: int = 2000,
                            banner_concurrency: int = 64,
                            grab_banners: bool = True,
                            port_sem: Optional[asyncio.Semaphore] = None,
                            token=None,
                            ) -> tuple[list[Port], dict[int, str]]:
    """Run port scan and banner grab for one host async.

    Phase 57: returns full Port objects (not just numbers) so closed/filtered
    info is preserved end-to-end. Banner evidence (service / product /
    version / probes) is also stamped on the returned open Port objects;
    the dict keeps the legacy {port: banner_text} shape.
    """
    if token is None:
        token = current_shutdown_token()
    probed = await async_scan_ports(
        ip, ports, timeout=port_timeout, concurrency=port_concurrency,
        sem=port_sem, token=token,
    )
    banners: dict[int, str] = {}
    if grab_banners and probed and not (token is not None and token.is_set()):
        open_ports = {p.number: p for p in probed if p.state == "open"}
        if open_ports:
            full = await async_grab_all_banners_full(
                ip, list(open_ports), timeout=banner_timeout,
                concurrency=banner_concurrency
            )
            for num, (text, svc, prod, ver, probes) in full.items():
                port = open_ports[num]
                if probes:
                    port.probes_attempted = list(probes)
                if text:
                    banners[num] = text
                    port.banner = text
                if svc:
                    port.service = svc
                    port.iana_guess = False
                if prod and not port.product_name:
                    port.product_name = prod
                if ver and not port.product_version:
                    port.product_version = ver
    return (probed, banners)


# ── Multi-host async pipeline ─────────────────────────────────────────────
async def async_scan_many(hosts: list[str], ports: list[int], *,
                            port_timeout: float = 0.4,
                            banner_timeout: float = 1.0,
                            host_concurrency: int = 32,
                            port_concurrency: int = 2000,
                            grab_banners: bool = True,
                            token=None,
                            ) -> dict[str, tuple[list[Port], dict[int, str]]]:
    """Scan many hosts in parallel using one shared event loop.

    Stops early on a shutdown request: hosts not yet started are returned
    with no ports, hosts in progress return the ports probed so far.

    With uvloop installed and host_concurrency=32, this does a /24 of
    27 live hosts × 65535 ports + banners in ~25-40 seconds on a fast LAN.
    """
    host_sem = asyncio.Semaphore(max(1, host_concurrency))
    # ONE in-flight cap shared by every host: host_concurrency x
    # port_concurrency (64 x 2000) would otherwise ask for 128k sockets.
    # ports.CONNECT_CAP (process-wide budget) bounds it further.
    from .ports import CONNECT_CAP
    port_sem = asyncio.Semaphore(
        max(1, min(port_concurrency * max(1, host_concurrency), CONNECT_CAP)))

    if token is None:
        token = current_shutdown_token()
    skipped: list[str] = []

    async def one(ip: str) -> tuple[str, tuple[list[Port], dict[int, str]]]:
        async with host_sem:
            if token is not None and token.is_set():
                skipped.append(ip)
                return (ip, ([], {}))
            res = await async_scan_host(
                ip, ports, port_timeout=port_timeout,
                banner_timeout=banner_timeout,
                port_concurrency=port_concurrency,
                grab_banners=grab_banners,
                port_sem=port_sem, token=token,
            )
        return (ip, res)

    results = await asyncio.gather(*(one(h) for h in hosts))
    if skipped:
        try:
            from ..core.notices import add_notice
            add_notice("port-scan",
                       "async scan interrupted by a shutdown request; some "
                       "hosts were not port-scanned at all",
                       "warning", target=f"{len(skipped)} host(s)")
        except Exception:  # noqa: BLE001
            pass
    return dict(results)


# ── Sync wrapper — call from non-async code ──────────────────────────────
def run_async_scan(hosts: list[str], ports: list[int],
                    use_uvloop: bool = True, **kwargs
                    ) -> dict[str, tuple[list[Port], dict[int, str]]]:
    """Run async_scan_many from sync code. Returns the same dict.

    Installs uvloop if available + requested.
    """
    if use_uvloop:
        install_uvloop()
    # Fetch the CURRENT scan's shutdown token now (it is replaced per scan).
    kwargs.setdefault("token", current_shutdown_token())
    return asyncio.run(async_scan_many(hosts, ports, **kwargs))
