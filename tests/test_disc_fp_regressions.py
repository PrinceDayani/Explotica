"""Regression tests for discovery + fingerprint fixes (audit D1-D5, D12,
D13, D16, D21, D24, D25, H3, cancellation). Loopback / crafted bytes only."""

from __future__ import annotations

import socket
import struct

import pytest

from explotica.core import notices
from explotica.safety_kit import shutdown


# ── D1: TTL → OS family ─────────────────────────────────────────────────
@pytest.mark.parametrize("ttl,family", [
    (52, "Linux/BSD/macOS"), (64, "Linux/BSD/macOS"),
    (117, "Windows"), (128, "Windows"),
    (250, "network device (Cisco/router/printer)"),
])
def test_ttl_maps_to_nearest_initial_ttl(ttl, family):
    from explotica.fingerprint.os_fingerprint import guess_os_from_ttl
    assert guess_os_from_ttl(ttl)["os_family"] == family


# ── D2: a closed port is CLOSED at the default timeout (Windows fix) ────
def _free_closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_closed_loopback_port_is_closed_not_filtered():
    from explotica.discovery.ports import probe_tcp
    p = probe_tcp("127.0.0.1", _free_closed_port(), timeout=0.4)
    assert p.state == "closed", p.state_reason


def test_open_loopback_port_is_open():
    from explotica.discovery.ports import probe_tcp
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        assert probe_tcp("127.0.0.1", srv.getsockname()[1], timeout=0.4).state == "open"
    finally:
        srv.close()


# ── D3: errno classification + resource exhaustion ──────────────────────
def test_errno_none_is_never_open():
    from explotica.discovery.ports import _errno_to_state
    assert _errno_to_state(None)[0] == "unknown"
    assert _errno_to_state(0)[0] == "open"


def test_resource_exhaustion_is_retried_then_classified(monkeypatch):
    from explotica.discovery import ports
    seq = iter([("unknown", f"{ports.RESOURCE_REASON_PREFIX}: EMFILE"),
                ("closed", "RST received")])
    monkeypatch.setattr(ports, "_probe_tcp_once", lambda *a: next(seq))
    monkeypatch.setattr(ports.time, "sleep", lambda s: None)
    assert ports.probe_tcp("192.0.2.1", 80).state == "closed"


def test_unmeasured_ports_are_kept_and_noticed(monkeypatch):
    from explotica.discovery import ports
    notices.reset()
    monkeypatch.setattr(ports, "_probe_tcp_once",
                        lambda *a: ("unknown", f"{ports.RESOURCE_REASON_PREFIX}: ENOBUFS"))
    monkeypatch.setattr(ports.time, "sleep", lambda s: None)
    ports.scan_ports("192.0.2.1", ports=[1, 2, 3])
    assert any(n["source"] == "port-scan" and n["level"] == "error"
               for n in notices.drain())


# ── cancellation: an in-flight port sweep stops on shutdown ─────────────
def test_port_sweep_stops_when_shutdown_requested(monkeypatch):
    from explotica.discovery import ports
    shutdown.reset()
    notices.reset()
    calls = []

    def fake(ip, port, timeout):
        calls.append(port)
        if len(calls) == 5:
            shutdown.get_token().request("test")
        return ("closed", "RST received")
    monkeypatch.setattr(ports, "_probe_tcp_once", fake)
    try:
        out = ports.scan_ports("192.0.2.1", ports=list(range(1, 150)), workers=2)
    finally:
        shutdown.reset()
    assert len(calls) < 30, f"{len(calls)} probes ran after shutdown"
    assert len(out) == len(calls)
    assert any("interrupted" in n["message"] for n in notices.drain())


# ── D4/D5: MySQL vs MariaDB ─────────────────────────────────────────────
def test_mariadb_handshake_yields_real_version():
    from explotica.fingerprint.banners import _identify_protocol
    hs = b"J\x00\x00\x00\x0a5.5.5-10.6.12-MariaDB\x00" + b"\x00" * 30
    svc, product, version = _identify_protocol(hs)
    assert (svc, version) == ("mysql", "10.6.12") and "mariadb" in product.lower()


@pytest.mark.parametrize("banner,expected", [
    ("unmask: MySQL/MariaDB v5.5.5-10.6.12-MariaDB-log", ("mariadb", "mariadb", "10.6.12")),
    ("5.5.5-10.11.2-MariaDB", ("mariadb", "mariadb", "10.11.2")),
    ("MySQL 8.0.33", ("oracle", "mysql", "8.0.33")),
])
def test_banner_product_mapping(banner, expected):
    from explotica.vulns.vulnscan import parse_banner
    assert parse_banner(banner) == expected


# ── D12: SNMP GetRequest BER lengths are self-consistent ────────────────
def _ber_walk(buf: bytes) -> None:
    """Assert every constructed TLV's length equals its content length."""
    i = 0
    while i < len(buf):
        tag = buf[i]
        ln = buf[i + 1]
        hdr = 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(buf[i + 2:i + 2 + n], "big")
            hdr = 2 + n
        content = buf[i + hdr:i + hdr + ln]
        assert len(content) == ln, f"tag 0x{tag:02x}: declared {ln}, have {len(content)}"
        if tag & 0x20:                       # constructed → recurse
            _ber_walk(content)
        i += hdr + ln
    assert i == len(buf)


def test_snmp_get_request_lengths_match():
    from explotica.discovery.udp_payloads import _snmp_get_sysdescr
    _ber_walk(_snmp_get_sysdescr())


# ── D13: IPMI auth-capability bits per the IPMI 2.0 spec ────────────────
def _ipmi_reply(caps: int, auth: int = 0x04) -> bytes:
    msg = bytes([0x81, 0x1C, 0x63, 0x20, 0x00, 0x38, 0x00, 0x01, auth, caps,
                 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    return (bytes([0x06, 0x00, 0xFF, 0x07]) + b"\x00" + b"\x00" * 8
            + bytes([len(msg)]) + msg)


def test_ipmi_hardened_bmc_is_not_anonymous():
    from explotica.discovery.udp_parsers import parse_ipmi
    r = parse_ipmi(_ipmi_reply(caps=0x20 | 0x10 | 0x04))   # KG set, per-msg off
    assert not r["anonymous_login"] and not r["null_usernames"]
    assert r["kg_nondefault"] and r["severity"] != "high"


def test_ipmi_anonymous_login_is_high():
    from explotica.discovery.udp_parsers import parse_ipmi
    r = parse_ipmi(_ipmi_reply(caps=0x01))
    assert r["anonymous_login"] and r["severity"] == "high"


# ── D10: the standard 19-byte X.224 Connection Confirm is accepted ──────
def test_rdp_19_byte_connection_confirm_parses():
    from explotica.fingerprint.service_probes_v2 import parse_x224_connection_confirm
    cc = (b"\x03\x00\x00\x13" + b"\x0e\xd0\x00\x00\x12\x34\x00"
          + b"\x02\x00\x08\x00" + struct.pack("<I", 1))
    assert len(cc) == 19
    r = parse_x224_connection_confirm(cc)
    assert r and r["neg_type"] == "response" and r["selected_protocol"] == 1


# ── D24: MongoDB wire messages have correct length fields ───────────────
def test_mongo_messages_have_consistent_lengths():
    from explotica.fingerprint import mongo_wire as mw
    doc = mw.bson_encode({"hello": 1, "$db": "admin"})
    assert struct.unpack("<i", doc[:4])[0] == len(doc)
    for msg in (mw.build_op_msg({"hello": 1, "$db": "admin"}),
                mw.build_op_query({"isMaster": 1})):
        assert struct.unpack("<i", msg[:4])[0] == len(msg)
    decoded, end = mw.bson_decode(doc)
    assert decoded["hello"] == 1 and end == len(doc)


# ── D16: closed ports are not evidence ──────────────────────────────────
def test_os_profile_ignores_closed_ports():
    from explotica.fingerprint.os_fp_db import fingerprint
    host = {"ip": "x", "ports": [{"number": 22, "state": "open"}] + [
        {"number": n, "state": "closed"} for n in (53, 88, 389, 445, 636, 3268)]}
    assert "Domain Controller" not in str(fingerprint(host).get("best_guess"))


# ── D21: huge IPv6 ranges are refused, not materialized ─────────────────
def test_ipv6_slash64_is_refused():
    from explotica.discovery.discovery import expand_targets
    with pytest.raises(ValueError):
        expand_targets("2001:db8::/64")


# ── D25: OUI table has no conflicting duplicates ────────────────────────
def test_oui_382c4a_is_asustek():
    from explotica.fingerprint.oui import lookup
    assert lookup("38:2c:4a:00:00:01") == "ASUSTek"
