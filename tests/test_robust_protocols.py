"""Robustness tests for the native protocol parsers and the LDAP client.

Everything that decodes bytes received from a remote server (MySQL handshake /
result sets, TDS PRELOGIN / token streams, SNMP PDUs, Kerberos ASN.1, LDAP
BER, NTLM CHALLENGE) must fail safely: return None / an "unparseable" marker
or raise the module's own typed error — never IndexError, struct.error,
MemoryError, or a ValueError from formatting a multi-kilobyte integer. Reads
from the network are size-capped and deadline-bounded, sockets are closed on
every path, and truncated results surface as notices.

All network traffic is to loopback fakes started by the tests themselves.
"""

from __future__ import annotations

import os
import random
import socket
import struct
import threading
import time

import pytest

from explotica.ad import ldap_client as L
from explotica.core import notices
from explotica.protocols import kerberos_advanced as KA
from explotica.protocols import mssql_protocol as MS
from explotica.protocols import mysql_protocol as MY
from explotica.protocols import snmp_native as SN

FUZZ_CASES = 1500          # per target; ~22 targets


@pytest.fixture
def clean_notices():
    notices.reset()
    yield
    notices.reset()


# ══════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════
class FakeSock:
    """In-memory socket. recv() refuses absurd buffer sizes the way a real
    allocation would fail, so an unbounded recv(n) shows up as a test error."""

    def __init__(self, data: bytes = b""):
        self.data = data
        self.pos = 0
        self.recv_sizes: list[int] = []
        self.sent = b""

    def settimeout(self, _t):
        pass

    def recv(self, n):
        self.recv_sizes.append(n)
        if n > 16 * 1024 * 1024:
            raise MemoryError(f"recv({n}) would allocate an attacker-sized buffer")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        return chunk

    def sendall(self, b):
        self.sent += b

    def close(self):
        pass


def _mutate(rng: random.Random, seed: bytes) -> bytes:
    b = bytearray(seed)
    choice = rng.randrange(6)
    if choice == 0 and b:                       # truncate
        return bytes(b[:rng.randrange(len(b))])
    if choice == 1 and b:                       # bit flips
        for _ in range(rng.randrange(1, 6)):
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
        return bytes(b)
    if choice == 2 and b:                       # clobber length-ish bytes
        for _ in range(rng.randrange(1, 4)):
            b[rng.randrange(len(b))] = rng.choice(
                [0x00, 0x7f, 0x80, 0x81, 0x82, 0x84, 0x88, 0xfb, 0xfc, 0xfd,
                 0xfe, 0xff])
        return bytes(b)
    if choice == 3:                             # pure noise
        return bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
    if choice == 4 and b:                       # splice a huge long-form length
        i = rng.randrange(len(b))
        return bytes(b[:i]) + b"\x84\xff\xff\xff\xff" + bytes(b[i:])
    if b:                                       # duplicate a chunk
        i = rng.randrange(len(b))
        j = rng.randrange(i, len(b) + 1)
        return bytes(b[:j]) + bytes(b[i:j]) * rng.randrange(1, 4) + bytes(b[j:])
    return b"\x00"


def _mysql_pkt(body: bytes, seq: int = 0) -> bytes:
    return struct.pack("<I", len(body))[:3] + bytes([seq]) + body


def _mysql_handshake(plugin: bytes = b"mysql_native_password") -> bytes:
    return (b"\x0a" + b"8.0.33\x00" + struct.pack("<I", 7) + b"A" * 8 + b"\x00"
            + struct.pack("<H", 0xffff) + b"\x21" + struct.pack("<H", 2)
            + struct.pack("<H", 0xdfff) + b"\x15" + b"\x00" * 10 + b"B" * 12
            + b"\x00" + plugin + b"\x00")


def _mysql_coldef(name: bytes) -> bytes:
    return (b"".join(bytes([len(x)]) + x
                     for x in [b"def", b"", b"", b"", name, b""])
            + b"\x0c" + b"\x00" * 12)


def _mysql_resultset(value: bytes, first_seq: int = 1) -> bytes:
    s = first_seq
    return (_mysql_pkt(b"\x01", s) + _mysql_pkt(_mysql_coldef(b"c"), s + 1)
            + _mysql_pkt(bytes([len(value)]) + value, s + 2)
            + _mysql_pkt(b"\xfe\x00\x00\x02\x00", s + 3))


def _tlv(tag: int, v: bytes) -> bytes:
    return SN.encode_tlv(tag, v)


def _ctx(n: int, v: bytes) -> bytes:
    return _tlv(0xa0 | n, v)


def _asrep(etype_int: bytes = b"\x17", cipher: bytes = b"Z" * 40) -> bytes:
    enc = _tlv(0x30, _ctx(0, _tlv(0x02, etype_int)) + _ctx(1, _tlv(0x02, b"\x02"))
               + _ctx(2, _tlv(0x04, cipher)))
    body = _tlv(0x30, _ctx(0, _tlv(0x02, b"\x05")) + _ctx(1, _tlv(0x02, b"\x0b"))
                + _ctx(3, _tlv(0x1b, b"CORP")) + _ctx(6, enc))
    return _tlv(0x6b, body)


def _krb_error(code_int: bytes = b"\x19") -> bytes:
    body = _tlv(0x30, _ctx(0, _tlv(0x02, b"\x05")) + _ctx(6, _tlv(0x02, code_int))
                + _ctx(7, _tlv(0x1b, b"CORP")) + _ctx(9, _tlv(0x1b, b"CORP"))
                + _ctx(12, _tlv(0x1b, b"text")))
    return _tlv(0x7e, body)


def _snmp_response(varbinds: list[tuple[str, bytes]], req_id: int = 1) -> bytes:
    vbs = b"".join(SN.encode_sequence(SN.encode_oid(o), v) for o, v in varbinds)
    pdu = SN.encode_tlv(SN.PDU_RESPONSE, SN.encode_integer(req_id)
                        + SN.encode_integer(0) + SN.encode_integer(0)
                        + SN.encode_sequence(vbs))
    return SN.encode_sequence(SN.encode_integer(1),
                              SN.encode_octet_string(b"public"), pdu)


def _tds_prelogin_response() -> bytes:
    # 3 option entries (5 bytes each) + terminator = data starts at offset 16
    return (struct.pack(">BHH", 0, 16, 6) + struct.pack(">BHH", 1, 22, 1)
            + struct.pack(">BHH", 2, 23, 1) + b"\xff"
            + b"\x10\x00\x07\xd0\x00\x00" + b"\x02" + b"\x00")


def _tds_tokens() -> bytes:
    msg = "Login failed".encode("utf-16-le")
    err = (struct.pack("<IBBH", 18456, 1, 14, len(msg) // 2) + msg
           + b"\x00\x00" + struct.pack("<I", 1))
    prog = "Microsoft SQL Server".encode("utf-16-le")
    la = (b"\x01" + struct.pack(">I", 0x74000004) + bytes([len(prog) // 2])
          + prog + b"\x10\x00\x07\xd0")
    return (b"\xe3" + struct.pack("<H", 3) + b"\x01\x00\x00"
            + b"\xaa" + struct.pack("<H", len(err)) + err
            + b"\xad" + struct.pack("<H", len(la)) + la + b"\xfd" + b"\x00" * 12)


def _ldap_entry() -> bytes:
    sid = b"\x01\x05" + b"\x00" * 6 + b"\x01\x00\x00\x00" * 5
    attrs = L.ber_tlv(0x30,
                      L.ber_tlv(0x30, L.enc_octet("cn") + L.ber_tlv(
                          0x31, L.enc_octet("x") + L.enc_octet("y")))
                      + L.ber_tlv(0x30, L.enc_octet("objectSid") + L.ber_tlv(
                          0x31, L.enc_octet(sid))))
    return L.enc_octet("CN=x,DC=corp") + attrs


def _ldap_msg(op_tag: int, op_value: bytes, controls: bytes = b"",
              msgid: int = 1) -> bytes:
    return L.ber_tlv(0x30, L.enc_int(msgid) + L.ber_tlv(op_tag, op_value)
                     + controls)


def _ldap_done() -> bytes:
    return L.enc_enum(0) + L.enc_octet("") + L.enc_octet("")


def _ldap_cookie_controls(cookie: bytes = b"cookie") -> bytes:
    ctrl_val = L.ber_tlv(0x30, L.enc_int(0) + L.enc_octet(cookie))
    return L.ber_tlv(0xA0, L.ber_tlv(0x30, L.enc_octet(L.PAGED_CONTROL_OID)
                                     + L.enc_bool(False)
                                     + L.enc_octet(ctrl_val)))


def _ntlm_challenge() -> bytes:
    ti = b"\x02\x00\x08\x00" + "CORP".encode("utf-16-le") + b"\x00" * 4
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", 8, 8, 56)
            + struct.pack("<I", 0) + b"C" * 8 + b"\x00" * 8
            + struct.pack("<HHI", len(ti), len(ti), 64) + b"\x00" * 8
            + b"CORP\x00\x00\x00\x00" + ti)


def _ldap_recv_many(data: bytes):
    c = L.LdapClient("127.0.0.1")
    c.sock = FakeSock(data)
    return [c._recv_message() for _ in range(3)]


# ══════════════════════════════════════════════════════════════════════════
# 1. Seeded fuzzing of every remote-data parser
# ══════════════════════════════════════════════════════════════════════════
_LDAP_TYPED = (L.LdapError,)    # BerError is an LdapError

FUZZ_TARGETS = {
    # name: (callable, seeds, typed exceptions that are a documented failure)
    "mysql.parse_handshake": (MY.parse_handshake,
                              [_mysql_handshake(), b"\xff\x15\x04Denied"], ()),
    "mysql.parse_err_packet": (MY.parse_err_packet,
                               [b"\xff\x15\x04#28000Access denied"], ()),
    "mysql.parse_ok_packet": (MY.parse_ok_packet,
                              [b"\x00\x01\x02\x02\x00\x00\x00"], ()),
    "mysql.parse_column_def": (MY.parse_column_def, [_mysql_coldef(b"v")], ()),
    "mysql.read_query_result": (lambda d: MY.read_query_result(FakeSock(d)),
                                [_mysql_resultset(b"8.0.33")], ()),
    "mysql._read_packet": (lambda d: MY._read_packet(FakeSock(d)),
                           [_mysql_pkt(b"abc")], ()),
    "mssql.parse_prelogin_response": (MS.parse_prelogin_response,
                                      [_tds_prelogin_response()], ()),
    "mssql.parse_token_stream": (MS.parse_token_stream, [_tds_tokens()], ()),
    "mssql._read_tds_packet": (lambda d: MS._read_tds_packet(FakeSock(d)),
                               [b"\x04\x01\x00\x0c\x00\x00\x00\x00abcd"], ()),
    "snmp._parse_response": (SN._parse_response,
                             [_snmp_response([("1.3.6.1.2.1.1.1.0",
                                               SN.encode_octet_string(b"Linux"))])],
                             ()),
    "snmp.decode_oid": (SN.decode_oid, [b"\x2b\x06\x01\x02\x01"], ()),
    "krb.extract_asrep_encrypted_part": (KA.extract_asrep_encrypted_part,
                                         [_asrep()], ()),
    "krb.parse_krb_error": (KA.parse_krb_error, [_krb_error()], ()),
    "krb.children": (lambda d: [repr(c) for c in
                                (KA.decode_asn1(d) or KA.ASN1Element(0x30, b""))
                                .children()], [_asrep()], ()),
    "ldap.decode_tlv": (L.decode_tlv, [L.enc_int(300)], _LDAP_TYPED),
    "ldap._parse_entry": (L.LdapClient._parse_entry, [_ldap_entry()],
                          _LDAP_TYPED),
    "ldap._parse_ldap_result": (
        lambda d: L.LdapClient._parse_ldap_result(d, want_sasl=True),
        [_ldap_done() + L.ber_tlv(0x87, _ntlm_challenge())], _LDAP_TYPED),
    "ldap._extract_page_cookie": (L.LdapClient._extract_page_cookie,
                                  [_ldap_cookie_controls()], _LDAP_TYPED),
    "ldap.parse_challenge": (L.parse_challenge, [_ntlm_challenge()],
                             _LDAP_TYPED),
    "ldap._recv_message": (_ldap_recv_many,
                           [(_ldap_msg(0x64, _ldap_entry())
                             + _ldap_msg(0x65, _ldap_done(),
                                         _ldap_cookie_controls())) * 2],
                           _LDAP_TYPED),
    "ldap.decode_sid": (L.decode_sid,
                        [b"\x01\x05" + b"\x00" * 6 + b"\x01\x00\x00\x00" * 5], ()),
    "ldap.decode_filetime": (L.decode_filetime,
                             [struct.pack("<Q", 132000000000000000)], ()),
}


@pytest.mark.parametrize("name", sorted(FUZZ_TARGETS))
def test_parser_survives_fuzzing(name):
    fn, seeds, typed = FUZZ_TARGETS[name]
    rng = random.Random(f"explotica-robust-{name}")
    for i in range(FUZZ_CASES):
        data = (_mutate(rng, rng.choice(seeds)) if i % 4
                else bytes(rng.randrange(256) for _ in range(rng.randrange(200))))
        t0 = time.perf_counter()
        try:
            repr(fn(data))       # formatting the result must not blow up either
        except typed:
            pass
        except Exception as e:  # noqa: BLE001
            pytest.fail(f"{name} raised {type(e).__name__}: {e!s:.120} "
                        f"on input {data[:60].hex()}")
        assert time.perf_counter() - t0 < 1.0, f"{name} took >1s on {data[:60].hex()}"


@pytest.mark.parametrize("value", [None, "", "abc", "9" * 5000, str(2**63 - 2),
                                   "-99999999999999999999", [], b"\xff",
                                   float("nan"), float("inf"), 10**30])
def test_attribute_decoders_never_raise(value):
    assert L.decode_filetime(value) is None or L.decode_filetime(value).year
    assert "flags" in L.decode_uac(value)


# ══════════════════════════════════════════════════════════════════════════
# 2. Crafted regressions (each was an uncaught exception before the fix)
# ══════════════════════════════════════════════════════════════════════════
def test_mysql_truncated_handshake_and_err_packets():
    hs = _mysql_handshake()
    for cut in range(len(hs)):
        out = MY.parse_handshake(hs[:cut])
        assert out is None or isinstance(out, dict)
    assert MY.parse_handshake(b"\xff\x15") == {"error": True, "error_code": 0,
                                               "message": ""}
    err = MY.parse_err_packet(b"\xff\x15")
    assert err["error"] is True and err["category"] == "unparseable"
    # truncated length-encoded ints degrade to "no more data"
    assert MY._read_lenenc_int(b"\xfe\x01\x02", 0) == (0, 3)
    assert MY._read_lenenc_int(b"\xfc\x01\x02", 0) == (0x0201, 3)


def test_mysql_huge_column_count_is_unparseable_not_a_spin():
    # lenenc 0xfe + 8 bytes => 2**64-1 columns announced
    data = _mysql_pkt(b"\xfe" + b"\xff" * 8, 1)
    t0 = time.perf_counter()
    assert MY.read_query_result(FakeSock(data)) is None
    assert time.perf_counter() - t0 < 1.0


def test_mysql_packet_size_cap_refuses_before_reading_body():
    sock = FakeSock(b"\xff\xff\xff\x00" + b"A" * 100)   # 16 MiB-1 continuation
    assert MY._read_packet(sock, max_bytes=1000) is None
    assert sum(sock.recv_sizes) <= 4          # only the header was read


def test_mysql_result_rows_cap(monkeypatch):
    monkeypatch.setattr(MY, "MAX_ROWS", 5)
    rows = b"".join(_mysql_pkt(b"\x01x", 3 + i) for i in range(20))
    data = (_mysql_pkt(b"\x01", 1) + _mysql_pkt(_mysql_coldef(b"c"), 2) + rows
            + _mysql_pkt(b"\xfe\x00\x00\x02\x00", 23))
    assert MY.read_query_result(FakeSock(data)) is None


def test_snmp_oversized_integers_and_oids_are_bounded():
    long_oid = _tlv(SN.TAG_OID, b"\x2b" + b"\xff" * 60000 + b"\x01")
    vb = SN.encode_sequence(long_oid, SN.encode_null())
    pdu = SN.encode_tlv(SN.PDU_RESPONSE, SN.encode_integer(1) + SN.encode_integer(0)
                        + SN.encode_integer(0) + SN.encode_sequence(vb))
    msg = SN.encode_sequence(SN.encode_integer(1), SN.encode_octet_string(b"p"), pdu)
    t0 = time.perf_counter()
    assert SN._parse_response(msg) is None
    assert time.perf_counter() - t0 < 0.5
    assert SN.decode_oid(b"\x2b" + b"\xff" * 11 + b"\x01") == ""

    big = _snmp_response([("1.3.6.1.2.1.1.3.0",
                           _tlv(SN.TAG_COUNTER64, b"\xff" * 3000)),
                          ("1.3.6.1.2.1.1.4.0",
                           _tlv(SN.TAG_INTEGER, b"\x7f" + b"\xff" * 3000))])
    parsed = SN._parse_response(big)
    assert parsed is not None
    repr(parsed)                                   # used to raise ValueError
    assert all(isinstance(v, bytes) for _, v in parsed["varbinds"])
    # A legit 64-bit counter still decodes as an int
    ok = SN._parse_response(_snmp_response(
        [("1.3.6.1.2.1.1.3.0", _tlv(SN.TAG_COUNTER64, b"\x00" + b"\xff" * 8))]))
    assert ok["varbinds"][0][1] == 2**64 - 1


def test_kerberos_oversized_integers_are_rejected():
    huge = b"\x7f" + b"\xff" * 2000
    assert KA.extract_asrep_encrypted_part(_asrep(etype_int=huge)) is None
    err = KA.parse_krb_error(_krb_error(code_int=huge))
    repr(err)                                      # used to raise ValueError
    assert "error_code" not in err
    # normal values still parse
    assert KA.extract_asrep_encrypted_part(_asrep()) == (23, b"Z" * 40)
    assert KA.parse_krb_error(_krb_error())["error_code"] == 25


def test_ldap_ber_truncation_raises_typed_error():
    for bad in (b"", b"\x04", b"\x04\x05abc", b"\x04\x85\x00\x00\x00\x00\x01x",
                b"\x30\x80\x00\x00", b"\x04\x82\x01"):
        with pytest.raises(L.BerError):
            L.decode_tlv(bad)
    assert issubclass(L.BerError, L.LdapError)
    with pytest.raises(L.LdapError):
        L.parse_challenge(b"NTLMSSP\x00\x02\x00\x00\x00")
    with pytest.raises(L.LdapError):
        L.LdapClient._parse_entry(b"\x04\x05CN=x")


def test_ldap_declared_length_is_capped_before_allocation():
    c = L.LdapClient("127.0.0.1")
    c.sock = FakeSock(b"\x30\x84\xff\xff\xff\xff" + b"\x00" * 64)
    with pytest.raises(L.LdapError, match="refusing"):
        c._recv_message()
    assert max(c.sock.recv_sizes) <= 4             # never recv'd the body
    c.sock = FakeSock(b"\x30\x89" + b"\x01" * 9)
    with pytest.raises(L.BerError):
        c._recv_message()


def test_ldap_runaway_search_stream_is_bounded(monkeypatch):
    monkeypatch.setattr(L, "MAX_SEARCH_MESSAGES", 50)
    c = L.LdapClient("127.0.0.1")
    c.sock = FakeSock(_ldap_msg(0x64, _ldap_entry()) * 200)   # never "Done"
    with pytest.raises(L.LdapError, match="exceeded"):
        c.search("DC=corp", "(objectClass=*)")


def test_ldap_search_still_works_end_to_end():
    c = L.LdapClient("127.0.0.1")
    c.sock = FakeSock(_ldap_msg(0x64, _ldap_entry()) + _ldap_msg(0x65, _ldap_done()))
    rows = c.search("DC=corp", "(objectClass=*)", ["cn"])
    assert rows[0]["dn"] == "CN=x,DC=corp"
    assert rows[0]["attributes"]["cn"] == ["x", "y"]


def test_ldap_page_cookie_without_control_value():
    ctrl = L.ber_tlv(0xA0, L.ber_tlv(0x30, L.enc_octet(L.PAGED_CONTROL_OID)))
    assert L.LdapClient._extract_page_cookie(ctrl) == b""


def test_ldap_page_cookie_rfc2696_encoding():
    """controlValue is an OCTET STRING wrapping SEQ{size, cookie} (RFC 2696).
    The old parser never unwrapped the SEQUENCE and hit IndexError on every
    real server response, including the final page's empty cookie."""
    assert L.LdapClient._extract_page_cookie(_ldap_cookie_controls(b"k")) == b"k"
    assert L.LdapClient._extract_page_cookie(_ldap_cookie_controls(b"")) == b""
    # no criticality BOOLEAN, as AD actually sends it
    ctrl_val = L.ber_tlv(0x30, L.enc_int(0) + L.enc_octet(b"\x01\x02"))
    no_crit = L.ber_tlv(0xA0, L.ber_tlv(0x30, L.enc_octet(L.PAGED_CONTROL_OID)
                                        + L.enc_octet(ctrl_val)))
    assert L.LdapClient._extract_page_cookie(no_crit) == b"\x01\x02"


def test_ldap_paged_search_follows_cookies_to_the_end():
    c = L.LdapClient("127.0.0.1")
    c.sock = FakeSock(
        _ldap_msg(0x64, _ldap_entry(), msgid=1)
        + _ldap_msg(0x65, _ldap_done(), _ldap_cookie_controls(b"p2"), msgid=1)
        + _ldap_msg(0x64, _ldap_entry(), msgid=2)
        + _ldap_msg(0x65, _ldap_done(), _ldap_cookie_controls(b""), msgid=2))
    rows = c.paged_search("DC=corp", "(objectClass=*)", ["cn"], page_size=1)
    assert len(rows) == 2
    assert b"p2" in c.sock.sent                     # 2nd request echoed cookie


def test_ldap_repeated_paging_cookie_stops_with_notice(clean_notices):
    c = L.LdapClient("dc.example.test")
    calls = []

    def fake_once(*a, **kw):
        calls.append(kw["cookie"])
        return [{"dn": f"CN={len(calls)}", "attributes": {}}], b"same-cookie"

    c._search_once = fake_once
    out = c.paged_search("DC=corp", "(objectClass=*)")
    assert len(calls) == 2 and len(out) == 2
    n = notices.peek()
    assert n and n[0]["source"] == "ldap" and "incomplete" in n[0]["message"]
    assert n[0]["targets"] == ["dc.example.test"]


# ══════════════════════════════════════════════════════════════════════════
# 3. Loopback fake servers: deadlines, cleanup, notices
# ══════════════════════════════════════════════════════════════════════════
class _TCPFake:
    """One-shot TCP server on 127.0.0.1 running `handler(conn)` in a thread.
    Records whether the client closed its end (saw EOF)."""

    def __init__(self, handler):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.srv.settimeout(5)
        self.port = self.srv.getsockname()[1]
        self.client_closed = threading.Event()
        self.stop = threading.Event()
        self._handler = handler
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        conn.settimeout(5)
        try:
            self._handler(self, conn)
        except OSError:
            pass
        finally:
            conn.close()

    def wait_eof(self, conn, limit=5.0):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            try:
                if not conn.recv(65536):
                    self.client_closed.set()
                    return
            except socket.timeout:
                continue
            except OSError:
                self.client_closed.set()
                return

    def close(self):
        self.stop.set()
        self.srv.close()
        self.t.join(timeout=5)


def _recv_mysql_pkt(conn) -> bytes:
    hdr = b""
    while len(hdr) < 4:
        c = conn.recv(4 - len(hdr))
        if not c:
            return b""
        hdr += c
    n = hdr[0] | hdr[1] << 8 | hdr[2] << 16
    body = b""
    while len(body) < n:
        c = conn.recv(n - len(body))
        if not c:
            return b""
        body += c
    return body


def test_mysql_deep_fingerprint_short_rows_and_socket_closed():
    """Server answers every query with ONE column; deep_fingerprint indexes
    up to row[4]. Must not IndexError, and must close its socket."""
    def handler(fake, conn):
        conn.sendall(_mysql_pkt(_mysql_handshake(), 0))
        _recv_mysql_pkt(conn)                                  # login
        conn.sendall(_mysql_pkt(b"\x00\x00\x00\x02\x00\x00\x00", 2))
        while True:
            body = _recv_mysql_pkt(conn)
            if not body:
                fake.client_closed.set()
                return
            if body[0] == 0x03:
                conn.sendall(_mysql_resultset(b"8.0.33"))
            elif body[0] == 0x01:                              # COM_QUIT
                fake.wait_eof(conn)
                return

    fake = _TCPFake(handler)
    try:
        out = MY.deep_fingerprint("127.0.0.1", fake.port, timeout=2,
                                  username="u", password="p")
        assert out["auth_used"] is True
        assert out["version_authoritative"] == "8.0.33"
        assert out["server_hostname"] is None and out["compile_os"] is None
        assert out["have_ssl"] is None
        assert out["grants"] == ["8.0.33"]
        assert fake.client_closed.wait(3)
    finally:
        fake.close()


def _drip(fake, conn, prefix: bytes):
    conn.sendall(prefix)
    while not fake.stop.is_set():
        try:
            conn.sendall(b"\x01")
        except OSError:
            fake.client_closed.set()
            return
        time.sleep(0.05)


def test_mysql_drip_feed_hits_deadline():
    fake = _TCPFake(lambda f, c: _drip(f, c, b"\x4a\x00\x00\x00\x0a"))
    try:
        t0 = time.monotonic()
        assert MY.deep_fingerprint("127.0.0.1", fake.port, timeout=0.3) is None
        assert time.monotonic() - t0 < 3.0           # 4 x 0.3s deadline + slack
        assert fake.client_closed.wait(3)            # and the socket was closed
    finally:
        fake.close()


def test_mssql_drip_feed_hits_deadline_and_closes():
    def handler(fake, conn):
        conn.recv(4096)                              # PRELOGIN
        _drip(fake, conn, b"\x04\x01\x10\x00")       # announces 4 KiB, drips

    fake = _TCPFake(handler)
    try:
        conn = MS.MSSQLConnection("127.0.0.1", fake.port, timeout=0.3)
        t0 = time.monotonic()
        assert conn.connect() is False
        assert time.monotonic() - t0 < 3.0
        assert conn.sock is None                     # closed on failure path
        assert "PRELOGIN" in conn.last_error["message"]
        assert fake.client_closed.wait(3)
    finally:
        fake.close()


def test_mssql_deep_fingerprint_closes_socket():
    def handler(fake, conn):
        conn.recv(4096)
        body = _tds_prelogin_response()
        conn.sendall(struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(body), 0, 0, 0)
                     + body)
        fake.wait_eof(conn)

    fake = _TCPFake(handler)
    try:
        out = MS.deep_fingerprint("127.0.0.1", fake.port, timeout=2)
        assert out["version"] == "16.0.2000"
        assert out["encryption"] == "not_supported"
        assert fake.client_closed.wait(3)
    finally:
        fake.close()


def test_ldap_drip_feed_hits_message_deadline():
    def handler(fake, conn):
        _drip(fake, conn, b"\x30\x84\x00\x00\x10\x00")   # 4 KiB message

    fake = _TCPFake(handler)
    try:
        c = L.LdapClient("127.0.0.1", fake.port, timeout=1.0)
        c.connect()
        c._message_deadline = lambda: time.monotonic() + 0.4
        t0 = time.monotonic()
        with pytest.raises(L.LdapError, match="timed out"):
            c._recv_message()
        assert time.monotonic() - t0 < 2.0
        c.close()
        assert c.sock is None
    finally:
        fake.close()


def test_ldap_tls_failure_does_not_leak_socket():
    def handler(fake, conn):
        conn.recv(4096)                                    # ClientHello
        conn.sendall(b"this is not TLS\r\n" * 4)
        fake.wait_eof(conn)

    fake = _TCPFake(handler)
    try:
        c = L.LdapClient("127.0.0.1", fake.port, use_ssl=True, timeout=2)
        with pytest.raises((OSError, ValueError)):
            c.connect()
        assert c.sock is None
        assert fake.client_closed.wait(3)
    finally:
        fake.close()


class _UDPAgent:
    """Fake SNMP agent on 127.0.0.1. `reply(n)` builds the n-th response."""

    def __init__(self, reply, delay: float = 0.0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.n = 0
        self._reply, self._delay = reply, delay
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                _, addr = self.sock.recvfrom(65535)
            except (socket.timeout, OSError):
                continue
            self.n += 1
            if self._delay:
                time.sleep(self._delay)
            try:
                self.sock.sendto(self._reply(self.n), addr)
            except OSError:
                pass

    def close(self):
        self.stop.set()
        self.t.join(timeout=5)
        self.sock.close()


@pytest.mark.parametrize("walker", ["walk", "bulk_walk"])
def test_snmp_non_increasing_oid_stops_walk_with_notice(clean_notices, walker):
    root = "1.3.6.1.2.1.1"
    agent = _UDPAgent(lambda n: _snmp_response(
        [(root + ".1.0", SN.encode_octet_string(b"same"))], req_id=n))
    try:
        got = list(getattr(SN, walker)("127.0.0.1", root, port=agent.port,
                                       timeout=1, retries=0, max_oids=100))
        assert got == [(root + ".1.0", "same")]
        assert agent.n <= 3                          # did not loop 100 times
        n = notices.peek()
        assert n and n[0]["source"] == "snmp" and "non-increasing" in n[0]["message"]
    finally:
        agent.close()


def test_snmp_walk_wall_clock_deadline(clean_notices):
    root = "1.3.6.1.2.1.1"
    agent = _UDPAgent(lambda n: _snmp_response(
        [(f"{root}.{n}.0", SN.encode_integer(n))], req_id=n), delay=0.01)
    try:
        t0 = time.monotonic()
        got = list(SN.walk("127.0.0.1", root, port=agent.port, timeout=1,
                           retries=0, max_oids=10**6, max_seconds=0.3))
        assert time.monotonic() - t0 < 2.0
        assert 0 < len(got) < 10**6
        msgs = [x["message"] for x in notices.peek()]
        assert any("exceeded" in m and "incomplete" in m for m in msgs)
    finally:
        agent.close()


def test_kerberos_trust_lookup_is_time_bounded(monkeypatch):
    def slow(_name):
        time.sleep(2)
        return "10.0.0.1"
    monkeypatch.setattr(socket, "gethostbyname", slow)
    t0 = time.monotonic()
    assert KA.discover_trusts("a.example.test", timeout=0.2) == []
    assert time.monotonic() - t0 < 1.5


def test_kerberos_trust_lookup_failure_is_a_notice(clean_notices, monkeypatch):
    def boom(_name):
        raise OSError("resolver exploded")
    monkeypatch.setattr(socket, "gethostbyname", boom)
    assert KA.discover_trusts("a.example.test", timeout=0.5) == []
    n = notices.peek()
    assert n and n[0]["source"] == "kerberos" and n[0]["level"] == "warning"


def test_no_module_mutates_global_tls_default():
    import ssl
    before = ssl._create_default_https_context
    for mod in (MY, MS, SN, KA, L):
        src = open(mod.__file__, encoding="utf-8").read()
        assert "_create_default_https_context =" not in src
    assert ssl._create_default_https_context is before
    assert os.path.basename(MS.__file__) == "mssql_protocol.py"
