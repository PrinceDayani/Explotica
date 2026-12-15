"""Robustness tests for the credentialed modules.

db_fingerprint / snmp_inventory / creds_scan / winrm_scan all decode data a
(possibly hostile) remote host controls. These tests feed seeded random,
truncated and length-inconsistent replies through the real parsing paths
(fake sockets / channels / sessions — no network except loopback fakes),
check every call finishes quickly without raising, and check that a
requested check which fails is reported as a notice instead of looking like
"nothing found".
"""

from __future__ import annotations

import json
import random
import re
import socket
import struct
import sys
import threading
import time
import types
from types import SimpleNamespace

import pytest

from explotica.core import notices
from explotica.credentialed import creds_scan as C
from explotica.credentialed import db_fingerprint as D
from explotica.credentialed import snmp_inventory as S
from explotica.credentialed import winrm_scan as W
from explotica.credentialed.credential_vault import CredentialSet, VaultProfile
from explotica.safety_kit import safety

SEED = 0x5EC_2026
SLOW = 1.0          # any single parse taking longer than this is a bug


@pytest.fixture(autouse=True)
def _clean_notices():
    notices.reset()
    yield
    notices.reset()


def _notes(level=None, source=None):
    return [n for n in notices.peek()
            if (level is None or n["level"] == level)
            and (source is None or n["source"] == source)]


def _timed(fn, *a, **kw):
    t0 = time.perf_counter()
    out = fn(*a, **kw)
    dt = time.perf_counter() - t0
    assert dt < SLOW, f"{getattr(fn, '__name__', fn)} took {dt:.2f}s"
    return out


# ── Fuzz-input generator ─────────────────────────────────────────────────
def _mutate(rng: random.Random, seed: bytes) -> bytes:
    """One random, truncated or length-inconsistent variant of `seed`."""
    k = rng.randrange(7)
    if k == 0 or not seed:
        return rng.randbytes(rng.randrange(0, 700))
    if k == 1:                                   # truncation
        return seed[:rng.randrange(0, len(seed) + 1)]
    if k == 2:                                   # byte flips
        b = bytearray(seed)
        for _ in range(rng.randrange(1, 8)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        return bytes(b)
    if k == 3:                                   # corrupt length/offset fields
        b = bytearray(seed)
        for _ in range(rng.randrange(1, 4)):
            i = rng.randrange(min(len(b), 24))
            b[i] = rng.choice((0x00, 0xFF, 0x7F, 0x80, rng.randrange(256)))
        return bytes(b)
    if k == 4:                                   # garbage tail
        return seed + rng.randbytes(rng.randrange(1, 400))
    if k == 5:                                   # splice two cuts
        i, j = sorted(rng.randrange(len(seed) + 1) for _ in range(2))
        return seed[:i] + seed[j:]
    return seed * rng.randrange(1, 6)            # repeated


class FakeSock:
    """Stands in for socket.create_connection()'s result."""

    instances: list = []

    def __init__(self, payload: bytes):
        self._buf = payload
        self.sent = b""
        self.closed = False
        FakeSock.instances.append(self)

    def settimeout(self, t):
        pass

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


@pytest.fixture
def fake_conn(monkeypatch):
    """Route socket.create_connection to FakeSock(payload_box[0])."""
    box = [b""]
    FakeSock.instances = []
    monkeypatch.setattr(socket, "create_connection",
                        lambda addr, timeout=None, **kw: FakeSock(box[0]))
    return box


@pytest.fixture
def no_deep(monkeypatch):
    """Make the protocols/* deep fingerprinters decline so the db_fingerprint
    fallback parsers (the code under test here) always run."""
    for name in ("mysql_protocol", "mssql_protocol"):
        mod = types.ModuleType("explotica.protocols." + name)
        mod.deep_fingerprint = lambda *a, **kw: None
        monkeypatch.setitem(sys.modules, "explotica.protocols." + name, mod)


# ══ db_fingerprint ═══════════════════════════════════════════════════════
MYSQL_GREETING = (b"\x4a\x00\x00\x00\x0a" + b"8.0.36-0ubuntu0.22.04.1\x00"
                  + struct.pack("<I", 42) + b"abcdefgh\x00" + b"\xff\xf7"
                  + b"\x21\x02\x00\xff\xc1\x15" + b"\x00" * 10
                  + b"ijklmnopqrst\x00mysql_native_password\x00")


def _mssql_prelogin(major=15, minor=0, build=2000) -> bytes:
    opts = bytes([0x00, 0x00, 0x06, 0x00, 0x06, 0xFF])
    data = bytes([major, minor, build >> 8, build & 0xFF, 0, 0])
    body = opts + data
    return struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(body), 0, 0, 0) + body


TNS_REPLY = (b"\x00\x41\x00\x00\x04\x00\x00\x00\x22\x00\x00\x35"
             b"(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=0)"
             b"(VERSION=19.0.0.0.0))TNS")
MONGO_REPLY = (b"\x00" * 36 + b"\x02version\x00\x07\x00\x00\x006.0.12\x00"
               b"\x02gitVersion\x00\x05\x00\x00\x00abcd\x00")
REDIS_INFO = (b"$200\r\n# Server\r\nredis_version:7.2.4\r\nredis_mode:"
              b"standalone\r\nos:Linux 6.1 x86_64\r\nrole:master\r\n\r\n")
MEMCACHED = b"VERSION 1.6.21\r\n"


def test_db_fallback_parsers_on_valid_replies(fake_conn, no_deep):
    fake_conn[0] = MYSQL_GREETING
    r = D.fingerprint_mysql("127.0.0.1")
    assert r["product"] == "mysql" and r["version"] == "8.0.36"
    fake_conn[0] = _mssql_prelogin()
    r = D.fingerprint_mssql("127.0.0.1")
    assert r["version"] == "15.0.2000"
    assert r["product_friendly"] == "SQL Server 2019"
    fake_conn[0] = TNS_REPLY
    assert D.fingerprint_oracle("127.0.0.1")["version"] == "19.0.0.0.0"
    fake_conn[0] = REDIS_INFO
    r = D.fingerprint_redis("127.0.0.1")
    assert r["version"] == "7.2.4" and r["role"] == "master"
    fake_conn[0] = MEMCACHED
    assert D.fingerprint_memcached("127.0.0.1")["version"] == "1.6.21"
    assert all(s.closed for s in FakeSock.instances)


def test_memcached_bare_version_reply_is_unparseable_not_a_crash(fake_conn):
    # Bug: b"VERSION\r\n".split()[1] raised IndexError.
    for reply in (b"VERSION", b"VERSION\r\n", b"VERSION   \r\n"):
        fake_conn[0] = reply
        assert D.fingerprint_memcached("127.0.0.1") is None


@pytest.mark.parametrize("fn,seed,count", [
    ("fingerprint_mysql", MYSQL_GREETING, 1500),
    ("fingerprint_mssql", _mssql_prelogin(), 1500),
    ("fingerprint_oracle", TNS_REPLY, 1000),
    ("fingerprint_mongodb", MONGO_REPLY, 1000),
    ("fingerprint_redis", REDIS_INFO, 1000),
    ("fingerprint_memcached", MEMCACHED, 1000),
    ("fingerprint_postgres", b"S", 300),
])
def test_db_socket_parsers_fuzz(fake_conn, no_deep, monkeypatch, fn, seed,
                                count):
    monkeypatch.setitem(sys.modules, "pymongo", None)   # force raw Mongo path
    rng = random.Random(SEED ^ hash(fn) & 0xFFFF)
    func = getattr(D, fn)
    for _ in range(count):
        fake_conn[0] = _mutate(rng, seed)
        r = _timed(func, "127.0.0.1")
        assert r is None or isinstance(r, dict)
    assert all(s.closed for s in FakeSock.instances)
    assert not _notes("error")


def test_mssql_prelogin_offset_parser_fuzz():
    rng = random.Random(SEED + 1)
    seed = _mssql_prelogin()
    for _ in range(3000):
        out = D._parse_prelogin_version(_mutate(rng, seed))
        assert isinstance(out, dict)
    # offset pointing past the end of the reply is skipped, not indexed
    bad = bytearray(seed)
    bad[9:11] = b"\xff\xf0"
    assert D._parse_prelogin_version(bytes(bad)) == {}


def _rand_json(rng: random.Random, depth: int = 0):
    k = rng.randrange(8 if depth < 4 else 5)
    if k == 0:
        return rng.choice([None, True, False])
    if k == 1:
        return rng.randrange(-10**6, 10**6)
    if k == 2:
        return rng.random()
    if k == 3:
        return "".join(rng.choice("ab.1-_ ") for _ in range(rng.randrange(12)))
    if k == 4:
        return rng.choice(["7.17.9", "opensearch", "Welcome", ""])
    if k == 5:
        return [_rand_json(rng, depth + 1) for _ in range(rng.randrange(4))]
    keys = ["version", "number", "distribution", "couchdb", "vendor", "name",
            "cluster_name", "uuid", "tagline", "build_hash"]
    return {rng.choice(keys): _rand_json(rng, depth + 1)
            for _ in range(rng.randrange(5))}


def test_db_http_json_parsers_fuzz(monkeypatch):
    rng = random.Random(SEED + 2)
    bodies = [b"[]", b'"x"', b"1", b"null", b'{"version": "7.1"}',
              b'{"version": {"distribution": 5, "number": 1}}',
              b'{"couchdb": "Welcome", "vendor": "acme"}',
              b"[" * 200_000, b"{" * 5000, b"\xff\xfe garbage"]
    for _ in range(2000):
        if rng.random() < 0.7:
            bodies.append(json.dumps(_rand_json(rng)).encode())
        else:
            bodies.append(_mutate(rng, b'{"version": {"number": "8.11.0"}}'))
    feed = iter(bodies)
    monkeypatch.setattr(D, "_http_get",
                        lambda req, **kw: ({}, next(feed), False))
    for _ in range(len(bodies) // 2):
        r = _timed(D.fingerprint_elasticsearch, "127.0.0.1")
        assert r is None or isinstance(r, dict)
        r = _timed(D.fingerprint_couchdb, "127.0.0.1")
        assert r is None or isinstance(r, dict)


def test_couchdb_non_dict_vendor_and_es_non_dict_root(monkeypatch):
    replies = iter([b'{"couchdb": "Welcome", "version": "3.3", "vendor": "x"}',
                    b"[1, 2]", b'{"version": "7.1"}'])
    monkeypatch.setattr(D, "_http_get",
                        lambda req, **kw: ({}, next(replies), False))
    r = D.fingerprint_couchdb("127.0.0.1")
    assert r["version"] == "3.3" and r["vendor"] is None
    assert D.fingerprint_elasticsearch("127.0.0.1") is None   # list root
    assert D.fingerprint_elasticsearch("127.0.0.1") is None   # str version


# ── loopback servers ─────────────────────────────────────────────────────
class _Loopback:
    """Tiny one-shot TCP server on 127.0.0.1 running `handler(conn)`."""

    def __init__(self, handler):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        self.t = threading.Thread(target=self._run, args=(handler,),
                                  daemon=True)
        self.t.start()

    def _run(self, handler):
        self.srv.settimeout(5)
        try:
            while not self.stop.is_set():
                conn, _ = self.srv.accept()
                with conn:
                    try:
                        handler(conn, self.stop)
                    except OSError:
                        pass
        except OSError:
            pass

    def close(self):
        self.stop.set()
        self.srv.close()
        self.t.join(2)


def test_redis_slow_drip_bounded_by_deadline():
    def drip(conn, stop):
        conn.recv(1024)
        conn.sendall(b"$9000\r\n# Server\r\nredis_version:7.0.0\r\n")
        while not stop.is_set():          # 1 byte / 50 ms, never "\r\n\r\n"
            conn.sendall(b"x")
            time.sleep(0.05)

    srv = _Loopback(drip)
    try:
        t0 = time.monotonic()
        r = D.fingerprint_redis("127.0.0.1", srv.port, timeout=0.3)
        elapsed = time.monotonic() - t0
    finally:
        srv.close()
    # Previously: up to 4096 recvs x timeout — ~200 s for this server.
    assert elapsed < 3.0
    assert r and r["version"] == "7.0.0"


def _http_server(handler_cls):
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def test_http_body_read_is_capped():
    from http.server import BaseHTTPRequestHandler

    class Big(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(3 * 1024 * 1024))
            self.end_headers()
            try:
                for _ in range(48):
                    self.wfile.write(b"[" * 65536)
            except OSError:
                pass

    httpd = _http_server(Big)
    try:
        port = httpd.server_address[1]
        import urllib.request
        req = urllib.request.Request(f"http://127.0.0.1:{port}/")
        _h, body, truncated = D._http_get(req, timeout=3, cap=4096)
        assert truncated and len(body) == 4096
        assert D.fingerprint_elasticsearch("127.0.0.1", port,
                                           timeout=3) is None
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_http_redirect_out_of_scope_is_not_followed():
    from http.server import BaseHTTPRequestHandler

    class Redir(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://evil.invalid:9200/")
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd = _http_server(Redir)
    prev = safety.get_active_scope()
    safety.set_active_scope(safety.Scope(networks=["127.0.0.1/32"]))
    try:
        r = D.fingerprint_elasticsearch("127.0.0.1", httpd.server_address[1],
                                        timeout=3)
    finally:
        safety.set_active_scope(prev)
        httpd.shutdown()
        httpd.server_close()
    assert r is None
    info = _notes("info", "db_fingerprint")
    assert info and "evil.invalid" in info[0]["message"]


# ── notices / dispatcher ─────────────────────────────────────────────────
def test_vault_cred_crash_does_not_raise_and_is_reported(monkeypatch):
    # Bug: (CredentialSet or {}).get("label") raised AttributeError inside
    # the except block, aborting the whole db_fingerprint phase.
    def boom(host, port=0, **kw):
        raise RuntimeError("parser exploded")

    monkeypatch.setitem(D._PRODUCT_FUNCTIONS, "mysql", boom)
    monkeypatch.setitem(D._PORT_DISPATCH, 3306, ("mysql", True, "MySQL"))
    prof = VaultProfile()
    cs = CredentialSet(username="u", password="p", label="lab")
    prof.add("mysql", cs)
    assert D.fingerprint_port("10.0.0.5", 3306, db_credentials=prof) is None
    assert cs.fail_count == 1
    errs = _notes("error", "db_fingerprint")
    assert errs and "RuntimeError" in errs[0]["message"]
    assert errs[0]["targets"] == ["10.0.0.5"]


def test_anonymous_fingerprint_crash_is_reported(monkeypatch):
    monkeypatch.setitem(D._PRODUCT_FUNCTIONS, "redis",
                        lambda *a, **kw: 1 / 0)
    monkeypatch.setitem(D._PORT_DISPATCH, 6379, ("redis", True, "Redis"))
    assert D.fingerprint_port("10.0.0.6", 6379) is None
    assert _notes("error", "db_fingerprint")


def test_deep_crash_falls_back_with_warning(fake_conn, monkeypatch):
    mod = types.ModuleType("explotica.protocols.mysql_protocol")

    def deep(*a, **kw):
        raise struct.error("unpack requires a buffer of 4 bytes")
    mod.deep_fingerprint = deep
    monkeypatch.setitem(sys.modules, "explotica.protocols.mysql_protocol", mod)
    fake_conn[0] = MYSQL_GREETING
    r = D.fingerprint_mysql("10.0.0.7")
    assert r and r["version"] == "8.0.36"
    assert _notes("warning", "db_fingerprint")


def test_pymongo_client_is_direct_bounded_and_closed(monkeypatch):
    seen: dict = {}

    class Client:
        def __init__(self, uri, **kw):
            seen.update(kw)
            seen["closed"] = False
            self.admin = SimpleNamespace(command=lambda c: {
                "version": "6.0.1", "openssl": "not-a-dict"})

        def list_database_names(self):
            raise RuntimeError("not authorized")

        def close(self):
            seen["closed"] = True

    fake = types.ModuleType("pymongo")
    fake.MongoClient = Client
    monkeypatch.setitem(sys.modules, "pymongo", fake)
    r = D.fingerprint_mongodb("127.0.0.1", timeout=2.0)
    assert r["version"] == "6.0.1" and r["openssl"] == ""
    assert r["auth_error"] == "not authorized"
    assert seen["directConnection"] is True          # no replica-set hopping
    assert seen["socketTimeoutMS"] == 2000 and seen["connectTimeoutMS"] == 2000
    assert seen["closed"] is True


# ══ snmp_inventory ═══════════════════════════════════════════════════════
def _rand_line(rng: random.Random) -> str:
    alphabet = 'abc.1-="\': \\x\t' + "".join(chr(rng.randrange(32, 0x2FF))
                                           for _ in range(4))
    k = rng.randrange(4)
    if k == 0:
        return "".join(rng.choice(alphabet) for _ in range(rng.randrange(80)))
    if k == 1:
        oid = ".".join(str(rng.randrange(-2, 99999))
                       for _ in range(rng.randrange(0, 14)))
        return (f".{oid} = {rng.choice(['STRING', 'INTEGER', '', 'Hex-STRING'])}"
                f": {rng.choice(['openssl-1.1.1k', '', 'x' * 300, '-1-1-1'])}")
    if k == 2:
        return "a-" + "1" * rng.randrange(1, 3000) + rng.choice("!-a.")
    return rng.choice(["=", ":", "", "= :", '. = STRING: ""', "=" * 50])


def test_snmp_line_parsers_fuzz(monkeypatch):
    rng = random.Random(SEED + 3)
    for _ in range(1500):
        lines = [_rand_line(rng) for _ in range(rng.randrange(0, 12))]
        monkeypatch.setattr(S, "_walk",
                            lambda host, oid, lines=lines, **kw: lines)
        for fn in (S.get_system_info, S.get_installed_software,
                   S.get_running_processes, S.get_interfaces):
            _timed(fn, "127.0.0.1")
        for ln in lines:
            assert len(S._parse_value(ln)) == 3


def test_snmp_hostile_software_name_is_not_quadratic(monkeypatch):
    val = "a-" + "1" * 60_000 + "!"
    monkeypatch.setattr(S, "_walk",
                        lambda h, o, **kw: [f'.1.3.6 = STRING: "{val}"'])
    out = _timed(S.get_installed_software, "127.0.0.1")
    assert out[0]["full_name"] == val and out[0]["version"] == ""
    # normal names still split
    monkeypatch.setattr(S, "_walk",
                        lambda h, o, **kw: ['.1 = STRING: "openssl-1.1.1k"'])
    assert S.get_installed_software("x")[0]["version"] == "1.1.1k"


def _fake_snmp_native(monkeypatch, bulk_walk):
    mod = types.ModuleType("explotica.protocols.snmp_native")
    mod.bulk_walk = bulk_walk
    monkeypatch.setitem(sys.modules, "explotica.protocols.snmp_native", mod)


def test_snmp_native_walk_value_types_fuzz(monkeypatch):
    rng = random.Random(SEED + 4)
    vals = [lambda: "s" * rng.randrange(50), lambda: rng.randrange(-9, 9**9),
            lambda: rng.randbytes(rng.randrange(20)), lambda: None,
            lambda: 1.5, lambda: ["x"], lambda: "<noSuchObject>"]
    for _ in range(1000):
        rows = [("1.3.6.1.2.1.1." + str(rng.randrange(9)), rng.choice(vals)())
                for _ in range(rng.randrange(6))]
        _fake_snmp_native(monkeypatch, lambda *a, rows=rows, **kw: iter(rows))
        monkeypatch.setattr(S, "snmpwalk_available", lambda: False)
        lines = _timed(S._walk, "127.0.0.1", "1.3.6.1.2.1.1")
        assert len(lines) == len(rows)
        S.get_system_info("127.0.0.1")


def test_snmp_native_crash_is_reported(monkeypatch):
    def crash(*a, **kw):
        raise IndexError("BER length past end")
        yield  # pragma: no cover

    _fake_snmp_native(monkeypatch, crash)
    monkeypatch.setattr(S, "snmpwalk_available", lambda: False)
    assert S._walk("10.0.0.9", "1.3.6.1.2.1.1") == []
    w = _notes("warning", "snmp_inventory")
    assert w and "IndexError" in w[0]["message"]


def test_snmpv3_cannot_run_is_an_error_not_silence(monkeypatch):
    monkeypatch.setattr(S, "snmpwalk_available", lambda: False)
    assert S._walk("10.0.0.9", "1.3", version="3", v3_user="u") == []
    assert S._walk("10.0.0.9", "1.3", version="3") == []
    msgs = [n["message"] for n in _notes("error", "snmp_inventory")]
    assert any("snmpwalk" in m for m in msgs)
    assert any("v3 user" in m for m in msgs)


def test_snmpwalk_timeout_oserror_and_line_cap(monkeypatch):
    import subprocess
    monkeypatch.setattr(S, "snmpwalk_available", lambda: True)

    def to(*a, **kw):
        raise subprocess.TimeoutExpired("snmpwalk", 1)
    monkeypatch.setattr(S.subprocess, "run", to)
    assert S._walk("10.0.0.9", "1.3", version="1-bad") == []
    assert _notes("warning", "snmp_inventory")

    def perm(*a, **kw):
        raise PermissionError("denied")
    monkeypatch.setattr(S.subprocess, "run", perm)
    assert S._walk("10.0.0.9", "1.3", version="1-bad") == []
    assert _notes("error", "snmp_inventory")

    big = "\n".join(f".1.3.{i} = INTEGER: {i}" for i in range(20_000))
    seen: dict = {}

    def ok(*a, **kw):
        seen.update(kw)
        return SimpleNamespace(returncode=0, stdout=big, stderr="")
    monkeypatch.setattr(S.subprocess, "run", ok)
    assert len(S._walk("10.0.0.9", "1.3", version="1-bad")) == S._MAX_WALK_LINES
    # text=True alone decodes with the locale codec (cp1252 on Windows) and
    # raises UnicodeDecodeError on agent-supplied bytes.
    assert seen["errors"] == "replace" and seen["timeout"] > 0


def test_snmp_hosts_none_answered_and_worker_crash(monkeypatch):
    hosts = [SimpleNamespace(ip="10.0.0.1"), SimpleNamespace(ip="10.0.0.2")]
    monkeypatch.setattr(S, "snmp_credentialed_inventory",
                        lambda ip, **kw: None)
    assert S.snmp_inventory_hosts(hosts, {"version": "2c"}) == {}
    assert _notes("warning", "snmp_inventory")
    notices.reset()

    def crash(ip, **kw):
        raise ValueError("bad PDU")
    monkeypatch.setattr(S, "snmp_credentialed_inventory", crash)
    S.snmp_inventory_hosts(hosts, {"version": "2c"})
    errs = _notes("error", "snmp_inventory")
    assert errs and sorted(errs[0]["targets"]) == ["10.0.0.1", "10.0.0.2"]


# ══ creds_scan ═══════════════════════════════════════════════════════════
_PKG_SEEDS = {
    "_parse_dpkg": "ii  openssl  3.0.2-0ubuntu1.10  amd64  TLS\n"
                   "ii  bash 1:5.1-6ubuntu1 amd64 shell\n",
    "_parse_rpm": "openssl 3.0.7 24.el9 x86_64\nbash 5.1.8 6.el9 x86_64\n",
    "_parse_apk": "musl-1.2.4-r2\nbusybox-1.36.1-r5\n",
    "_parse_pip": "requests==2.31.0\nurllib3==2.0.7\n",
    "_parse_solaris_pkginfo": "PKGINST: SUNWcsl\nNAME: Core\n"
                              "VERSION: 11.10.0,REV=2005.01.21\n\n",
    "_parse_solaris_pkg": "library/openssl 1.0.2.20-0.175.3 i--\n",
    "_parse_hpux_swlist": "# HP-UX\n  OpenSSL  A.00.09.08l  Secure\n",
    "_parse_aix_lslpp": "bos:bos.rte:7.2.0.0:C: :F:Base\n",
    "_parse_macos_pkgutil": "com.apple.pkg.Core\n",
    "_parse_macos_brew": "openssl@3 3.1.1 3.1.2\n",
    "_parse_freebsd_pkg": "curl-8.4.0   Command line tool\n",
    "_parse_openbsd_pkg": "curl-8.4.0p0 transfer\n",
    "_parse_cisco_show_version": "Cisco IOS Software, C2960 Software, "
                                 "Version 15.2(4)S5, RELEASE SOFTWARE\n",
    "_parse_juniper_show_version": "JUNOS Software Release [21.4R3.15]\n",
    "_parse_arista_show_version": "Software image version: 4.27.3F\n",
    "_parse_hp_procurve_show_version": "Software revision : WB.16.10.0019\n",
}


def _rand_text(rng: random.Random, seed: str) -> str:
    k = rng.randrange(5)
    if k == 0:
        return _mutate(rng, seed.encode()).decode("utf-8", "replace")
    if k == 1:
        return "".join(chr(rng.randrange(0, 0x3000)) for _ in
                       range(rng.randrange(200)))
    if k == 2:      # long lines built from the parser's own vocabulary
        toks = re.findall(r"\w+|[^\w\s]|\s", seed) + ["-1", "-", " ", "\t"]
        return "".join(rng.choice(toks) for _ in range(rng.randrange(3000)))
    if k == 3:
        return seed * rng.randrange(1, 50)
    return "\n".join(rng.choice(seed.splitlines() + ["", ":::", "ii"])
                     for _ in range(rng.randrange(20)))


@pytest.mark.parametrize("parser", sorted(_PKG_SEEDS))
def test_package_parsers_fuzz(parser):
    rng = random.Random(SEED ^ len(parser) * 7919)
    fn = getattr(C, parser)
    assert fn(_PKG_SEEDS[parser])       # seed itself parses
    for _ in range(500):
        out = _timed(fn, _rand_text(rng, _PKG_SEEDS[parser]))
        assert isinstance(out, list)


@pytest.mark.parametrize("parser,text", [
    ("_parse_apk", "a" + "-1" * 100_000 + "!"),
    ("_parse_freebsd_pkg", "a" + "-1" * 100_000 + "!"),
    ("_parse_openbsd_pkg", "a" + "-1" * 100_000 + "!"),
    ("_parse_cisco_show_version", "Cisco IOS Software " * 50_000),
    ("_parse_cisco_show_version", "Cisco IOS" + " " * 200_000 + "X"),
    ("_parse_cisco_show_version", "NX-OS " * 100_000),
    ("_parse_juniper_show_version", "JUNOS Software Release " * 50_000),
], ids=["apk", "freebsd", "openbsd", "ios-headers", "ios-whitespace",
        "nxos-headers", "junos-headers"])
def test_package_parsers_hostile_inputs_are_linear(parser, text):
    _timed(getattr(C, parser), text)


# Original (pre-hardening) netdev regexes — the rewrite must agree with them.
_OLD_IOS = re.compile(r"Cisco IOS\s*(?:XE|XR)?\s+Software.*?Version\s+"
                      r"([\d\w.()]+)", re.IGNORECASE | re.DOTALL)
_OLD_NXOS = re.compile(r"NX-OS.*?(?:system:\s*)?version\s+([\d\w.()]+)",
                       re.IGNORECASE | re.DOTALL)


def _old_cisco(out: str):
    m = _OLD_IOS.search(out)
    if m:
        return ("ios", m.group(1).rstrip(","))
    m = _OLD_NXOS.search(out)
    if m:
        return ("nx_os", m.group(1).rstrip(","))
    return None


def test_cisco_rewrite_matches_original_regex():
    rng = random.Random(SEED + 5)
    toks = ["Cisco", "IOS", "XE", "XR", "xe", "Software", "software", ",",
            "Version", "version", "VERSION", "15.2(4)S5", "16.09.04", "NX-OS",
            "nx-os", "system:", "9.3(7a)", " ", "  ", "\n", "\t", "RELEASE",
            "cisco ios", "!", "(", ")"]
    for _ in range(3000):
        doc = "".join(rng.choice(toks) for _ in range(rng.randrange(60)))
        got = C._parse_cisco_show_version(doc)
        old = _old_cisco(doc)
        if old is None:
            assert got == []
        else:
            assert got and got[0]["version_raw"] == old[1], doc
            assert (got[0]["name"] == "nx_os") == (old[0] == "nx_os"), doc


class FakeChannel:
    def __init__(self, chunks, *, exit_status=0, status_ready=True,
                 drip_delay=0.0, stderr=b""):
        self._chunks = list(chunks)
        self.exit_status = exit_status
        self.status_ready = status_ready
        self.drip_delay = drip_delay
        self.stderr = stderr
        self.closed = False
        self.timeouts: list = []

    def settimeout(self, t):
        self.timeouts.append(t)

    def recv(self, n):
        if self.drip_delay:
            time.sleep(self.drip_delay)
            return b"x"
        if not self._chunks:
            return b""
        c = self._chunks.pop(0)
        if callable(c):
            return c()
        return c

    def recv_ready(self):
        return bool(self._chunks)

    def exit_status_ready(self):
        return self.status_ready

    def recv_exit_status(self):
        return self.exit_status

    def recv_stderr_ready(self):
        return bool(self.stderr)

    def recv_stderr(self, n):
        return self.stderr[:n]

    def close(self):
        self.closed = True


class FakeClient:
    def __init__(self, responder):
        self.responder = responder      # cmd -> FakeChannel
        self.channels: list = []
        self.closed = False

    def exec_command(self, cmd, timeout=None):
        ch = self.responder(cmd)
        self.channels.append(ch)
        f = SimpleNamespace(channel=ch)
        return None, f, f

    def get_transport(self):
        return SimpleNamespace(getpeername=lambda: ("10.9.9.9", 22))

    def close(self):
        self.closed = True


def test_run_cmd_normal_and_nonzero_exit():
    cl = FakeClient(lambda c: FakeChannel([b"hello ", b"world"]))
    assert C._run_cmd(cl, "echo") == "hello world"
    cl = FakeClient(lambda c: FakeChannel([b"x"], exit_status=1,
                                          stderr=b"e" * 10_000))
    assert C._run_cmd(cl, "false") == "x"
    assert all(ch.closed for ch in cl.channels)


def test_run_cmd_output_cap(monkeypatch):
    monkeypatch.setattr(C, "_MAX_CMD_OUTPUT", 10_000)
    cl = FakeClient(lambda c: FakeChannel([lambda: b"A" * 4096] * 10_000))
    out = _timed(C._run_cmd, cl, "yes")
    assert len(out) == 10_000
    assert cl.channels[0].closed
    w = _notes("warning", "ssh_creds")
    assert w and w[0]["targets"] == ["10.9.9.9"]


def test_run_cmd_slow_drip_hits_deadline(monkeypatch):
    monkeypatch.setattr(C, "_CMD_BUDGET_MIN", 0.3)
    cl = FakeClient(lambda c: FakeChannel([], drip_delay=0.01))
    t0 = time.monotonic()
    assert C._run_cmd(cl, "slow", timeout=0.01) is None
    assert time.monotonic() - t0 < 2.0
    assert cl.channels[0].closed


def test_run_cmd_missing_exit_status_does_not_hang():
    cl = FakeClient(lambda c: FakeChannel([b"out"], status_ready=False))
    t0 = time.monotonic()
    assert C._run_cmd(cl, "x", timeout=0.2) == "out"
    assert time.monotonic() - t0 < 2.0


def test_collect_inventory_fuzz():
    rng = random.Random(SEED + 6)
    seeds = list(_PKG_SEEDS.values()) + ["Linux\n", "SunOS\n", "AIX\n",
                                          "Darwin\n", "FreeBSD\n", "OpenBSD\n",
                                          "Desired=Unknown\n", "junos arista"]
    for _ in range(300):
        def responder(cmd):
            if rng.random() < 0.15:
                return FakeChannel([lambda: (_ for _ in ()).throw(
                    socket.timeout("t"))])
            return FakeChannel([_rand_text(rng, rng.choice(seeds)).encode(
                "utf-8", "surrogatepass")])
        inv = _timed(C.collect_inventory, FakeClient(responder))
        assert isinstance(inv["system_packages"], list)


def _ssh_host(ip="10.1.1.1"):
    return SimpleNamespace(ip=ip, ports=[
        SimpleNamespace(number=22, state="open", service="ssh")])


def test_ssh_paramiko_missing_is_an_error(monkeypatch):
    monkeypatch.setattr(C, "paramiko_available", lambda: False)
    assert C.credentialed_scan_hosts([_ssh_host()], {"username": "u"}) == {}
    assert _notes("error", "ssh_creds")
    notices.reset()
    no_ssh = SimpleNamespace(ip="10.1.1.2", ports=[])
    C.credentialed_scan_hosts([no_ssh], {"username": "u"})
    assert not notices.peek()          # nothing to scan → nothing to report


def test_ssh_all_credentials_fail_is_reported(monkeypatch):
    monkeypatch.setattr(C, "paramiko_available", lambda: True)

    def deny(*a, **kw):
        raise PermissionError("Authentication failed.")
    monkeypatch.setattr(C, "_ssh_connect", deny)
    prof = VaultProfile()
    a = CredentialSet(username="a", password="1", label="a")
    b = CredentialSet(username="b", password="2", label="b")
    prof.add("ssh", a)
    prof.add("ssh", b)
    assert C.credentialed_scan_hosts([_ssh_host()], prof) == {}
    errs = _notes("error", "ssh_creds")
    assert errs and "all 2 credential(s)" in errs[0]["message"]
    assert "Authentication failed" in errs[0]["message"]
    assert a.fail_count == b.fail_count == 1


def test_ssh_login_ok_but_no_inventory_warns(monkeypatch):
    monkeypatch.setattr(C, "paramiko_available", lambda: True)
    client = FakeClient(lambda c: FakeChannel([b""]))
    monkeypatch.setattr(C, "_ssh_connect", lambda *a, **kw: client)
    out = C.credentialed_scan_hosts([_ssh_host()], {"username": "u"})
    assert out["10.1.1.1"]["system_package_count"] == 0
    assert _notes("warning", "ssh_creds")
    assert client.closed


def test_ssh_worker_crash_is_reported(monkeypatch):
    monkeypatch.setattr(C, "paramiko_available", lambda: True)

    def crash(*a, **kw):
        raise KeyError("boom")
    monkeypatch.setattr(C, "_credentialed_scan_impl", crash)
    C.credentialed_scan_hosts([_ssh_host("10.1.1.3")], {"username": "u"})
    errs = _notes("error", "ssh_creds")
    assert errs and errs[0]["targets"] == ["10.1.1.3"]


def test_ssh_connect_failure_closes_client(monkeypatch):
    state = {}

    class Client:
        def set_missing_host_key_policy(self, p):
            pass

        def connect(self, *a, **kw):
            raise OSError("auth failed")

        def close(self):
            state["closed"] = True

    fake = types.ModuleType("paramiko")
    fake.SSHClient = Client
    fake.AutoAddPolicy = object
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    with pytest.raises(OSError):
        C._ssh_connect("127.0.0.1", username="u", password="p")
    assert state.get("closed") is True


# ══ winrm_scan ═══════════════════════════════════════════════════════════
@pytest.fixture
def fake_winrm(monkeypatch):
    state: dict = {"run_ps": lambda script: SimpleNamespace(
        status_code=0, std_out=b'"Name","Version","Vendor"\r\n', std_err=b"")}

    class Session:
        def __init__(self, endpoint, **kw):
            state["kw"] = kw
            state["endpoint"] = endpoint

        def run_ps(self, script):
            return state["run_ps"](script)

    mod = types.ModuleType("winrm")
    mod.Session = Session
    monkeypatch.setitem(sys.modules, "winrm", mod)
    return state


def test_winrm_missing_library_is_an_error(monkeypatch):
    monkeypatch.setattr(W, "winrm_available", lambda: False)
    assert W.winrm_credentialed_scan("10.2.2.2", username="u",
                                     password="p") is None
    assert _notes("error", "winrm_creds")


def test_winrm_session_timeouts_always_valid(fake_winrm):
    for t in (0.5, 1, 2.5, 3, 20):
        W._winrm_session("h", username="u", password="p", timeout=t)
        kw = fake_winrm["kw"]
        assert kw["operation_timeout_sec"] >= 1
        assert kw["read_timeout_sec"] > kw["operation_timeout_sec"]
        assert kw["server_cert_validation"] == "ignore"   # per-session only


def test_winrm_every_query_failing_is_an_error(fake_winrm):
    def denied(script):
        raise PermissionError("InvalidCredentialsError: 401")
    fake_winrm["run_ps"] = denied
    inv = W.winrm_credentialed_scan("10.2.2.3", username="u", password="p")
    assert set(inv["query_errors"]) == set(W.PS_INVENTORY_QUERIES)
    errs = _notes("error", "winrm_creds")
    assert errs and "401" in errs[0]["message"]


def test_winrm_product_query_failure_warns(fake_winrm):
    def partial(script):
        if "Win32_Product" in script:
            return SimpleNamespace(status_code=1, std_out=b"", std_err=b"x")
        return SimpleNamespace(status_code=0, std_out=b'"A"\r\n"1"\r\n',
                               std_err=b"")
    fake_winrm["run_ps"] = partial
    inv = W.winrm_credentialed_scan("10.2.2.4", username="u", password="p")
    assert inv["query_errors"] == {"installed_products": "exit status 1"}
    assert _notes("warning", "winrm_creds") and not _notes("error")


def test_winrm_hung_query_is_bounded(fake_winrm, monkeypatch):
    monkeypatch.setattr(W, "_PS_QUERY_BUDGET", 0.1)
    release = threading.Event()

    def hang(script):
        release.wait(30)
        return SimpleNamespace(status_code=0, std_out=b"", std_err=b"")
    fake_winrm["run_ps"] = hang
    try:
        t0 = time.monotonic()
        inv = W.winrm_credentialed_scan("10.2.2.5", username="u",
                                        password="p")
        assert time.monotonic() - t0 < 3.0
    finally:
        release.set()
    assert "TimeoutError" in inv["query_errors"]["os_info"]
    assert _notes("error", "winrm_creds")


def test_winrm_output_cap(fake_winrm, monkeypatch):
    monkeypatch.setattr(W, "_MAX_PS_OUTPUT", 64)
    fake_winrm["run_ps"] = lambda s: SimpleNamespace(
        status_code=0, std_out=b'"Name"\r\n' + b'"x"\r\n' * 10_000,
        std_err=b"")
    assert len(W._run_ps(object.__new__(type("S", (), {
        "run_ps": lambda self, s: fake_winrm["run_ps"](s)})), "q")) == 64


def test_winrm_csv_parser_fuzz():
    rng = random.Random(SEED + 7)
    seed = ('"Name","Version","Vendor"\r\n"7-Zip 23.01","23.01","Igor"\r\n'
            '"Google Chrome","120.0.1","Google LLC"\r\n')
    extra = ['"', '""', ",", "\r\n", "\x00", "\n", "x" * 200_000]
    for _ in range(2000):
        t = _rand_text(rng, seed)
        if rng.random() < 0.2:
            t += rng.choice(extra)
        rows = _timed(W._parse_csv, t)
        assert all(isinstance(r, dict) for r in rows)
        W.lookup_cves_for_windows_products([], max_lookups=0)
        W.correlate_hotfixes_with_cves(rows, rows)


def test_winrm_worker_crash_is_reported(monkeypatch):
    def crash(*a, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(W, "winrm_credentialed_scan", crash)
    h = SimpleNamespace(ip="10.2.2.6", ports=[
        SimpleNamespace(number=5985, state="open")])
    assert W.winrm_scan_hosts([h], {"username": "u", "password": "p"}) == {}
    errs = _notes("error", "winrm_creds")
    assert errs and errs[0]["targets"] == ["10.2.2.6"]
