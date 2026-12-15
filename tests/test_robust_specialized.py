"""Robustness of specialized/{compliance,honeypot,cloud_assets} against
garbage scan data and hostile / misbehaving network peers.

* Seeded fuzzing: no call may raise or take longer than 1 s.
* Fake sockets: every socket is closed on every path; reads are capped.
* Loopback servers (127.0.0.1 only): silent, slow-drip, flooding and
  TLS-stalling peers are bounded by the probe timeout.
* Failures that used to read as "nothing found" now raise operator notices.

No real DNS or internet traffic: name resolution and connects are replaced
with fakes that either fail or route to a loopback server.
"""

from __future__ import annotations

import random
import socket
import ssl
import threading
import time
import types

import pytest

from explotica.core import notices
from explotica.specialized import cloud_assets, compliance, honeypot

SEED = 20261215
MAX_CALL_S = 1.0


# ── fixtures / helpers ───────────────────────────────────────────────────
@pytest.fixture(autouse=True)
def clean_notices():
    notices.reset()
    yield
    notices.reset()


def _notices(source: str, level: str | None = None) -> list[dict]:
    return [n for n in notices.peek()
            if n["source"] == source and (level is None or n["level"] == level)]


_KEYS = ["ip", "ports", "number", "service", "cves", "severity", "in_kev",
         "tls_info", "issues", "http_info", "security_headers", "missing",
         "smb_info", "dialect_response", "extra_findings", "default_creds",
         "hosts"]
_WORDS = ["Weak TLS", "expired", "self-signed", "SSLv3", "HSTS",
          "Clickjacking", "community=public", "SMB1", "CRITICAL", "ssh",
          "ftp", "telnet", "mssql", "smtp", "imap", "pop3"]


def _text(rng: random.Random) -> str:
    k = rng.randrange(8)
    if k == 0:
        return ""
    if k == 1:
        return "".join(chr(rng.randrange(0x20, 0x7F))
                       for _ in range(rng.randrange(1, 40)))
    if k == 2:
        return "\udcff\ud800x"                       # lone surrogates
    if k == 3:
        return rng.choice(_WORDS)
    if k == 4:
        return rng.choice(_WORDS) * rng.randrange(100, 20_000)   # huge
    if k == 5:
        return rng.randbytes(rng.randrange(1, 60)).decode("latin-1")
    if k == 6:
        return "".join(chr(rng.randrange(0x80, 0x2FFF))
                       for _ in range(rng.randrange(1, 20)))
    return "SMB1"


def _deep(n: int) -> list:
    d: list = []
    for _ in range(n):
        d = [d]
    return d


def _garbage(rng: random.Random, depth: int = 0):
    k = rng.randrange(10 if depth < 3 else 5)
    if k == 0:
        return rng.choice([None, True, False, 0, -1, 2 ** 70, float("nan"),
                           float("inf"), 1.5])
    if k == 1:
        return _text(rng)
    if k == 2:
        return rng.randbytes(rng.randrange(0, 40))   # invalid UTF-8 likely
    if k == 3:
        return rng.randrange(-10, 70_000)
    if k == 4:
        return rng.choice([22, 23, 80, 443, "22", b"22"])
    if k in (5, 6):
        return [_garbage(rng, depth + 1) for _ in range(rng.randrange(4))]
    if k == 7:
        return _deep(rng.randrange(1_000, 20_000)) if rng.random() < 0.05 \
            else tuple(_garbage(rng, depth + 1) for _ in range(rng.randrange(3)))
    return {rng.choice(_KEYS): _garbage(rng, depth + 1)
            for _ in range(rng.randrange(5))}


def _maybe(rng: random.Random, good, p: float = 0.2):
    return _garbage(rng) if rng.random() < p else good


def _rand_port(rng: random.Random):
    if rng.random() < 0.1:
        return _garbage(rng)
    p = {
        "number": _maybe(rng, rng.choice([21, 22, 23, 80, 443, 3389, 8080])),
        "service": _maybe(rng, rng.choice(_WORDS[9:])),
        "cves": _maybe(rng, [{"severity": _maybe(rng, "CRITICAL"),
                              "in_kev": _maybe(rng, True)}]),
        "tls_info": _maybe(rng, {"issues": [_maybe(rng, _text(rng))
                                            for _ in range(3)]}),
        "http_info": _maybe(rng, {"security_headers": _maybe(
            rng, {"missing": [_maybe(rng, _text(rng)) for _ in range(2)]})}),
        "smb_info": _maybe(rng, {"dialect_response": _maybe(rng, "SMB1")}),
    }
    for key in list(p):
        if rng.random() < 0.1:
            del p[key]
    return p


def _rand_scan(rng: random.Random):
    if rng.random() < 0.05:
        return _garbage(rng)
    hosts = [_maybe(rng, {"ip": _maybe(rng, f"10.0.0.{rng.randrange(1, 9)}"),
                          "ports": _maybe(rng, [_rand_port(rng) for _ in
                                                range(rng.randrange(6))])},
                    0.1)
             for _ in range(rng.randrange(5))]
    return {
        "hosts": _maybe(rng, hosts, 0.1),
        "extra_findings": _maybe(rng, {"default_creds": _maybe(
            rng, {"10.0.0.1": [_maybe(rng, "snmp community=public")]})}),
    }


class FakeSock:
    """Scripted socket: recv() pops bytes (split to the requested size) or
    raises a scripted exception; records close() and bytes handed out."""

    def __init__(self, script, send_exc: BaseException | None = None):
        self.script = list(script)
        self.send_exc = send_exc
        self.closed = False
        self.bytes_out = 0
        self.timeouts: list = []

    def settimeout(self, t):
        self.timeouts.append(t)

    def recv(self, n):
        assert not self.closed, "recv on a closed socket"
        if not self.script:
            return b""
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if len(item) > n:
            self.script.insert(0, item[n:])
            item = item[:n]
        self.bytes_out += len(item)
        return item

    def sendall(self, data):
        if self.send_exc is not None:
            raise self.send_exc

    def close(self):
        self.closed = True
        self.script = []             # free flood payloads

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class FakeSocketModule:
    """Stand-in for a module's `socket` global. create_connection() calls
    factory(addr) which returns a FakeSock / real socket or an exception."""

    def __init__(self, factory):
        self._factory = factory
        self.made: list = []
        self.addrs: list = []
        self.timeouts: list = []

    def create_connection(self, addr, timeout=None, *args, **kwargs):
        self.addrs.append(addr)
        self.timeouts.append(timeout)
        host = addr[0]
        if not isinstance(host, str):
            raise TypeError("getaddrinfo() argument 1 must be string or None")
        host.encode("idna")          # same UnicodeError as the real resolver
        res = self._factory(addr, timeout)
        if isinstance(res, BaseException):
            raise res
        self.made.append(res)
        return res

    def gethostbyname(self, host):
        host.encode("idna")
        raise socket.gaierror(11001, "fake resolver: no such host")

    def __getattr__(self, name):
        return getattr(socket, name)


_NO_SLEEP_TIME = types.SimpleNamespace(
    sleep=lambda s: None, perf_counter=time.perf_counter,
    monotonic=time.monotonic)

_PEER_EXC = [TimeoutError("t"), ConnectionResetError("r"),
             ConnectionAbortedError("a"), ssl.SSLError("bad record"),
             OSError("boom")]
_CONNECT_EXC = [ConnectionRefusedError("refused"), TimeoutError("t"),
                socket.gaierror(11001, "nx"), OverflowError("port"),
                ValueError("bad"), OSError(10049, "addr")]
_SIGNATURES = [b"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n",
               b"SSH-1.99-OpenSSH_5.1p1 Debian-5\r\n",
               b"BusyBox v1.2 login: ", b"Siemens SIMATIC " * 50,
               b"phpMyAdmin VULN", b"HTTP/1.1 200 OK\r\n\r\n",
               b"\xff\xfe\xfd" * 30]


def _rand_payload(rng: random.Random) -> bytes:
    k = rng.randrange(5)
    if k == 0:
        return b""
    if k == 1:
        return rng.choice(_SIGNATURES)
    if k == 2:
        return rng.randbytes(rng.randrange(1, 3000))
    if k == 3:
        return b"A" * rng.randrange(1, 300_000)     # flood, no newline
    return rng.choice(_SIGNATURES)[: rng.randrange(1, 20)]   # truncated


def _rand_script(rng: random.Random) -> list:
    return [rng.choice(_PEER_EXC) if rng.random() < 0.15 else _rand_payload(rng)
            for _ in range(rng.randrange(0, 5))]


def _assert_finding_shape(r):
    assert r is None or (isinstance(r, dict) and r["honeypot_suspected"] is True
                         and all(isinstance(f, str) for f in r["findings"]))


# ── compliance ───────────────────────────────────────────────────────────
def test_compliance_fuzz_never_raises_and_is_fast():
    rng = random.Random(SEED)
    for _ in range(2500):
        scan = _rand_scan(rng)
        t = time.perf_counter()
        res = compliance.evaluate_all(scan)
        assert time.perf_counter() - t < MAX_CALL_S
        assert set(res) == set(compliance.ALL_FRAMEWORKS)
        for r in res.values():
            assert r["pass"] + r["fail"] + r["skip"] == r["rule_count"] \
                == len(r["results"])
            assert {x["outcome"] for x in r["results"]} <= {"PASS", "FAIL", "SKIP"}
            assert all(isinstance(x["evidence"], list) for x in r["results"])


def test_compliance_rule_crash_is_skip_with_error_notice():
    scan = {"hosts": [{"ip": "10.0.0.1", "ports": [{"number": 80}, "junk"]}]}
    r = compliance.evaluate(scan, "cis")
    out = {x["id"]: x["outcome"] for x in r["results"]}
    assert out["CIS-3.1"] == "SKIP"
    errs = _notices("compliance", "error")
    assert any("CIS-3.1" in n["message"] and "SKIP" in n["message"] for n in errs)


def test_compliance_evidence_crash_keeps_fail():
    # check() short-circuits on "expired"; evidence also scans for
    # "self-signed" and trips over the non-string issue. That used to turn
    # the FAIL into a SKIP (a hidden failure).
    scan = {"hosts": [{"ip": "10.0.0.1",
                       "ports": [{"tls_info": {"issues": ["cert expired", 5]}}]}]}
    r = compliance.evaluate(scan, "cis")
    row = next(x for x in r["results"] if x["id"] == "CIS-4.2")
    assert row["outcome"] == "FAIL" and row["evidence"] == []
    assert any("CIS-4.2" in n["message"] for n in _notices("compliance", "warning"))


def test_compliance_deep_nesting_and_bad_framework():
    scan = {"hosts": [], "extra_findings": {"default_creds": {"h": [_deep(100_000)]}}}
    r = compliance.evaluate(scan, "cis")
    assert {x["id"]: x["outcome"] for x in r["results"]}["CIS-3.5"] == "SKIP"
    assert "error" in compliance.evaluate({}, None)       # type: ignore[arg-type]
    assert "error" in compliance.evaluate({}, ["cis"])    # type: ignore[arg-type]
    assert "error" in compliance.evaluate({}, "nope")


def test_compliance_well_formed_scan_unchanged_and_quiet():
    scan = {"hosts": [{"ip": "10.0.0.1", "ports": [
        {"number": 23, "cves": [{"severity": "CRITICAL", "in_kev": True}],
         "tls_info": {"issues": ["Weak TLS 1.0"]}}]},
        {"ip": "10.0.0.2", "ports": [{"number": 443}]}]}
    r = compliance.evaluate(scan, "cis")
    out = {x["id"]: x for x in r["results"]}
    assert out["CIS-3.1"]["outcome"] == "FAIL"
    assert out["CIS-3.1"]["evidence"] == ["10.0.0.1"]
    assert out["CIS-5.1"]["outcome"] == "FAIL"
    assert out["CIS-3.3"]["outcome"] == "PASS"
    assert r["skip"] == 0
    assert notices.peek() == []


# ── honeypot: fuzzed peers through fake sockets ──────────────────────────
@pytest.fixture
def fake_hp_net(monkeypatch):
    def install(factory):
        fake = FakeSocketModule(factory)
        monkeypatch.setattr(honeypot, "socket", fake)
        return fake
    monkeypatch.setattr(honeypot, "time", _NO_SLEEP_TIME)
    return install


def test_honeypot_probe_fuzz_never_raises_and_closes(fake_hp_net):
    rng = random.Random(SEED + 1)

    def factory(addr, timeout):
        if rng.random() < 0.1:
            return rng.choice(_CONNECT_EXC)
        send_exc = BrokenPipeError("p") if rng.random() < 0.1 else None
        return FakeSock(_rand_script(rng), send_exc)

    fake = fake_hp_net(factory)
    probes = [honeypot.probe_ssh_honeypot, honeypot.probe_telnet_honeypot,
              lambda h, p, timeout: honeypot.probe_http_honeypot(
                  h, p, tls=False, timeout=timeout)]
    for i in range(3000):
        probe = probes[i % 3]
        t = time.perf_counter()
        r = probe("10.0.0.7", rng.choice([22, 23, 80]),
                  timeout=rng.choice([0.5, None, 0, float("nan"), -1, "x"]))
        assert time.perf_counter() - t < MAX_CALL_S
        _assert_finding_shape(r)
    assert fake.made and all(s.closed for s in fake.made)
    # Reads stay bounded no matter how much the peer floods.
    assert max(s.bytes_out for s in fake.made) <= 8192
    # Every connect used a finite, positive timeout.
    assert all(isinstance(t, float) and 0 < t < 100 for t in fake.timeouts)


def test_honeypot_ssh_banner_read_capped(fake_hp_net):
    fake = fake_hp_net(lambda a, t: FakeSock([b"A" * 1_000_000]))
    assert honeypot.probe_ssh_honeypot("10.0.0.7", 22, timeout=0.5) is None
    assert fake.made[0].bytes_out < 512 and fake.made[0].closed


def test_honeypot_scan_fuzz_never_raises_and_stays_on_given_hosts(fake_hp_net):
    rng = random.Random(SEED + 2)

    def factory(addr, timeout):
        if rng.random() < 0.3:
            return rng.choice(_CONNECT_EXC)
        return FakeSock(_rand_script(rng))

    fake = fake_hp_net(factory)
    for _ in range(2000):
        scan = _rand_scan(rng)
        given = set()
        if isinstance(scan, dict) and isinstance(scan.get("hosts"), (list, tuple)):
            given = {h["ip"] for h in scan["hosts"]
                     if isinstance(h, dict) and isinstance(h.get("ip"), str)}
        before = len(fake.addrs)
        t = time.perf_counter()
        out = honeypot.detect_honeypot_in_scan(scan)
        assert time.perf_counter() - t < MAX_CALL_S
        assert isinstance(out, list)
        for host, _port in fake.addrs[before:]:
            # Never a None/"" host (that resolves to loopback) and never a
            # host the scan did not hand us.
            assert isinstance(host, str) and host.strip() and host in given
        cross = honeypot.cross_service_heuristic(_garbage(rng))
        assert cross is None or cross["honeypot_suspected"] is True
    assert all(s.closed for s in fake.made)


def test_honeypot_malformed_hosts_raise_notices(fake_hp_net):
    fake = fake_hp_net(lambda a, t: ConnectionRefusedError("refused"))
    scan = {"hosts": [None, {"ip": None, "ports": [{"number": 22}]},
                      {"ip": "10.0.0.9", "ports": [{"number": 22}]}]}
    assert honeypot.detect_honeypot_in_scan(scan) == []
    assert [a[0] for a in fake.addrs] == ["10.0.0.9"]
    msgs = [n["message"] for n in _notices("honeypot", "warning")]
    assert any("malformed host entry" in m for m in msgs)
    assert any("address is not usable" in m for m in msgs)
    refused = [n for n in _notices("honeypot", "warning")
               if "ConnectionRefusedError" in n["message"]]
    assert refused and refused[0]["targets"] == ["10.0.0.9:22"]
    assert honeypot.detect_honeypot_in_scan({"hosts": None}) == []
    assert honeypot.detect_honeypot_in_scan(["not", "a", "dict"]) == []  # type: ignore[arg-type]


def test_honeypot_unexpected_crash_is_error_notice(fake_hp_net):
    fake_hp_net(lambda a, t: FakeSock([RuntimeError("bug")]))
    assert honeypot.probe_telnet_honeypot("10.0.0.7", 23, timeout=0.5) is None
    assert any("RuntimeError" in n["message"] for n in _notices("honeypot", "error"))


# ── honeypot: real loopback peers ────────────────────────────────────────
class LoopbackServer:
    """Accepts on 127.0.0.1:<ephemeral>; runs handler(conn, stop) per client."""

    def __init__(self, handler):
        self.handler = handler
        self.stop = threading.Event()
        self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(8)
        self.lsock.settimeout(0.05)
        self.port = self.lsock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.lsock.accept()
            except OSError:
                continue
            conn.settimeout(3)
            threading.Thread(target=self._run, args=(conn,), daemon=True).start()

    def _run(self, conn):
        try:
            self.handler(conn, self.stop)
        except OSError:
            pass
        finally:
            conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(2)
        self.lsock.close()


def _silent(conn, stop):
    stop.wait(5)


def _drip(prefix: bytes, interval: float):
    def handler(conn, stop):
        conn.sendall(prefix)
        while not stop.wait(interval):
            conn.sendall(b"A")
    return handler


def _flood(payload: bytes, chunks: int):
    def handler(conn, stop):
        for _ in range(chunks):
            if stop.is_set():
                break
            conn.sendall(payload)
        stop.wait(1)
    return handler


def _http_reply(payload: bytes, chunks: int = 1):
    def handler(conn, stop):
        conn.recv(4096)                  # read the request first (no RST)
        for _ in range(chunks):
            if stop.is_set():
                break
            conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)
        stop.wait(1)
    return handler


def _elapsed(fn, *args, **kwargs):
    t = time.monotonic()
    r = fn(*args, **kwargs)
    return r, time.monotonic() - t


def test_ssh_slow_drip_bounded_by_deadline():
    # One byte per 50 ms with no newline: the old loop kept reading until
    # 256 bytes (~12 s); the banner read now shares one 0.4 s deadline.
    with LoopbackServer(_drip(b"SSH-2.0-", 0.05)) as srv:
        r, dt = _elapsed(honeypot.probe_ssh_honeypot, "127.0.0.1", srv.port,
                         timeout=0.4)
    assert r is None and dt < 2.0
    assert any("TimeoutError" in n["message"] for n in _notices("honeypot", "warning"))


def test_ssh_silent_and_flooding_peers_are_bounded():
    with LoopbackServer(_silent) as srv:
        r, dt = _elapsed(honeypot.probe_ssh_honeypot, "127.0.0.1", srv.port,
                         timeout=0.3)
    assert r is None and dt < 1.5
    with LoopbackServer(_flood(b"A" * 65536, chunks=16)) as srv:
        r, dt = _elapsed(honeypot.probe_ssh_honeypot, "127.0.0.1", srv.port,
                         timeout=0.5)
    assert r is None and dt < 2.0


def test_ssh_cowrie_banner_still_detected():
    def handler(conn, stop):
        conn.sendall(b"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n")
        conn.recv(1024)
        stop.wait(1)
    with LoopbackServer(handler) as srv:
        r = honeypot.probe_ssh_honeypot("127.0.0.1", srv.port, timeout=2.0)
    assert r is not None and "Cowrie banner match" in r["findings"]


def test_telnet_silent_peer_times_out_with_notice():
    with LoopbackServer(_silent) as srv:
        r, dt = _elapsed(honeypot.probe_telnet_honeypot, "127.0.0.1", srv.port,
                         timeout=0.3)
    assert r is None and dt < 1.5
    assert _notices("honeypot", "warning")


def test_http_tls_stalled_handshake_is_bounded():
    before = ssl._create_default_https_context
    with LoopbackServer(_silent) as srv:
        r, dt = _elapsed(honeypot.probe_http_honeypot, "127.0.0.1", srv.port,
                         tls=True, timeout=0.4)
    assert r is None and dt < 2.0
    with LoopbackServer(_drip(b"\x16\x03\x03", 0.05)) as srv:
        r, dt = _elapsed(honeypot.probe_http_honeypot, "127.0.0.1", srv.port,
                         tls=True, timeout=0.4)
    assert r is None and dt < 2.0
    assert _notices("honeypot", "warning")
    # Verification is disabled per connection only, never process-wide.
    assert ssl._create_default_https_context is before
    assert ssl.create_default_context().verify_mode == ssl.CERT_REQUIRED


def test_http_plain_peers():
    page = b"HTTP/1.0 200 OK\r\n\r\n<title>Siemens SIMATIC S7</title>"
    with LoopbackServer(_http_reply(page)) as srv:
        r = honeypot.probe_http_honeypot("127.0.0.1", srv.port, timeout=2.0)
    assert r is not None and "Conpot Siemens emulation page" in r["findings"]
    assert notices.peek() == []

    def close_after_request(conn, stop):
        conn.recv(4096)
        conn.shutdown(socket.SHUT_WR)
        stop.wait(1)
    with LoopbackServer(close_after_request) as srv:
        assert honeypot.probe_http_honeypot("127.0.0.1", srv.port,
                                            timeout=2.0) is None
    assert any("empty response" in n["message"]
               for n in _notices("honeypot", "warning"))


# ── cloud_assets ─────────────────────────────────────────────────────────
def test_cloud_parse_http_response_fuzz():
    rng = random.Random(SEED + 3)
    heads = [b"HTTP/1.1 200 OK", b"HTTP/1.1 403", b"HTTP/1.1", b"HTTP/1.1  200",
             b"HTTP/1.1 " + b"9" * 4100, b"HTTP/1.1 \xff\xfe", b"", b"\r\n",
             b"HTTP/1.1 -1 x", b"HTTP/1.1 \xd9\xa2\xd9\xa0\xd9\xa0"]
    for _ in range(6000):
        k = rng.randrange(4)
        if k == 0:
            data = rng.randbytes(rng.randrange(0, 5000))
        elif k == 1:
            hdrs = b"\r\n".join(rng.choice([b"A: b", b"::::", b"\xff:\xfe",
                                            b"NoColon", rng.randbytes(20)])
                                for _ in range(rng.randrange(6)))
            data = (rng.choice(heads) + b"\r\n" + hdrs + b"\r\n\r\n"
                    + rng.randbytes(rng.randrange(0, 200)))
            data = data[: rng.randrange(0, len(data) + 1)]     # truncation
        elif k == 2:
            data = _garbage(rng)                               # wrong type
        else:
            data = rng.choice(heads) + b"\n" * rng.randrange(1, 3000)
        t = time.perf_counter()
        r = cloud_assets._parse_http_response(data)
        assert time.perf_counter() - t < MAX_CALL_S
        assert r is None or (isinstance(r[0], int) and isinstance(r[1], dict)
                             and isinstance(r[2], bytes))


@pytest.fixture
def fake_cloud_net(monkeypatch):
    def install(factory):
        fake = FakeSocketModule(factory)
        monkeypatch.setattr(cloud_assets, "socket", fake)
        return fake
    return install


def test_cloud_http_head_fuzz_via_fake_socket(fake_cloud_net):
    rng = random.Random(SEED + 4)

    def factory(addr, timeout):
        if rng.random() < 0.1:
            return rng.choice(_CONNECT_EXC)
        return FakeSock(_rand_script(rng),
                        BrokenPipeError("p") if rng.random() < 0.05 else None)

    fake = fake_cloud_net(factory)
    for _ in range(3000):
        t = time.perf_counter()
        r = cloud_assets._http_head("acme.s3.amazonaws.com", tls=False,
                                    timeout=rng.choice([0.5, None, 0, "x"]))
        assert time.perf_counter() - t < MAX_CALL_S
        assert r is None or isinstance(r[0], int)
    assert fake.made and all(s.closed for s in fake.made)
    assert max(s.bytes_out for s in fake.made) <= cloud_assets._MAX_RESPONSE_BYTES
    assert all(isinstance(t, float) and 0 < t < 100 for t in fake.timeouts)


def _to_loopback(port: int):
    def factory(addr, timeout):
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)
    return factory


def test_cloud_loopback_size_cap_timeouts_and_notices(fake_cloud_net):
    ok = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n"
    with LoopbackServer(_http_reply(ok + b"x" * 65536, chunks=16)) as srv:
        fake_cloud_net(_to_loopback(srv.port))
        r = cloud_assets._http_head("acme.s3.amazonaws.com", tls=False,
                                    timeout=2.0)
    assert r is not None and r[0] == 200
    assert len(r[2]) <= cloud_assets._MAX_RESPONSE_BYTES

    with LoopbackServer(_silent) as srv:
        fake_cloud_net(_to_loopback(srv.port))
        r, dt = _elapsed(cloud_assets._http_head, "acme.s3.amazonaws.com",
                         tls=False, timeout=0.3)
        assert r is None and dt < 1.5
        r, dt = _elapsed(cloud_assets._http_head, "acme.s3.amazonaws.com",
                         tls=True, timeout=0.3)
        assert r is None and dt < 1.5
    timeouts = [n for n in _notices("cloud_assets", "warning")
                if "TimeoutError" in n["message"]]
    assert timeouts and timeouts[0]["count"] == 2

    with LoopbackServer(_http_reply(b"\xff\xfegarbage\r\n\r\n")) as srv:
        fake_cloud_net(_to_loopback(srv.port))
        assert cloud_assets._http_head("x.s3.amazonaws.com", tls=False,
                                       timeout=2.0) is None
    assert any("unparseable" in n["message"]
               for n in _notices("cloud_assets", "warning"))


def test_cloud_invalid_names_and_dns(fake_cloud_net):
    fake = fake_cloud_net(lambda a, t: socket.gaierror(11001, "nx"))
    long_name = "a" * 70                  # > 63-char DNS label
    assert cloud_assets.check_s3_bucket(long_name, timeout=0.5) is None
    assert cloud_assets.check_azure_blob(long_name, timeout=0.5) is None
    assert any("not valid DNS hostnames" in n["message"]
               for n in _notices("cloud_assets", "info"))
    notices.reset()
    # Azure NXDOMAIN is the normal "account does not exist" answer: quiet.
    assert cloud_assets.check_azure_blob("acme", timeout=0.5) is None
    assert notices.peek() == []
    # But an unreachable S3/GCS endpoint is a failed check, not "not found".
    assert cloud_assets.check_gcp_bucket("acme", timeout=0.5) is None
    assert any("gaierror" in n["message"]
               for n in _notices("cloud_assets", "warning"))
    assert fake.addrs


def test_cloud_discover_failures_are_visible(fake_cloud_net, monkeypatch):
    fake_cloud_net(lambda a, t: ConnectionRefusedError("down"))
    assert cloud_assets.discover_cloud_assets("acme", workers=4,
                                              timeout=0.5) == []
    down = [n for n in _notices("cloud_assets", "warning")
            if "ConnectionRefusedError" in n["message"]]
    assert down and down[0]["count"] > 10

    notices.reset()
    monkeypatch.setattr(cloud_assets, "check_s3_bucket",
                        lambda n, t: (_ for _ in ()).throw(RuntimeError("bug")))
    monkeypatch.setattr(cloud_assets, "check_azure_blob", lambda n, t: None)
    monkeypatch.setattr(cloud_assets, "check_gcp_bucket", lambda n, t: None)
    assert cloud_assets.discover_cloud_assets("acme", workers=4) == []
    assert any("RuntimeError" in n["message"]
               for n in _notices("cloud_assets", "error"))

    notices.reset()
    assert cloud_assets.generate_bucket_names(None) == []   # type: ignore[arg-type]
    assert cloud_assets.discover_cloud_assets("   ") == []
    assert _notices("cloud_assets", "warning")
