"""Robustness tests for explotica.active.{container_scan, smtp_test, takeover,
subdomain_extended}: parsers of remote data must never crash or hang, reads
are bounded, failures of a requested check surface as notices, and nothing
mutates process-global socket / TLS defaults.

Everything here is offline: remote peers are either in-process fakes or
loopback servers started by the test. Fuzz loops use fixed seeds.
"""

from __future__ import annotations

import json
import random
import socket
import ssl
import threading
import time
import types

import pytest

from explotica.active import container_scan as C
from explotica.active import smtp_test as S
from explotica.active import subdomain_extended as SE
from explotica.active import takeover as T
from explotica.core import notices
from explotica.core.models import Host, Port
from explotica.safety_kit.safety import (
    Scope, get_active_scope, set_active_scope,
)

SEED = 0xE7A1


# ── fixtures ────────────────────────────────────────────────────────────────
@pytest.fixture(autouse=True)
def _clean_notices():
    notices.reset()
    yield
    notices.reset()


@pytest.fixture(autouse=True)
def _restore_scope():
    saved = get_active_scope()
    yield
    set_active_scope(saved)


def _levels(source: str) -> list[str]:
    return [n["level"] for n in notices.peek() if n["source"] == source]


def _messages(source: str) -> list[str]:
    return [n["message"] for n in notices.peek() if n["source"] == source]


# ── random JSON-ish values (wrong shapes on purpose) ────────────────────────
_KEYS = ["HostConfig", "Config", "Name", "Privileged", "PortBindings",
         "HostPort", "NetworkMode", "Memory", "ReadonlyRootfs", "Binds",
         "CapAdd", "User", "SecurityOpt", "Results", "Vulnerabilities",
         "Severity", "CVSS", "nvd", "redhat", "V3Score", "Title", "metadata",
         "spec", "containers", "image", "name", "namespace", "nodeName",
         "items", "Id", "RepoTags", "80/tcp", "ContainersRunning", "x"]
_LEAVES = [None, True, False, 0, -1, 2 ** 70, 1.5, float("inf"),
           float("nan"), "", "x", "/", "/etc:/x", "/var/run/docker.sock",
           "SYS_ADMIN", "ALL", "apparmor=x", "label=y", "80", "abc", "root",
           "\x00\xff‮", "9" * 60, "host", "CRITICAL", "HIGH", "7.5"]


def _rand_json(rng: random.Random, depth: int = 0):
    r = rng.random()
    if depth > 4 or r < 0.3:
        return rng.choice(_LEAVES)
    if r < 0.6:
        return [_rand_json(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {rng.choice(_KEYS): _rand_json(rng, depth + 1)
            for _ in range(rng.randrange(6))}


def _rand_container(rng: random.Random) -> dict:
    hc_keys = ["Privileged", "PortBindings", "NetworkMode", "Memory",
               "ReadonlyRootfs", "Binds", "CapAdd", "SecurityOpt"]
    hc = {k: _rand_json(rng, 2) for k in hc_keys if rng.random() < 0.7}
    if rng.random() < 0.3:
        hc["PortBindings"] = {"80/tcp": [rng.choice(
            [{"HostPort": rng.choice(_LEAVES)}, "x", None, 5])]}
    return {"HostConfig": rng.choice([hc, hc, _rand_json(rng, 3)]),
            "Config": rng.choice([{"User": rng.choice(_LEAVES)},
                                  _rand_json(rng, 3)]),
            "Name": rng.choice(_LEAVES)}


# ═════════════════════════════════ container_scan ══════════════════════════
def test_audit_container_cis_fuzz_never_raises():
    rng = random.Random(SEED)
    for i in range(4000):
        doc = _rand_container(rng) if i % 2 else _rand_json(rng)
        t0 = time.monotonic()
        out = C.audit_container_cis(doc)
        assert isinstance(out, list)
        assert time.monotonic() - t0 < 1.0


def test_audit_container_cis_wellformed_unchanged():
    out = C.audit_container_cis({
        "Name": "/web",
        "HostConfig": {"Privileged": True,
                       "PortBindings": {"80/tcp": [{"HostPort": "80"}]},
                       "NetworkMode": "host", "Binds": ["/etc:/x"],
                       "CapAdd": ["SYS_ADMIN"], "SecurityOpt": []},
        "Config": {"User": ""},
    })
    rules = sorted(f["rule"] for f in out)
    assert rules == sorted(["CIS Docker 5.4", "CIS Docker 5.7",
                            "CIS Docker 5.9", "CIS Docker 5.10",
                            "CIS Docker 5.12", "CIS Docker 5.13",
                            "CIS Docker 5.21", "CIS Docker 5.25",
                            "CIS Docker 5.28-29"])


def test_summarize_trivy_and_pod_summary_fuzz():
    rng = random.Random(SEED + 1)
    for _ in range(3000):
        doc = _rand_json(rng)
        if rng.random() < 0.5:
            doc = {"Results": [{"Vulnerabilities": [_rand_json(rng, 2)
                                                    for _ in range(3)]}]}
        assert isinstance(C.summarize_trivy_result(doc), dict)
        pod = C._pod_summary(_rand_json(rng))
        assert set(pod) == {"name", "namespace", "node", "images"}
        items = C._items(_rand_json(rng))
        assert items is None or isinstance(items, list)


class _FakeResp:
    def __init__(self, body: bytes, drip: float = 0.0):
        self._body = body
        self._pos = 0
        self._drip = drip

    def read1(self, n: int) -> bytes:
        if self._drip:
            time.sleep(self._drip)
            n = 1
        out = self._body[self._pos:self._pos + n]
        self._pos += len(out)
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fuzz_bodies(rng: random.Random, n: int):
    fixed = [b"", b"[" * 200_000, b'{"a":' * 100_000, b"1" * 50_000,
             b"NaN", b"Infinity", b"-Infinity", b"\xef\xbb\xbf{}",
             b"\xff\xfe{\x00}\x00", b"\x00" * 64, b'{"items": null}',
             b'{"items": 5}', b"[1, 2, 3]", b'"str"', b"null"]
    for body in fixed:
        yield body
    for _ in range(n):
        r = rng.random()
        if r < 0.3:
            yield bytes(rng.randrange(256) for _ in range(rng.randrange(200)))
        else:
            good = json.dumps(_rand_json(rng)).encode()
            if r < 0.6:
                yield good[:rng.randrange(len(good) + 1)]
            elif r < 0.8:
                b = bytearray(good)
                for _ in range(rng.randrange(1, 4)):
                    if b:
                        b[rng.randrange(len(b))] = rng.randrange(256)
                yield bytes(b)
            else:
                yield good


def test_docker_and_kube_fetchers_fuzz(monkeypatch):
    rng = random.Random(SEED + 2)
    current = {"body": b""}
    monkeypatch.setattr(C, "_urlopen",
                        lambda req, timeout, ctx=None: _FakeResp(current["body"]))
    count = 0
    for body in _fuzz_bodies(rng, 2500):
        current["body"] = body
        errs: list = []
        t0 = time.monotonic()
        v = C.docker_version("127.0.0.1", 2375, errors=errs)
        i = C.docker_info("127.0.0.1", 2376, use_tls=True, errors=errs)
        imgs = C.docker_list_images("127.0.0.1", errors=errs)
        cons = C.docker_list_containers("127.0.0.1", errors=errs)
        ins = C.docker_inspect_container("127.0.0.1", 2375, "../x?y#", errors=errs)
        kv = C.kube_apiserver_version("127.0.0.1")
        pods = C.kube_list_pods("127.0.0.1", errors=errs)
        kpods = C.kubelet_unauth_pods("127.0.0.1", errors=errs)
        assert v is None or isinstance(v, dict)
        assert i is None or isinstance(i, dict)
        assert ins is None or isinstance(ins, dict)
        assert kv is None or isinstance(kv, dict)
        for lst in (imgs, cons, pods, kpods):
            assert isinstance(lst, list)
        assert all(isinstance(p, str) and isinstance(r, str) for p, r in errs)
        assert time.monotonic() - t0 < 1.0, body[:40]
        count += 1
    assert count > 2500


def test_scan_host_containers_fuzz_end_to_end(monkeypatch):
    """Random daemon/apiserver answers of every shape through the full
    per-host pipeline: no exception, always a dict."""
    rng = random.Random(SEED + 3)
    monkeypatch.setattr(C, "is_docker_open", lambda *a, **k: rng.random() < 0.7)
    monkeypatch.setattr(C, "trivy_available", lambda: False)

    def fake_get_json(url, *, timeout, ctx=None, headers=None):
        r = rng.random()
        if r < 0.2:
            return None, rng.choice(["HTTP 500", "HTTP 403", "timeout",
                                     "invalid JSON"])
        if r < 0.5 and "/containers/json" in url:
            return [{"Id": rng.choice(_LEAVES)}, _rand_json(rng)], None
        if r < 0.6 and ("/pods" in url):
            return {"items": [_rand_json(rng) for _ in range(3)]}, None
        return _rand_json(rng), None

    monkeypatch.setattr(C, "_get_json", fake_get_json)
    ports = [Port(n) for n in (2375, 2376, 2377, 6443, 8443, 10250)]
    for _ in range(600):
        out = C.scan_host_containers("127.0.0.1", ports, timeout=0.1,
                                     run_trivy=False)
        assert isinstance(out, dict) and out["host"] == "127.0.0.1"


def test_docker_endpoint_failures_raise_notice(monkeypatch):
    monkeypatch.setattr(C, "is_docker_open", lambda *a, **k: True)
    monkeypatch.setattr(C, "trivy_available", lambda: False)
    monkeypatch.setattr(C, "_get_json",
                        lambda url, **k: (None, "HTTP 500"))
    out = C.scan_host_containers("127.0.0.1", [Port(2375)], timeout=0.1)
    assert out["docker"]["2375"]["image_count"] == 0
    assert "errors" in out["docker"]["2375"]
    msgs = _messages("container_scan")
    assert any("Docker API on port 2375" in m and "incomplete" in m
               for m in msgs)


def test_kube_auth_denied_is_not_a_failure(monkeypatch):
    monkeypatch.setattr(C, "_get_json", lambda url, **k: (None, "HTTP 403"))
    out = C.scan_host_containers("127.0.0.1", [Port(6443), Port(10250)],
                                 timeout=0.1)
    assert "kubernetes" not in out
    assert _levels("container_scan") == []


def test_kube_pod_listing_failure_is_reported(monkeypatch):
    def fake(url, **k):
        if url.endswith("/version"):
            return {"gitVersion": "v1.29.0"}, None
        return None, "timeout"
    monkeypatch.setattr(C, "_get_json", fake)
    out = C.scan_host_containers("127.0.0.1", [Port(6443)], timeout=0.1)
    assert out["kubernetes"]["6443"]["pods_error"] == "timeout"
    assert "warning" in _levels("container_scan")


def test_scan_hosts_containers_worker_crash_is_error_notice(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(C, "scan_host_containers", boom)
    hosts = [Host(ip="127.0.0.1", ports=[Port(2375)])]
    assert C.scan_hosts_containers(hosts) == {}
    assert _levels("container_scan") == ["error"]


def test_trivy_refuses_option_like_and_out_of_scope_images(monkeypatch):
    calls: list = []
    monkeypatch.setattr(C, "trivy_available", lambda: True)
    monkeypatch.setattr(C.subprocess, "run",
                        lambda *a, **k: calls.append(a) or types.SimpleNamespace(
                            returncode=1, stdout="", stderr=""))
    for bad in ("--output=/tmp/pwn", "-f", "a b", "x\ny", "", "a" * 600,
                "img;rm -rf /", "‮evil"):
        assert C.image_ref_problem(bad)
        assert C.scan_image_with_trivy(bad) is None
    assert calls == []

    set_active_scope(Scope.from_target("127.0.0.1"))
    images = [{"RepoTags": ["evil.example.net:5000/app:1", "--output=/x",
                            None, 7, "<none>:<none>"]}, "junk", None]
    scans: dict = {}
    C._trivy_images("127.0.0.1", images, scans, timeout=0.1)
    assert calls == [] and scans == {}
    levels = _levels("container_scan")
    assert "info" in levels and "warning" in levels


def test_tls_contexts_are_per_connection():
    before = ssl._create_default_https_context
    a, b = C._unverified_tls_context(), C._unverified_tls_context()
    assert a is not b and a.verify_mode == ssl.CERT_NONE
    assert ssl._create_default_https_context is before
    assert ssl.create_default_context().verify_mode == ssl.CERT_REQUIRED


# ── loopback HTTP fakes ─────────────────────────────────────────────────────
class _Loopback:
    """One-shot-per-connection TCP server on 127.0.0.1 driven by `handler`."""

    def __init__(self, handler):
        self.handler = handler
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(5)
            self.handler(conn, self.stop)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        self.srv.close()
        self.thread.join(2)


@pytest.fixture
def loopback():
    servers: list[_Loopback] = []

    def make(handler):
        s = _Loopback(handler)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


def _drain_request(conn):
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 65536:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def test_get_json_body_cap_on_real_socket(loopback, monkeypatch):
    def big(conn, stop):
        _drain_request(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                     b"Connection: close\r\n\r\n[" + b"0," * 50_000 + b"0]")
    srv = loopback(big)
    monkeypatch.setattr(C, "MAX_JSON_BODY", 4096)
    data, err = C._get_json(f"http://127.0.0.1:{srv.port}/images/json",
                            timeout=2)
    assert data is None and err == "response too large"


def test_get_json_drip_feed_hits_deadline(loopback, monkeypatch):
    def drip(conn, stop):
        _drain_request(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[")
        while not stop.is_set():
            conn.sendall(b"0,")
            time.sleep(0.05)
    srv = loopback(drip)
    monkeypatch.setattr(C, "_body_deadline",
                        lambda timeout: time.monotonic() + 0.5)
    t0 = time.monotonic()
    data, err = C._get_json(f"http://127.0.0.1:{srv.port}/version", timeout=2)
    assert data is None and err == "TimeoutError"
    assert time.monotonic() - t0 < 3


def test_is_docker_open_garbage_status_line(loopback):
    def garbage(conn, stop):
        _drain_request(conn)
        conn.sendall(b"\x16\x03\x01 not http at all\r\n\r\n")
    srv = loopback(garbage)
    assert C.is_docker_open("127.0.0.1", srv.port, timeout=2) is False


def test_redirect_off_scope_is_refused(loopback):
    hits = {"n": 0}

    def other(conn, stop):
        hits["n"] += 1
        _drain_request(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}")
    target = loopback(other)

    def redirector(conn, stop):
        _drain_request(conn)
        conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:"
                     + str(target.port).encode()
                     + b"/version\r\nContent-Length: 0\r\n"
                     b"Connection: close\r\n\r\n")
    src = loopback(redirector)
    set_active_scope(Scope.from_target("127.0.0.1"))
    data, err = C._get_json(f"http://127.0.0.1:{src.port}/version", timeout=2)
    assert data is None and err == "HTTP 302"
    assert hits["n"] == 0
    assert any(n["level"] == "info" and n["source"] == "container_scan"
               for n in notices.peek())


def test_same_host_redirect_still_followed(loopback):
    def final(conn, stop):
        _drain_request(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                     b'{"Version": "24.0"}')
    dst = loopback(final)

    def redirector(conn, stop):
        _drain_request(conn)
        conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:"
                     + str(dst.port).encode() + b"/v\r\nContent-Length: 0"
                     b"\r\nConnection: close\r\n\r\n")
    src = loopback(redirector)
    set_active_scope(Scope.from_target("127.0.0.1"))
    data, err = C._get_json(f"http://127.0.0.1:{src.port}/version", timeout=2)
    assert err is None and data == {"Version": "24.0"}


# ═════════════════════════════════ smtp_test ═══════════════════════════════
class _ScriptSock:
    """Fake socket that returns scripted recv() chunks; records close()."""

    def __init__(self, chunks, *, fail_send_at=None):
        self.chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed = False
        self.fail_send_at = fail_send_at

    def settimeout(self, t):
        pass

    def recv(self, n):
        if not self.chunks:
            raise socket.timeout("no more data")
        c = self.chunks.pop(0)
        if isinstance(c, BaseException):
            raise c
        return c[:n]

    def sendall(self, data):
        if self.fail_send_at is not None and len(self.sent) >= self.fail_send_at:
            raise ConnectionResetError("peer reset")
        self.sent.append(data)

    def close(self):
        self.closed = True


def _patch_smtp_connect(monkeypatch, sock):
    """Point smtp_test's socket.create_connection at a fake (module-local
    patch — the real socket module is left alone)."""
    monkeypatch.setattr(S, "socket", types.SimpleNamespace(
        create_connection=lambda *a, **k: sock, timeout=socket.timeout,
        socket=socket.socket))


def test_read_response_fuzz():
    rng = random.Random(SEED + 4)
    for _ in range(4000):
        chunks = []
        for _ in range(rng.randrange(6)):
            r = rng.random()
            if r < 0.4:
                chunks.append(bytes(rng.randrange(256)
                                    for _ in range(rng.randrange(1, 300))))
            elif r < 0.7:
                code = rng.choice([b"220", b"250", b"502", b"2x0", b"", b"25"])
                chunks.append(code + rng.choice([b" ", b"-", b""])
                              + b"text" + rng.choice([b"\r\n", b"\n", b""]))
            elif r < 0.8:
                chunks.append(b"")
            else:
                chunks.append(OSError("reset"))
        t0 = time.monotonic()
        out = S._read_response(_ScriptSock(chunks), timeout=0.2)
        assert isinstance(out, str)
        assert len(out.encode("utf-8", "replace")) <= 3 * S.MAX_REPLY_BYTES
        assert time.monotonic() - t0 < 1.0


def test_read_response_lf_only_and_bare_code_terminate():
    assert S._read_response(_ScriptSock([b"220 hi\n", b"never read"])) \
        == "220 hi\n"
    assert S._read_response(_ScriptSock([b"250\r\n", b"never read"])) \
        == "250\r\n"
    multi = S._read_response(_ScriptSock([b"250-a\r\n250-b\r\n", b"250 c\r\n"]))
    assert multi == "250-a\r\n250-b\r\n250 c\r\n"


def test_read_response_byte_cap():
    flood = [b"250-" + b"x" * 1000 + b"\r\n"] * 100
    out = S._read_response(_ScriptSock(flood), timeout=1)
    assert len(out) <= S.MAX_REPLY_BYTES


def test_read_response_drip_feed_deadline(loopback):
    def drip(conn, stop):
        while not stop.is_set():
            conn.sendall(b"2")
            time.sleep(0.03)
    srv = loopback(drip)
    s = socket.create_connection(("127.0.0.1", srv.port), timeout=2)
    try:
        t0 = time.monotonic()
        out = S._read_response(s, timeout=0.2)
        elapsed = time.monotonic() - t0
    finally:
        s.close()
    assert out.startswith("2")
    assert elapsed < 1.5


def _smtp_server(script):
    """Handler: greet, then answer each command line via script(cmd)."""
    def handler(conn, stop):
        conn.sendall(b"220 fake ESMTP\r\n")
        buf = b""
        while not stop.is_set():
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
            while b"\r\n" in buf:
                line, buf = buf.split(b"\r\n", 1)
                reply = script(line.decode())
                if reply is None:          # drop the connection
                    conn.shutdown(socket.SHUT_RDWR)
                    return
                conn.sendall(reply)
    return handler


def test_open_relay_result_survives_reset_after_rcpt(loopback):
    def script(cmd):
        if cmd.startswith("RSET"):
            return None
        return b"250 ok\r\n"
    srv = loopback(_smtp_server(script))
    r = S.test_open_relay("127.0.0.1", srv.port, timeout=2)
    assert r is not None and r["finding"] == "OPEN_RELAY"


def test_open_relay_connection_refused_is_error_notice():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                   # nothing listens here now
    assert S.test_open_relay("127.0.0.1", port, timeout=1) is None
    assert _levels("smtp_audit") == ["error"]


def test_open_relay_no_greeting_is_warning_and_closes(monkeypatch):
    sock = _ScriptSock([b"\x16\x03\x01garbage"])
    _patch_smtp_connect(monkeypatch, sock)
    assert S.test_open_relay("192.0.2.1", 465, timeout=0.1) is None
    assert sock.closed
    assert _levels("smtp_audit") == ["warning"]


def test_open_relay_send_failure_closes_socket(monkeypatch):
    sock = _ScriptSock([b"220 hi\r\n"], fail_send_at=0)
    _patch_smtp_connect(monkeypatch, sock)
    assert S.test_open_relay("192.0.2.1", 25, timeout=0.1) is None
    assert sock.closed
    assert _levels("smtp_audit") == ["error"]


def test_vrfy_reset_mid_enumeration_is_contained(monkeypatch):
    chunks = [b"220 hi\r\n", b"250 ok\r\n", b"250 <a@x>\r\n", b"250 <b@x>\r\n",
              b"250 root\r\n"]
    sock = _ScriptSock(chunks, fail_send_at=4)  # EHLO, VRFY, EXPN, VRFY ok
    _patch_smtp_connect(monkeypatch, sock)
    r = S.vrfy_expn_enum("192.0.2.1", 25, usernames=["root", "admin"],
                         timeout=0.1)
    assert r["vrfy_enabled"] is True and r["error"] == "connection_lost"
    assert r["incomplete"] is True
    assert sock.closed
    assert "warning" in _levels("smtp_audit")


def test_vrfy_reset_before_probes_has_no_verdict(monkeypatch):
    sock = _ScriptSock([b"220 hi\r\n", b"250 ok\r\n"], fail_send_at=1)
    _patch_smtp_connect(monkeypatch, sock)
    r = S.vrfy_expn_enum("192.0.2.1", 25, timeout=0.1)
    assert r == {"error": "connection_lost"}
    assert _levels("smtp_audit") == ["error"]


def test_vrfy_silent_server_flags_unreliable_verdict(monkeypatch):
    sock = _ScriptSock([b"220 hi\r\n", b"250 ok\r\n"])   # then silence
    _patch_smtp_connect(monkeypatch, sock)
    S.vrfy_expn_enum("192.0.2.1", 25, usernames=["root"], timeout=0.05)
    assert any("unreliable" in m for m in _messages("smtp_audit"))


def test_audit_smtp_isolates_unexpected_errors(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setattr(S, "test_open_relay", boom)
    monkeypatch.setattr(S, "vrfy_expn_enum", boom)
    assert S.audit_smtp("192.0.2.1", 25) == {}
    assert _levels("smtp_audit") == ["error", "error"]


def test_smtp_sessions_fuzz(monkeypatch):
    """Random server byte streams through both SMTP tests: no exception,
    socket always closed."""
    rng = random.Random(SEED + 5)
    for i in range(800):
        chunks = []
        for _ in range(rng.randrange(12)):
            r = rng.random()
            if r < 0.5:
                chunks.append(rng.choice([b"220 x\r\n", b"250 ok\r\n",
                                          b"502 no\r\n", b"252 eh\r\n",
                                          b"250-a\r\n250 b\r\n", b"550 no\n"]))
            elif r < 0.8:
                chunks.append(bytes(rng.randrange(256)
                                    for _ in range(rng.randrange(1, 64))))
            else:
                chunks.append(rng.choice([OSError("x"), socket.timeout()]))
        sock = _ScriptSock(chunks, fail_send_at=rng.choice([None, 0, 2, 5]))
        _patch_smtp_connect(monkeypatch, sock)
        if i % 2:
            S.test_open_relay("192.0.2.1", 25, timeout=0.02)
        else:
            out = S.vrfy_expn_enum("192.0.2.1", 25, usernames=["a", "b"],
                                   timeout=0.02)
            assert isinstance(out, dict)
        assert sock.closed


# ═════════════════════════════════ takeover ════════════════════════════════
def test_resolve_cname_survives_dns_parser_crash(monkeypatch):
    from explotica.enrich import dns_enum

    def boom(*a, **k):
        raise IndexError("index out of range")
    monkeypatch.setattr(dns_enum, "_query", boom)
    assert T._resolve_cname("a.example.test", "127.0.0.1", 0.1) is None
    assert _levels("check_takeover") == ["warning"]


def test_resolve_cname_fuzz_real_dns_parser(monkeypatch):
    """Random / truncated / pointer-mangled DNS replies through the real
    dns_enum._query parser via _resolve_cname — never raises."""
    from explotica.enrich import dns_enum
    rng = random.Random(SEED + 6)
    box = {"data": b""}

    class FakeUDP:
        def __init__(self, *a, **k):
            pass

        def settimeout(self, t):
            pass

        def sendto(self, *a):
            pass

        def recvfrom(self, n):
            return box["data"][:n], ("127.0.0.1", 53)

        def close(self):
            pass

    monkeypatch.setattr(dns_enum, "socket", types.SimpleNamespace(
        socket=FakeUDP, AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM,
        timeout=socket.timeout))
    for _ in range(5000):
        n = rng.randrange(0, 160)
        data = bytearray(rng.randrange(256) for _ in range(n))
        if n >= 12 and rng.random() < 0.7:
            data[6:8] = bytes([0, rng.randrange(1, 6)])
        if n and rng.random() < 0.3:
            data[-1] = 0xC0                    # dangling compression pointer
        box["data"] = bytes(data)
        t0 = time.monotonic()
        out = T._resolve_cname("a.example.test", "127.0.0.1", 0.1)
        assert out is None or isinstance(out, str)
        assert time.monotonic() - t0 < 1.0


def _patch_takeover_connect(monkeypatch, port):
    real = socket.create_connection
    monkeypatch.setattr(T, "socket", types.SimpleNamespace(
        create_connection=lambda addr, timeout=None: real(
            ("127.0.0.1", port), timeout=timeout),
        timeout=socket.timeout, socket=socket.socket))


def test_http_get_drip_feed_deadline(loopback, monkeypatch):
    def drip(conn, stop):
        _drain_request(conn)
        while not stop.is_set():
            conn.sendall(b"x")
            time.sleep(0.03)
    srv = loopback(drip)
    _patch_takeover_connect(monkeypatch, srv.port)
    t0 = time.monotonic()
    body = T._http_get("sub.example.test", timeout=0.2)
    assert body and body.startswith(b"x")
    assert time.monotonic() - t0 < 1.5


def test_http_get_body_cap(loopback, monkeypatch):
    def flood(conn, stop):
        _drain_request(conn)
        try:
            while not stop.is_set():
                conn.sendall(b"A" * 65536)
        except OSError:
            pass
    srv = loopback(flood)
    _patch_takeover_connect(monkeypatch, srv.port)
    body = T._http_get("sub.example.test", timeout=1)
    assert body is not None
    assert len(body) <= T.MAX_BODY_BYTES + 8192


def test_http_get_tls_handshake_failure_returns_none(loopback, monkeypatch):
    def plain(conn, stop):
        conn.recv(4096)
        conn.sendall(b"HTTP/1.0 200 OK\r\n\r\nnot tls")
    srv = loopback(plain)
    _patch_takeover_connect(monkeypatch, srv.port)
    assert T._http_get("sub.example.test", tls=True, timeout=1) is None


def test_http_get_unencodable_host_returns_none():
    assert T._http_get("a" * 70 + ".example.test", timeout=0.1) is None


def test_check_subdomains_worker_crash_is_error_notice(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(T, "check_subdomain", boom)
    assert T.check_subdomains(["a.example.test", "b.example.test"]) == []
    assert _levels("check_takeover") == ["error"]
    n = [x for x in notices.peek() if x["source"] == "check_takeover"][0]
    assert n["count"] == 2


# ═════════════════════════════ subdomain_extended ══════════════════════════
def _fake_resolver(found: dict, *, transient: set = frozenset()):
    def gethostbyname(name):
        name.encode("idna")                   # raises UnicodeError like real
        if name in transient:
            raise socket.gaierror(socket.EAI_AGAIN, "temporary failure")
        if name in found:
            return found[name]
        raise socket.gaierror(socket.EAI_NONAME, "not found")
    return gethostbyname


def _patch_resolver(monkeypatch, fn):
    monkeypatch.setattr(SE, "socket", types.SimpleNamespace(
        gethostbyname=fn, gaierror=socket.gaierror))


def test_enum_does_not_touch_global_default_timeout(monkeypatch):
    _patch_resolver(monkeypatch,
                        _fake_resolver({"www.example.test": "10.0.0.1"}))
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(7.0)
    try:
        r = SE.enumerate_subdomains("example.test", wordlist=["www", "x"],
                                    include_permutations=False, timeout=0.5)
        assert socket.getdefaulttimeout() == 7.0
    finally:
        socket.setdefaulttimeout(old)
    assert r["discovered"] == [{"subdomain": "www.example.test",
                                "ip": "10.0.0.1"}]
    assert r["total_tested"] == 2 and "lookup_failures" not in r
    assert notices.peek() == []


def test_enum_skips_invalid_labels_instead_of_crashing(monkeypatch):
    _patch_resolver(monkeypatch,
                        _fake_resolver({"ok.example.test": "10.0.0.2"}))
    r = SE.enumerate_subdomains(
        "example.test", wordlist=["a..b", "x" * 70, "ok", ""],
        include_permutations=True, timeout=0.5)
    assert {"subdomain": "ok.example.test", "ip": "10.0.0.2"} in r["discovered"]
    assert r["invalid_candidates"] >= 3
    assert "info" in _levels("subdomain_enum")


def test_enum_transient_resolver_errors_are_reported(monkeypatch):
    _patch_resolver(monkeypatch, _fake_resolver(
        {}, transient={"mail.example.test", "api.example.test"}))
    r = SE.enumerate_subdomains("example.test", wordlist=["mail", "api", "x"],
                                include_permutations=False, timeout=0.5)
    assert r["lookup_failures"] == 2
    assert _levels("subdomain_enum") == ["warning"]


def test_enum_hung_resolver_aborts_quickly(monkeypatch):
    release = threading.Event()

    def hang(name):
        release.wait(10)
        raise socket.gaierror(socket.EAI_NONAME, "late")
    _patch_resolver(monkeypatch, hang)
    t0 = time.monotonic()
    try:
        r = SE.enumerate_subdomains("example.test", timeout=0.02,
                                    include_permutations=True)
    finally:
        release.set()
    assert time.monotonic() - t0 < 5
    assert r["aborted"] is True
    assert r["total_tested"] <= SE.MAX_CONSECUTIVE_FAILURES
    assert "error" in _levels("subdomain_enum")
    deadline = time.monotonic() + 5
    while SE._stuck_count() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert SE._stuck_count() == 0


def test_wildcard_detect_uses_bounded_resolver(monkeypatch):
    _patch_resolver(monkeypatch, lambda n: "10.9.9.9")
    assert SE.detect_wildcard_dns("example.test", timeout=0.5) is True
    _patch_resolver(monkeypatch, _fake_resolver({}))
    assert SE.detect_wildcard_dns("example.test", timeout=0.5) is False
    _patch_resolver(monkeypatch,
                        lambda n: (_ for _ in ()).throw(OSError("boom")))
    assert SE.detect_wildcard_dns("example.test", timeout=0.5) is False


def test_permute_and_resolve_fuzz(monkeypatch):
    rng = random.Random(SEED + 7)
    alphabet = "abc-._é‮0 \x00" + "x" * 5
    _patch_resolver(monkeypatch, _fake_resolver({}))
    for _ in range(1500):
        seeds = ["".join(rng.choice(alphabet)
                         for _ in range(rng.randrange(0, 80)))
                 for _ in range(rng.randrange(1, 3))]
        for cand in SE.permute_subdomains(seeds, max_permutations_per_seed=3):
            status, ip = SE._resolve(cand + ".example.test", 0.5)
            assert status in (SE.FOUND, SE.NOT_FOUND, SE.FAILED,
                              SE.TIMED_OUT, SE.INVALID)
