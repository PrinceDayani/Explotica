"""Database credentialed fingerprinting — Phase 53b.

For each detected database port, identify the product+version and (if creds
provided) run a `SELECT version()`-equivalent query. Maps the resulting
version string to NVD CPE for CVE lookup.

Closes part of the Nessus auth-scanning matrix:
  MSSQL / MySQL / MariaDB / PostgreSQL / Oracle / MongoDB / Redis / Memcached /
  Elasticsearch / CouchDB / InfluxDB / Cassandra

Three modes per database:
  1. UNAUTH passive: read pre-auth handshake (most DBs leak version here)
  2. UNAUTH active: send a no-auth query (Redis INFO, ES GET /, etc.)
  3. AUTH (if creds): execute SELECT VERSION() or equivalent

Each adapter is independent — if pymysql isn't installed, we fall back to
the protocol-level handshake parser. This keeps the dep surface optional.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from ..core.constants import USER_AGENT
from ..core.models import Port

log = logging.getLogger(__name__)

_NOTICE_SOURCE = "db_fingerprint"
# Hard caps on what a (possibly hostile) server can make us buffer.
_MAX_HTTP_BODY = 1 * 1024 * 1024      # ES / CouchDB root documents are < 4 KiB
_MAX_REDIS_INFO = 4096                 # matches the historical INFO read cap


def _notice(message: str, level: str = "warning",
            target: Optional[str] = None) -> None:
    try:
        from ..core.notices import add_notice
        add_notice(_NOTICE_SOURCE, message, level, target=target)
    except Exception:  # noqa: BLE001 — reporting must never break a probe
        pass


def _close_quietly(obj) -> None:
    if obj is None:
        return
    try:
        obj.close()
    except Exception:  # noqa: BLE001
        pass


def _recv_until(sock: socket.socket, *, cap: int, deadline: float,
                stop: Optional[bytes] = None, chunk: int = 2048) -> bytes:
    """recv() until EOF, `cap` bytes, `stop` marker, or the overall deadline.

    The per-recv socket timeout alone lets a slow-drip server keep us here
    indefinitely; `deadline` (time.monotonic()) bounds the whole loop.
    """
    data = bytearray()
    while len(data) < cap:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            part = sock.recv(min(chunk, cap - len(data)))
        except socket.timeout:
            break
        if not part:
            break
        data += part
        if stop is not None and stop in data:
            break
    return bytes(data)


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow HTTP redirects only to hosts inside the declared scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            new_host = urllib.parse.urlsplit(newurl).hostname or ""
        except ValueError:
            new_host = ""
        old_host = urllib.parse.urlsplit(req.full_url).hostname or ""
        if new_host and new_host != old_host:
            from ..safety_kit.safety import in_scope
            if not in_scope(new_host):
                _notice("skipped HTTP redirect to out-of-scope host "
                        + new_host, "info", target=old_host or None)
                raise urllib.error.HTTPError(
                    newurl, code, "redirect to out-of-scope host refused",
                    headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get(req: urllib.request.Request, *, timeout: float,
              context=None, cap: int = _MAX_HTTP_BODY):
    """GET with a scope-checked redirect policy and a capped body read.

    Returns (headers, body_bytes, truncated).
    """
    handlers: list = [_ScopedRedirectHandler()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read(cap + 1)
        headers = resp.headers
    truncated = len(body) > cap
    return headers, body[:cap], truncated


# ── MySQL / MariaDB ──────────────────────────────────────────────────────
def fingerprint_mysql(host: str, port: int = 3306,
                       timeout: float = 4.0,
                       username: Optional[str] = None,
                       password: Optional[str] = None,
                       database: str = "") -> Optional[dict]:
    """MySQL/MariaDB fingerprinter.

    Phase 61: now prefers the full native protocol implementation from
    mysql_protocol.deep_fingerprint (handshake + capability negotiation +
    auth + COM_QUERY + SHOW GRANTS). Falls back to the minimal handshake
    parser below ONLY if the deep path fails (e.g. import error).
    """
    # Try the full protocol path first
    try:
        from ..protocols.mysql_protocol import deep_fingerprint as _deep
        result = _deep(host, port=port, timeout=timeout,
                        username=username, password=password,
                        database=database)
        if result and result.get("server_version"):
            return result
    except ImportError:
        log.debug("mysql_protocol unavailable; using minimal fallback")
    except Exception as e:  # noqa: BLE001
        log.warning("mysql_protocol.deep_fingerprint %s:%d crashed: %s; "
                    "falling back to handshake-only", host, port, e)
        _notice("MySQL deep fingerprint crashed (" + type(e).__name__
                + "); fell back to handshake-only parsing", "warning",
                target=host)

    # Fallback — minimal handshake parser (no auth, no query)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(256)
    except (socket.timeout, OSError) as e:
        log.debug("mysql fingerprint %s:%d failed: %s", host, port, e)
        return None
    if not data or len(data) < 6:
        return None
    # Bytes 0-2: little-endian packet length (not needed); byte 3: sequence id
    if data[4] != 10:  # protocol version
        return None
    # Find null terminator after byte 5 → version string
    end = data.find(b"\x00", 5)
    if end < 6:
        return None
    version_raw = data[5:end].decode("utf-8", "replace")
    # MariaDB marker: "5.5.5-10.x.x-MariaDB" or "10.x.x-MariaDB-..."
    product = "mariadb" if "MariaDB" in version_raw else "mysql"
    version_clean = re.split(r"[-+]", version_raw)[0]
    out = {
        "product": product,
        "version_raw": version_raw,
        "version": version_clean,
        "auth_used": False,
        "cpe_vendor": "mariadb" if product == "mariadb" else "oracle",
        "cpe_product": product,
    }
    # If creds given, try to actually log in + run SELECT VERSION()
    if username and password:
        conn = None
        try:
            import pymysql  # type: ignore
            conn = pymysql.connect(
                host=host, port=port, user=username, password=password,
                connect_timeout=timeout, read_timeout=timeout,
                write_timeout=timeout,
            )
            cur = conn.cursor()
            cur.execute("SELECT VERSION()")
            row = cur.fetchone()
            if row:
                out["version_authoritative"] = row[0]
                out["auth_used"] = True
            cur.execute("SELECT current_user(), @@hostname, @@version_comment")
            row = cur.fetchone()
            if row:
                out["auth_user"] = row[0]
                out["server_hostname"] = row[1]
                out["build_comment"] = row[2]
        except ImportError:
            log.debug("pymysql not installed — skipping auth phase")
            _notice("pymysql not installed — MySQL authenticated "
                    "fingerprint skipped (handshake data only)", "warning",
                    target=host)
        except Exception as e:  # noqa: BLE001
            out["auth_error"] = str(e)
        finally:
            _close_quietly(conn)
    return out


# ── PostgreSQL ───────────────────────────────────────────────────────────
def fingerprint_postgres(host: str, port: int = 5432,
                          timeout: float = 4.0,
                          username: Optional[str] = None,
                          password: Optional[str] = None,
                          database: str = "postgres") -> Optional[dict]:
    """PostgreSQL. Pre-auth: send a startup packet with a bogus user and
    parse the error response — PG often leaks version in the error message.

    Auth path: use psycopg2 → SELECT version() if available.
    """
    out: dict = {"product": "postgresql"}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Send a SSLRequest first to detect TLS-required
            sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
            resp = sock.recv(1)
            if resp == b"S":
                out["tls_supported"] = True
            elif resp == b"N":
                out["tls_supported"] = False
            # Send startup packet (protocol 3.0) with user=explotica_probe
    except (socket.timeout, OSError) as e:
        log.debug("postgres pre-auth %s:%d failed: %s", host, port, e)
        return None

    if username and password:
        conn = None
        try:
            import psycopg2  # type: ignore
            # libpq treats connect_timeout=0 as "wait forever" — never pass 0.
            conn = psycopg2.connect(
                host=host, port=port, user=username, password=password,
                dbname=database, connect_timeout=max(1, int(timeout)),
            )
            cur = conn.cursor()
            cur.execute("SELECT version()")
            row = cur.fetchone()
            if row:
                out["version_authoritative"] = row[0]
                # "PostgreSQL 14.10 on x86_64-pc-linux-gnu..."
                m = re.search(r"PostgreSQL\s+(\S+)", row[0])
                if m:
                    out["version"] = m.group(1)
                out["auth_used"] = True
            cur.execute("SELECT current_user, current_database()")
            row = cur.fetchone()
            if row:
                out["auth_user"] = row[0]
                out["current_database"] = row[1]
            # Pull installed extensions for additional surface
            cur.execute("SELECT extname, extversion FROM pg_extension")
            out["extensions"] = [{"name": r[0], "version": r[1]}
                                  for r in cur.fetchall()]
        except ImportError:
            log.debug("psycopg2 not installed — skipping auth phase")
            _notice("psycopg2 not installed — PostgreSQL authenticated "
                    "fingerprint skipped", "warning", target=host)
        except Exception as e:  # noqa: BLE001
            out["auth_error"] = str(e)
        finally:
            _close_quietly(conn)

    if not out.get("version") and not out.get("tls_supported"):
        return None  # Got no useful data
    out["cpe_vendor"] = "postgresql"
    out["cpe_product"] = "postgresql"
    return out


# ── MSSQL ────────────────────────────────────────────────────────────────
def fingerprint_mssql(host: str, port: int = 1433,
                       timeout: float = 4.0,
                       username: Optional[str] = None,
                       password: Optional[str] = None,
                       database: str = "master") -> Optional[dict]:
    """MSSQL fingerprinter.

    Phase 61: prefers full TDS 7.4 implementation from
    mssql_protocol.deep_fingerprint (PRELOGIN + TLS upgrade + LOGIN7 +
    token stream parsing). Falls back to the minimal pre-login byte scan
    only on failure.
    """
    # Full protocol path
    try:
        from ..protocols.mssql_protocol import deep_fingerprint as _deep
        result = _deep(host, port=port, timeout=timeout,
                        username=username, password=password,
                        database=database)
        if result and result.get("version"):
            return result
    except ImportError:
        log.debug("mssql_protocol unavailable; using minimal fallback")
    except Exception as e:  # noqa: BLE001
        log.warning("mssql_protocol.deep_fingerprint %s:%d crashed: %s; "
                    "falling back to pre-login scan", host, port, e)
        _notice("MSSQL deep fingerprint crashed (" + type(e).__name__
                + "); fell back to pre-login parsing", "warning",
                target=host)

    # Fallback — minimal pre-login byte scan
    # Build minimal pre-login packet
    options = b"\x00\x00\x1a\x00\x06\xff"  # version option, length 6, end mark
    payload = options + b"\x09\x00\x00\x00\x00\x00\x00"  # placeholder version bytes
    header = struct.pack(">BBHHBB",
                          0x12, 0x01, 8 + len(payload), 0x0000, 0x00, 0x00)
    pkt = header + payload
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(pkt)
            resp = sock.recv(512)
    except (socket.timeout, OSError) as e:
        log.debug("mssql pre-login %s:%d failed: %s", host, port, e)
        return None
    if len(resp) < 11 or resp[0] != 0x04:  # TDS Response packet type
        return None
    # Find the version option block (option type 0x00, then offset+length)
    # The first byte after the header is the option list start
    out: dict = {"product": "mssql"}
    out.update(_parse_prelogin_version(resp))

    if username and password:
        conn = None
        try:
            import pymssql  # type: ignore
            conn = pymssql.connect(server=host, port=port,
                                     user=username, password=password,
                                     timeout=max(1, int(timeout)),
                                     login_timeout=max(1, int(timeout)))
            cur = conn.cursor()
            cur.execute("SELECT @@VERSION")
            row = cur.fetchone()
            if row:
                out["version_authoritative"] = row[0]
                out["auth_used"] = True
            cur.execute("SELECT SUSER_NAME(), @@SERVERNAME, DB_NAME()")
            row = cur.fetchone()
            if row:
                out["auth_user"] = row[0]
                out["server_name"] = row[1]
                out["database"] = row[2]
        except ImportError:
            log.debug("pymssql not installed — skipping auth phase")
            _notice("pymssql not installed — MSSQL authenticated "
                    "fingerprint skipped (pre-login data only)", "warning",
                    target=host)
        except Exception as e:  # noqa: BLE001
            out["auth_error"] = str(e)
        finally:
            _close_quietly(conn)

    if not out.get("version"):
        return None
    out["cpe_vendor"] = "microsoft"
    out["cpe_product"] = "sql_server"
    return out


def _parse_prelogin_version(resp: bytes) -> dict:
    """Scan a TDS PRELOGIN response for the VERSION option.

    Every offset/length comes from the server, so each is bounds-checked;
    an unparseable reply yields {} rather than an exception.
    """
    out: dict = {}
    # Parse version — bytes [major][minor][build_high][build_low][build_revision]
    # Locate by scanning for an "option type 0x00" entry
    body = resp[8:]
    for i in range(len(body) - 5):
        if body[i] != 0x00:
            continue
        # Next 4 bytes: offset (big-endian short) + length
        offset = (body[i + 1] << 8) | body[i + 2]
        length = (body[i + 3] << 8) | body[i + 4]
        if length < 6:
            continue
        version_bytes = body[offset:offset + 6]
        if len(version_bytes) < 4:
            continue        # offset points past the end of the reply
        major, minor, build = (
            version_bytes[0],
            version_bytes[1],
            (version_bytes[2] << 8) | version_bytes[3],
        )
        out["version_raw"] = f"{major}.{minor}.{build}"
        out["version"] = f"{major}.{minor}.{build}"
        out["product_friendly"] = _mssql_friendly_name(major, minor)
        break
    return out


def _mssql_friendly_name(major: int, minor: int) -> str:
    return {
        (8, 0): "SQL Server 2000",
        (9, 0): "SQL Server 2005",
        (10, 0): "SQL Server 2008",
        (10, 50): "SQL Server 2008 R2",
        (11, 0): "SQL Server 2012",
        (12, 0): "SQL Server 2014",
        (13, 0): "SQL Server 2016",
        (14, 0): "SQL Server 2017",
        (15, 0): "SQL Server 2019",
        (16, 0): "SQL Server 2022",
    }.get((major, minor), f"SQL Server {major}.{minor}")


# ── Oracle (TNS listener) ────────────────────────────────────────────────
def fingerprint_oracle(host: str, port: int = 1521,
                        timeout: float = 4.0) -> Optional[dict]:
    """Oracle TNS listener. Send a TNS CONNECT packet — server replies with
    a REFUSE/ACCEPT containing version info."""
    # Minimal TNS CONNECT packet
    pkt = (b"\x00\x57\x00\x00\x01\x00\x00\x00"  # header
           b"\x01\x39\x01\x2c\x0c\x41\x20\x00"  # connect
           b"\xff\xff\x4f\x98\x00\x00\x01\x00"
           b"\x00\x2e\x00\x29\x00\x00\x00\x00"
           b"\x04\x00\x00\x00\x00\x00\x00\x00"
           b"\x00\x00\x00\x00"
           b"(CONNECT_DATA=(COMMAND=VERSION))")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(pkt)
            resp = sock.recv(2048)
    except (socket.timeout, OSError) as e:
        log.debug("oracle TNS %s:%d failed: %s", host, port, e)
        return None
    if not resp or b"TNS" not in resp:
        return None
    # Try to extract VSNNUM / TIME_INFO / VERSION strings
    m = re.search(rb"VERSION\s*=\s*(\d+\.\d+\.\d+\.\d+\.\d+)", resp)
    if not m:
        m = re.search(rb"(\d+\.\d+\.\d+\.\d+\.\d+)", resp)
    if not m:
        return None
    version = m.group(1).decode("utf-8", "replace")
    return {
        "product": "oracle_database",
        "version": version,
        "version_raw": version,
        "cpe_vendor": "oracle",
        "cpe_product": "database_server",
    }


# ── MongoDB ──────────────────────────────────────────────────────────────
def fingerprint_mongodb(host: str, port: int = 27017,
                         timeout: float = 4.0,
                         username: Optional[str] = None,
                         password: Optional[str] = None) -> Optional[dict]:
    """MongoDB. Send an OP_QUERY for {buildInfo: 1} on admin.$cmd — works
    without auth on misconfigured deployments (the famous MongoDB CVE pattern)."""
    out: dict = {"product": "mongodb"}
    # Try the pymongo path first
    client = None
    try:
        import pymongo  # type: ignore
        if username and password:
            uri = f"mongodb://{username}:{password}@{host}:{port}/admin"
        else:
            uri = f"mongodb://{host}:{port}/"
        timeout_ms = max(1, int(timeout * 1000))
        # directConnection: never follow the replica-set host list the server
        # advertises (those hosts were not given to us / may be out of scope).
        # connect/socket timeouts: pymongo's default socketTimeoutMS is None
        # (block forever) once a server has been selected.
        client = pymongo.MongoClient(uri, serverSelectionTimeoutMS=timeout_ms,
                                     connectTimeoutMS=timeout_ms,
                                     socketTimeoutMS=timeout_ms,
                                     directConnection=True)
        info = client.admin.command("buildInfo")
        if not isinstance(info, dict):
            info = {}
        version = info.get("version", "")
        out["version"] = version if isinstance(version, str) else str(version)
        out["version_raw"] = out["version"]
        out["modules"] = info.get("modules", [])
        openssl = info.get("openssl")
        out["openssl"] = (openssl.get("running", "")
                          if isinstance(openssl, dict) else "")
        out["auth_used"] = bool(username and password)
        # List databases — if we got this far without auth on a prod DB, that's a finding
        out["databases"] = client.list_database_names()
    except ImportError:
        # Raw protocol fallback — send OP_QUERY directly
        log.debug("pymongo not installed; trying raw protocol")
        try:
            # Build OP_QUERY for admin.$cmd.findOne({buildInfo:1})
            collection = b"admin.$cmd\x00"
            query_doc = (b"\x13\x00\x00\x00"  # doc length
                          b"\x10buildInfo\x00\x01\x00\x00\x00"  # int32 buildInfo=1
                          b"\x00")
            body = (b"\x00\x00\x00\x00"  # flags
                     + collection
                     + b"\x00\x00\x00\x00"  # skip
                     + b"\x01\x00\x00\x00"  # return 1
                     + query_doc)
            header = struct.pack("<iiii",
                                  16 + len(body),  # total length
                                  1,               # request ID
                                  0,               # response_to
                                  2004)            # OP_QUERY
            with socket.create_connection((host, port),
                                          timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(header + body)
                resp = sock.recv(4096)
            if resp and b"version" in resp:
                m = re.search(rb"version\x00.{4}(\d+\.\d+\.\d+)", resp)
                if m:
                    out["version"] = m.group(1).decode("utf-8", "replace")
                    out["version_raw"] = out["version"]
        except (socket.timeout, OSError) as e:
            log.debug("mongodb raw protocol failed: %s", e)
            return None
    except Exception as e:  # noqa: BLE001
        log.debug("mongodb auth/connect failed: %s", e)
        if not out.get("version"):
            return None
        out["auth_error"] = str(e)
    finally:
        _close_quietly(client)

    if not out.get("version"):
        return None
    out["cpe_vendor"] = "mongodb"
    out["cpe_product"] = "mongodb"
    return out


# ── Redis ────────────────────────────────────────────────────────────────
def fingerprint_redis(host: str, port: int = 6379,
                       timeout: float = 4.0,
                       password: Optional[str] = None) -> Optional[dict]:
    """Redis. Send 'INFO server' — no auth needed if Redis is misconfigured.
    With password, AUTH first."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if password:
                auth_cmd = (
                    f"*2\r\n$4\r\nAUTH\r\n${len(password)}\r\n{password}\r\n"
                )
                sock.sendall(auth_cmd.encode())
                sock.recv(128)  # +OK or -ERR
            sock.sendall(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")
            # Bounded read: byte cap AND an overall deadline (a slow-drip
            # server could otherwise keep each recv just under `timeout`).
            data = _recv_until(sock, cap=_MAX_REDIS_INFO,
                               deadline=time.monotonic() + 2 * timeout,
                               stop=b"\r\n\r\n")
    except (socket.timeout, OSError) as e:
        log.debug("redis %s:%d failed: %s", host, port, e)
        return None
    if not data:
        return None
    text = data.decode("utf-8", "replace")
    if "NOAUTH" in text:
        return {"product": "redis", "auth_required": True,
                 "note": "NOAUTH — credentials required"}
    out: dict = {"product": "redis", "cpe_vendor": "redis", "cpe_product": "redis"}
    m = re.search(r"redis_version:(\S+)", text)
    if m:
        out["version"] = m.group(1)
        out["version_raw"] = m.group(1)
    m = re.search(r"redis_mode:(\S+)", text)
    if m:
        out["mode"] = m.group(1)
    m = re.search(r"os:(.+)", text)
    if m:
        out["os"] = m.group(1).strip()
    m = re.search(r"role:(\S+)", text)
    if m:
        out["role"] = m.group(1)
    if not out.get("version"):
        return None
    return out


# ── Memcached ────────────────────────────────────────────────────────────
def fingerprint_memcached(host: str, port: int = 11211,
                            timeout: float = 4.0) -> Optional[dict]:
    """Memcached. Send 'version\r\n' — server replies with version string.
    Memcached has no auth (until SASL was bolted on for v1.4.3+)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"version\r\n")
            resp = sock.recv(128)
    except (socket.timeout, OSError) as e:
        log.debug("memcached %s:%d failed: %s", host, port, e)
        return None
    if not resp.startswith(b"VERSION"):
        return None
    fields = resp.decode("utf-8", "replace").split()
    if len(fields) < 2:
        return None          # "VERSION" with no version token — unparseable
    version = fields[1].strip()
    return {
        "product": "memcached",
        "version": version,
        "version_raw": version,
        "cpe_vendor": "memcached",
        "cpe_product": "memcached",
    }


# ── Elasticsearch / OpenSearch ───────────────────────────────────────────
def fingerprint_elasticsearch(host: str, port: int = 9200,
                                timeout: float = 4.0,
                                use_tls: bool = False,
                                username: Optional[str] = None,
                                password: Optional[str] = None
                                ) -> Optional[dict]:
    """Elasticsearch / OpenSearch. GET / returns a JSON with version info."""
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}:{port}/"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                 "Accept": "application/json"})
    if username and password:
        import base64
        creds = base64.b64encode(
            f"{username}:{password}".encode()
        ).decode("ascii")
        req.add_header("Authorization", f"Basic {creds}")
    try:
        import ssl as _ssl
        # Per-connection unverified context (never the global default).
        ctx = _ssl._create_unverified_context() if use_tls else None
        _hdrs, body, truncated = _http_get(req, timeout=timeout, context=ctx)
        if truncated:
            log.debug("elasticsearch %s:%d: body exceeds %d bytes", host,
                      port, _MAX_HTTP_BODY)
            return None
        info = json.loads(body)
    except Exception as e:  # noqa: BLE001 — incl. RecursionError on hostile JSON
        log.debug("elasticsearch %s:%d failed: %s", host, port, e)
        return None
    if not isinstance(info, dict):
        return None
    ver = info.get("version", {})
    if not ver or not isinstance(ver, dict):
        return None
    distro = ver.get("distribution", "elasticsearch")  # opensearch uses "opensearch"
    if not isinstance(distro, str):
        distro = "elasticsearch"
    return {
        "product": distro,
        "version": ver.get("number", ""),
        "version_raw": ver.get("number", ""),
        "build_hash": ver.get("build_hash"),
        "lucene_version": ver.get("lucene_version"),
        "cluster_name": info.get("cluster_name"),
        "tagline": info.get("tagline"),
        "cpe_vendor": "elastic" if distro == "elasticsearch" else "opensearch",
        "cpe_product": distro,
        "auth_used": bool(username and password),
    }


# ── CouchDB ──────────────────────────────────────────────────────────────
def fingerprint_couchdb(host: str, port: int = 5984,
                         timeout: float = 4.0,
                         use_tls: bool = False) -> Optional[dict]:
    """CouchDB. GET / returns version + UUID."""
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}:{port}/"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        _hdrs, body, truncated = _http_get(req, timeout=timeout)
        if truncated:
            return None
        info = json.loads(body)
    except Exception as e:  # noqa: BLE001 — incl. RecursionError on hostile JSON
        log.debug("couchdb %s:%d failed: %s", host, port, e)
        return None
    if not isinstance(info, dict) or not info.get("couchdb"):
        return None
    vendor = info.get("vendor")
    return {
        "product": "couchdb",
        "version": info.get("version", ""),
        "version_raw": info.get("version", ""),
        "uuid": info.get("uuid"),
        "vendor": vendor.get("name") if isinstance(vendor, dict) else None,
        "cpe_vendor": "apache",
        "cpe_product": "couchdb",
    }


# ── InfluxDB ─────────────────────────────────────────────────────────────
def fingerprint_influxdb(host: str, port: int = 8086,
                          timeout: float = 4.0,
                          use_tls: bool = False) -> Optional[dict]:
    """InfluxDB. Ping endpoint returns version in HTTP X-Influxdb-Version header."""
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}:{port}/ping"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        # Headers only — read(0) leaves the (unbounded) body unread.
        hdrs, _body, _trunc = _http_get(req, timeout=timeout, cap=0)
        version = (hdrs.get("X-Influxdb-Version") or
                   hdrs.get("X-Influxdb-Build"))
    except Exception as e:
        log.debug("influxdb %s:%d failed: %s", host, port, e)
        return None
    if not version:
        return None
    return {
        "product": "influxdb",
        "version": version,
        "version_raw": version,
        "cpe_vendor": "influxdata",
        "cpe_product": "influxdb",
    }


# ── Phase 58: data-driven dispatcher ─────────────────────────────────────
# The hardcoded _PORT_DISPATCH dict was a maintenance burden. Now we load
# from db_dispatch.json so users can add/remove entries without code changes.
# The product names map to fingerprint functions via _PRODUCT_FUNCTIONS below.
import os as _os
from pathlib import Path as _Path


def _load_port_dispatch() -> dict[int, tuple[str, bool, str]]:
    """Load (port -> product / supports_auth / label) mapping from JSON.

    Falls back to a minimal built-in dict if the JSON is missing or invalid
    (so the module never breaks).
    """
    # Allow env-override; otherwise look in the package dir
    json_path = _Path(_os.environ.get(
        "EXPLOTICA_DB_DISPATCH",
        str(_Path(__file__).parent / "db_dispatch.json")
    ))
    fallback = {
        3306:  ("mysql", True, "MySQL"),
        5432:  ("postgres", True, "PostgreSQL"),
        1433:  ("mssql", True, "MSSQL"),
        27017: ("mongodb", True, "MongoDB"),
        6379:  ("redis", True, "Redis"),
        11211: ("memcached", False, "Memcached"),
        9200:  ("elasticsearch", True, "Elasticsearch"),
    }
    if not json_path.exists():
        log.debug("db_dispatch.json not found at %s — using fallback", json_path)
        return fallback
    try:
        import json as _json
        data = _json.loads(json_path.read_text(encoding="utf-8"))
        out: dict[int, tuple[str, bool, str]] = {}
        for port_str, entry in (data.get("ports") or {}).items():
            try:
                pn = int(port_str)
                out[pn] = (
                    entry.get("product", "unknown"),
                    bool(entry.get("supports_auth", False)),
                    entry.get("label", entry.get("product", "")),
                )
            except (ValueError, TypeError):
                continue
        if not out:
            return fallback
        return out
    except (OSError, ValueError) as e:
        log.warning("db_dispatch.json invalid: %s — using fallback", e)
        return fallback


# Product name → fingerprint function. New protocols can be plugged in
# here; the JSON dispatch only needs the product slug.
_PRODUCT_FUNCTIONS: dict[str, callable] = {
    "mysql":         fingerprint_mysql,
    "postgres":      fingerprint_postgres,
    "mssql":         fingerprint_mssql,
    "oracle":        fingerprint_oracle,
    "mongodb":       fingerprint_mongodb,
    "redis":         fingerprint_redis,
    "memcached":     fingerprint_memcached,
    "elasticsearch": fingerprint_elasticsearch,
    "couchdb":       fingerprint_couchdb,
    "influxdb":      fingerprint_influxdb,
}

# Loaded once at module import — re-load via reload_dispatch() if user
# edits the JSON file mid-session.
_PORT_DISPATCH: dict[int, tuple[str, bool, str]] = _load_port_dispatch()


def reload_dispatch() -> None:
    """Re-read db_dispatch.json (e.g. after user edits it)."""
    global _PORT_DISPATCH
    _PORT_DISPATCH = _load_port_dispatch()


def fingerprint_port(host: str, port: int, *,
                      timeout: float = 4.0,
                      db_credentials: Optional[dict] = None
                      ) -> Optional[dict]:
    """Auto-dispatch fingerprint for a known database port.

    Phase 58: credentials can now be either:
      - Legacy dict form: {"mysql": {"user": "...", "password": "..."}, ...}
      - VaultProfile object (preferred — supports multi-cred try-in-order)

    Args:
      db_credentials: per-product credentials (legacy dict or VaultProfile)
    """
    if port not in _PORT_DISPATCH:
        return None
    product, supports_auth, _label = _PORT_DISPATCH[port]
    fn = _PRODUCT_FUNCTIONS.get(product)
    if fn is None:
        log.debug("db_fingerprint port %d: product %s has no impl yet",
                  port, product)
        return None

    # Resolve credentials per product (vault or legacy dict)
    creds_to_try: list[dict] = []
    if supports_auth and db_credentials is not None:
        # VaultProfile path
        if hasattr(db_credentials, "vault"):
            for cs in db_credentials.vault(product):
                creds_to_try.append({
                    "username": cs.username,
                    "password": cs.password,
                    "database": cs.extra.get("database", ""),
                    "_cred_set": cs,
                })
        elif isinstance(db_credentials, dict):
            creds = db_credentials.get(product, {})
            if creds:
                creds_to_try.append({
                    "username": creds.get("user") or creds.get("username"),
                    "password": creds.get("password"),
                    "database": creds.get("database", ""),
                })

    # If no creds OR fn doesn't need them, try once anon
    if not creds_to_try:
        try:
            return fn(host, port=port, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            log.warning("db_fingerprint %s:%d (%s) crashed: %s",
                        host, port, product, e)
            _notice(f"{product} fingerprint crashed on port {port} "
                    f"({type(e).__name__}: {str(e)[:120]}) — no result",
                    "error", target=host)
            return None

    # Multi-credential try-in-order
    for c in creds_to_try:
        kwargs: dict = {"timeout": timeout}
        if c.get("username"):
            kwargs["username"] = c["username"]
        if c.get("password"):
            kwargs["password"] = c["password"]
        if c.get("database"):
            kwargs["database"] = c["database"]
        try:
            result = fn(host, port=port, **kwargs)
        except Exception as e:  # noqa: BLE001
            cs = c.get("_cred_set")
            # CredentialSet is a dataclass (no .get) — use getattr.
            label = getattr(cs, "label", "") or "?"
            log.warning("db_fingerprint %s:%d (%s) cred '%s' crashed: %s",
                        host, port, product, label, e)
            _notice(f"{product} fingerprint crashed on port {port} "
                    f"({type(e).__name__}: {str(e)[:120]})", "error",
                    target=host)
            if cs is not None:
                cs.record_failure()
            continue
        if result and result.get("auth_used"):
            cs = c.get("_cred_set")
            if cs is not None:
                cs.record_success()
            return result
        if result:
            # Got data but auth not used — last-resort return; first usable
            cs = c.get("_cred_set")
            if cs is not None and not result.get("auth_error"):
                cs.record_success()
            return result
    return None


def fingerprint_host_databases(host: str, ports: list[Port],
                                 db_credentials: Optional[dict] = None,
                                 timeout: float = 4.0) -> dict[int, dict]:
    """Fingerprint every database port on a host. Returns {port_number: result}."""
    out: dict[int, dict] = {}
    for p in ports:
        if p.state != "open":
            continue
        if p.number not in _PORT_DISPATCH:
            continue
        result = fingerprint_port(host, p.number, timeout=timeout,
                                    db_credentials=db_credentials)
        if result:
            out[p.number] = result
            # Stamp the Port object — propagates to JSON + CVE lookup
            if result.get("version") and not p.product_version:
                p.product_version = result["version"]
            if result.get("cpe_product") and not p.product_name:
                p.product_name = result["cpe_product"]
            if result.get("cpe_vendor") and not p.product_vendor:
                p.product_vendor = result["cpe_vendor"]
    return out


def cve_lookup_for_databases(host: str, ports: list[Port],
                               db_results: dict[int, dict]) -> int:
    """For each fingerprinted DB, look up CVEs via NVD. Returns total CVEs found."""
    from ..vulns.nvd import lookup_cves
    total = 0
    by_num = {p.number: p for p in ports}
    for port_num, info in db_results.items():
        vendor = info.get("cpe_vendor")
        product = info.get("cpe_product")
        version = info.get("version")
        if not (vendor and product and version):
            continue
        try:
            cves = lookup_cves(vendor, product, version)
            if cves and port_num in by_num:
                # Append to existing CVE list (don't replace what passive matching found)
                existing_ids = {c.id for c in by_num[port_num].cves}
                for c in cves:
                    if c.id not in existing_ids:
                        by_num[port_num].cves.append(c)
                        total += 1
        except Exception as e:  # noqa: BLE001
            log.warning("db CVE lookup failed for %s/%s/%s: %s",
                        vendor, product, version, e)
            _notice(f"CVE lookup for {vendor}/{product} {version} failed "
                    f"({type(e).__name__}) — CVE list incomplete", "warning",
                    target=host)
    return total
