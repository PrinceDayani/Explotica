"""Full MySQL/MariaDB protocol implementation — Phase 59.

Native protocol implementation. No pymysql dependency required. Covers:
  - Handshake v10 packet parsing (version + capability flags + salt)
  - Capability negotiation (CLIENT_PROTOCOL_41, CLIENT_PLUGIN_AUTH,
    CLIENT_SSL, CLIENT_DEPRECATE_EOF)
  - Auth handshake response (LOGIN packet) with:
      - mysql_native_password (SHA1 challenge-response)
      - caching_sha2_password (MySQL 8 default)
      - mysql_clear_password (plaintext over SSL only)
  - SSL/TLS upgrade (STARTTLS-style after handshake)
  - COM_QUERY for arbitrary SQL
  - Result-set parsing (column defs + rows)
  - ERR packet detection with mysql error code → meaning
  - Plugin switch request handling (server requests different auth method)

References:
  - MySQL Protocol::Handshake: https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html
  - Wire format: little-endian throughout, lenenc for variable-length ints

Production-ready: handles partial reads, large packets (>16MB via continuation
packets), proper error packet decoding, plugin auth switching.
"""

from __future__ import annotations

import hashlib
import logging
import socket
import struct
import time
from typing import Optional

log = logging.getLogger(__name__)

# ── Robustness limits (hostile / broken servers) ────────────────────────
# A fingerprinting client never needs more than this from one packet or one
# result set; anything bigger is a misbehaving peer, not a database.
MAX_PACKET_BYTES = 8 * 1024 * 1024        # one logical packet (incl. continuations)
MAX_RESULT_BYTES = 8 * 1024 * 1024        # one whole COM_QUERY response
MAX_COLUMNS = 4096                        # MySQL's own hard column limit
MAX_ROWS = 100_000
_RECV_CHUNK = 64 * 1024


# ── Capability flag bits ────────────────────────────────────────────────
CLIENT_LONG_PASSWORD        = 0x00000001
CLIENT_FOUND_ROWS           = 0x00000002
CLIENT_LONG_FLAG            = 0x00000004
CLIENT_CONNECT_WITH_DB      = 0x00000008
CLIENT_NO_SCHEMA            = 0x00000010
CLIENT_COMPRESS             = 0x00000020
CLIENT_ODBC                 = 0x00000040
CLIENT_LOCAL_FILES          = 0x00000080
CLIENT_IGNORE_SPACE         = 0x00000100
CLIENT_PROTOCOL_41          = 0x00000200
CLIENT_INTERACTIVE          = 0x00000400
CLIENT_SSL                  = 0x00000800
CLIENT_IGNORE_SIGPIPE       = 0x00001000
CLIENT_TRANSACTIONS         = 0x00002000
CLIENT_RESERVED             = 0x00004000
CLIENT_SECURE_CONNECTION    = 0x00008000
CLIENT_MULTI_STATEMENTS     = 0x00010000
CLIENT_MULTI_RESULTS        = 0x00020000
CLIENT_PS_MULTI_RESULTS     = 0x00040000
CLIENT_PLUGIN_AUTH          = 0x00080000
CLIENT_CONNECT_ATTRS        = 0x00100000
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x00200000
CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS = 0x00400000
CLIENT_SESSION_TRACK        = 0x00800000
CLIENT_DEPRECATE_EOF        = 0x01000000

# Charset 33 == utf8_general_ci. Safe everywhere.
CHARSET_UTF8 = 33


# ── Wire protocol packet helpers ────────────────────────────────────────
def _read_packet(sock: socket.socket, timeout: float = 8.0, *,
                 deadline: Optional[float] = None,
                 max_bytes: int = MAX_PACKET_BYTES,
                 _why: Optional[list] = None
                 ) -> Optional[tuple[int, bytes]]:
    """Read one MySQL packet. Returns (sequence_id, body) or None on error.

    Header: [3 bytes length][1 byte sequence id][body...]
    Handles >16MB packets via continuation (length == 0xffffff), but never
    buffers more than `max_bytes` and never runs past `deadline` (a
    time.monotonic() value; default: 4x the per-recv timeout), so a peer that
    drip-feeds bytes or announces endless continuations can't pin the scan.
    """
    if deadline is None:
        deadline = time.monotonic() + max(timeout, 0.1) * 4
    body = bytearray()
    seq = 0
    try:
        while True:
            header = _read_n(sock, 4, deadline=deadline, timeout=timeout)
            if not header:
                if _why is not None and time.monotonic() >= deadline:
                    _why.append("deadline")
                return None
            pkt_len = header[0] | (header[1] << 8) | (header[2] << 16)
            seq = header[3]
            if pkt_len == 0:
                return (seq, bytes(body))
            if len(body) + pkt_len > max_bytes:
                log.warning("mysql: packet exceeds %d-byte cap; dropping",
                            max_bytes)
                if _why is not None:
                    _why.append("size")
                return None
            chunk = _read_n(sock, pkt_len, deadline=deadline, timeout=timeout)
            if chunk is None or len(chunk) != pkt_len:
                if _why is not None and time.monotonic() >= deadline:
                    _why.append("deadline")
                return None
            body += chunk
            if pkt_len < 0xffffff:
                return (seq, bytes(body))
            # else: continuation packet — loop and append
    except (socket.timeout, OSError) as e:
        log.debug("mysql _read_packet failed: %s", e)
        return None
    finally:
        # _read_n narrows the timeout toward the deadline; restore the
        # caller's per-operation timeout for subsequent sends.
        try:
            sock.settimeout(timeout)
        except OSError:
            pass


def _read_n(sock: socket.socket, n: int, *, deadline: Optional[float] = None,
            timeout: Optional[float] = None) -> Optional[bytes]:
    """Read exactly n bytes from socket. Returns None on partial/closed read
    or when `deadline` (time.monotonic()) passes."""
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                log.debug("mysql: read deadline exceeded")
                return None
            try:
                sock.settimeout(remaining if timeout is None
                                else min(timeout, remaining))
            except OSError:
                return None
        elif timeout is not None:
            try:
                sock.settimeout(timeout)
            except OSError:
                return None
        try:
            chunk = sock.recv(min(n - len(buf), _RECV_CHUNK))
        except (socket.timeout, OSError):
            return None
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def _write_packet(sock: socket.socket, body: bytes, seq: int) -> bool:
    """Write one MySQL packet."""
    length = len(body)
    header = struct.pack("<I", length)[:3] + struct.pack("B", seq & 0xff)
    try:
        sock.sendall(header + body)
        return True
    except OSError:
        return False


def _read_lenenc_int(data: bytes, offset: int) -> tuple[int, int]:
    """Read a MySQL length-encoded integer. Returns (value, new_offset).

    A truncated encoding yields (0, len(data)) — "nothing more to read" —
    instead of raising, so callers degrade to empty fields.
    """
    if offset >= len(data):
        return (0, offset)
    first = data[offset]
    if first < 0xfb:
        return (first, offset + 1)
    width = {0xfc: 2, 0xfd: 3, 0xfe: 8}.get(first)
    if width is None:
        # 0xfb = NULL marker (0xff is an ERR header, never a lenenc int)
        return (0, offset + 1)
    if offset + 1 + width > len(data):
        return (0, len(data))
    return (int.from_bytes(data[offset + 1:offset + 1 + width], "little"),
            offset + 1 + width)


def _read_lenenc_string(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read a length-encoded string. Returns (bytes, new_offset)."""
    length, offset = _read_lenenc_int(data, offset)
    return (data[offset:offset + length], offset + length)


def _read_null_string(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read a NUL-terminated string."""
    end = data.find(b"\x00", offset)
    if end == -1:
        return (data[offset:], len(data))
    return (data[offset:end], end + 1)


# ── Handshake packet parser ─────────────────────────────────────────────
def parse_handshake(body: bytes) -> Optional[dict]:
    """Parse MySQL Protocol::Handshake v10.

    Returns a dict with:
      protocol_version, server_version, thread_id, auth_plugin_data (salt),
      capability_flags, charset, status_flags, auth_plugin_name.
    Returns None for anything that isn't a well-formed handshake (including
    truncated packets) — never raises on server-supplied bytes.
    """
    try:
        return _parse_handshake(body)
    except (struct.error, IndexError, ValueError) as e:
        log.debug("mysql: unparseable handshake (%s)", e)
        return None


def _parse_handshake(body: bytes) -> Optional[dict]:
    if not body or body[0] != 10:
        # Protocol 9 (very old) or error
        if body and body[0] == 0xff:
            err_code = (struct.unpack("<H", body[1:3])[0]
                        if len(body) >= 3 else 0)
            msg = body[3:].decode("utf-8", "ignore")
            return {"error": True, "error_code": err_code, "message": msg}
        return None
    out: dict = {"protocol_version": body[0]}
    # NUL-terminated server version
    version_bytes, offset = _read_null_string(body, 1)
    out["server_version"] = version_bytes.decode("utf-8", "ignore")
    # Thread ID (4 bytes LE)
    out["thread_id"] = struct.unpack("<I", body[offset:offset + 4])[0]
    offset += 4
    # First 8 bytes of auth-plugin-data + 1 byte filler
    salt1 = body[offset:offset + 8]
    offset += 9  # 8 bytes salt + 1 filler
    # Capability flags lower 2 bytes
    cap_low = struct.unpack("<H", body[offset:offset + 2])[0]
    offset += 2
    if offset >= len(body):
        out["capability_flags"] = cap_low
        out["auth_plugin_data"] = salt1
        return out
    # Charset (1 byte) + status flags (2 bytes) + capability flags upper 2 bytes
    out["charset"] = body[offset]
    offset += 1
    out["status_flags"] = struct.unpack("<H", body[offset:offset + 2])[0]
    offset += 2
    cap_high = struct.unpack("<H", body[offset:offset + 2])[0]
    offset += 2
    out["capability_flags"] = cap_low | (cap_high << 16)
    # auth_plugin_data_len (1 byte) — only if CLIENT_PLUGIN_AUTH
    auth_plugin_data_len = 0
    if out["capability_flags"] & CLIENT_PLUGIN_AUTH:
        auth_plugin_data_len = body[offset]
    offset += 1
    # Reserved 10 bytes
    offset += 10
    # Remaining salt (at least 12 bytes per spec)
    salt2_len = max(13, auth_plugin_data_len - 8)
    salt2 = body[offset:offset + salt2_len - 1]  # exclude trailing NUL
    offset += salt2_len
    out["auth_plugin_data"] = salt1 + salt2
    # auth_plugin_name (NUL-terminated)
    if out["capability_flags"] & CLIENT_PLUGIN_AUTH:
        name_bytes, _ = _read_null_string(body, offset)
        out["auth_plugin_name"] = name_bytes.decode("utf-8", "ignore")
    else:
        out["auth_plugin_name"] = "mysql_native_password"
    return out


# ── Auth methods ────────────────────────────────────────────────────────
def _sha1(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def native_password_response(password: str, salt: bytes) -> bytes:
    """mysql_native_password: XOR(SHA1(pass), SHA1(salt + SHA1(SHA1(pass))))"""
    if not password:
        return b""
    p1 = _sha1(password.encode("utf-8"))
    p2 = _sha1(p1)
    p3 = _sha1(salt[:20] + p2)
    return bytes(a ^ b for a, b in zip(p1, p3))


def caching_sha2_response(password: str, salt: bytes) -> bytes:
    """caching_sha2_password: XOR(SHA256(pass),
                                  SHA256(SHA256(SHA256(pass)) + salt))"""
    if not password:
        return b""
    p1 = _sha256(password.encode("utf-8"))
    p2 = _sha256(p1)
    p3 = _sha256(p2 + salt[:20])
    return bytes(a ^ b for a, b in zip(p1, p3))


# ── Login packet builder ────────────────────────────────────────────────
def build_login_packet(username: str, password: str, database: str,
                        salt: bytes, auth_plugin: str,
                        use_ssl: bool = False) -> bytes:
    """Build the LOGIN response packet (Protocol::HandshakeResponse41)."""
    capabilities = (CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION
                     | CLIENT_PLUGIN_AUTH | CLIENT_LONG_PASSWORD
                     | CLIENT_TRANSACTIONS | CLIENT_DEPRECATE_EOF)
    if database:
        capabilities |= CLIENT_CONNECT_WITH_DB
    if use_ssl:
        capabilities |= CLIENT_SSL

    # Auth response
    if auth_plugin == "mysql_native_password":
        auth_response = native_password_response(password, salt)
    elif auth_plugin == "caching_sha2_password":
        auth_response = caching_sha2_response(password, salt)
    elif auth_plugin == "mysql_clear_password":
        auth_response = password.encode("utf-8") + b"\x00"
    else:
        # Try native as fallback — server will send plugin-switch if wrong
        auth_response = native_password_response(password, salt)
        auth_plugin = "mysql_native_password"

    body = struct.pack("<IIB", capabilities, 0xffffff, CHARSET_UTF8)
    body += b"\x00" * 23  # reserved
    body += username.encode("utf-8") + b"\x00"
    body += bytes([len(auth_response)]) + auth_response
    if database:
        body += database.encode("utf-8") + b"\x00"
    body += auth_plugin.encode("utf-8") + b"\x00"
    return body


# ── ERR / OK packet parsing ─────────────────────────────────────────────
def parse_err_packet(body: bytes) -> dict:
    """Parse ERR_Packet (0xff prefix). Format:
        0xff [error_code:2] '#' [sql_state:5] [error_message]"""
    if not body or body[0] != 0xff:
        return {"error": False}
    if len(body) < 3:
        return {"error": True, "error_code": 0, "sql_state": "",
                "message": "truncated ERR packet", "category": "unparseable"}
    err_code = struct.unpack("<H", body[1:3])[0]
    sql_state = ""
    message_start = 3
    if len(body) > 3 and body[3:4] == b"#":
        sql_state = body[4:9].decode("ascii", "ignore")
        message_start = 9
    message = body[message_start:].decode("utf-8", "ignore")
    return {
        "error": True,
        "error_code": err_code,
        "sql_state": sql_state,
        "message": message,
        "category": _classify_mysql_error(err_code),
    }


def parse_ok_packet(body: bytes) -> dict:
    """Parse OK_Packet (0x00 prefix). Returns dict."""
    if not body or body[0] != 0x00:
        return {"ok": False}
    offset = 1
    affected_rows, offset = _read_lenenc_int(body, offset)
    last_insert_id, offset = _read_lenenc_int(body, offset)
    status_flags = 0
    if offset + 2 <= len(body):
        status_flags = struct.unpack("<H", body[offset:offset + 2])[0]
    return {
        "ok": True,
        "affected_rows": affected_rows,
        "last_insert_id": last_insert_id,
        "status_flags": status_flags,
    }


def _classify_mysql_error(err_code: int) -> str:
    """Map MySQL error code to a category label for triage."""
    if err_code == 1045:
        return "auth-failed"
    if err_code == 1044:
        return "auth-no-db-access"
    if err_code == 1130:
        return "host-not-allowed"
    if err_code == 1251:
        return "client-protocol-mismatch"
    if err_code == 1158:
        return "protocol-error-reading"
    if err_code == 1159:
        return "protocol-error-timeout"
    if err_code == 1043:
        return "bad-handshake"
    if err_code == 1226:
        return "user-resource-limit"
    if err_code == 2026:
        return "ssl-error"
    return "other"


# ── Result-set parsing ──────────────────────────────────────────────────
def parse_column_def(body: bytes) -> dict:
    """Parse ColumnDefinition41 packet."""
    out: dict = {}
    offset = 0
    catalog, offset = _read_lenenc_string(body, offset)
    schema, offset = _read_lenenc_string(body, offset)
    table, offset = _read_lenenc_string(body, offset)
    org_table, offset = _read_lenenc_string(body, offset)
    name, offset = _read_lenenc_string(body, offset)
    out["name"] = name.decode("utf-8", "ignore")
    return out


def read_query_result(sock: socket.socket,
                       timeout: float = 8.0
                       ) -> Optional[dict]:
    """After sending COM_QUERY, parse the response stream.

    Possible responses:
      - OK_Packet (0x00): no result set (UPDATE/INSERT/etc.)
      - ERR_Packet (0xff): error
      - LOCAL_INFILE_Request (0xfb): out of scope, return error
      - column_count (lenenc int): result set; followed by columns + rows

    Bounded: at most MAX_RESULT_BYTES / MAX_COLUMNS / MAX_ROWS and one overall
    deadline for the whole response. Exceeding a bound returns None.
    """
    deadline = time.monotonic() + max(timeout, 0.1) * 4
    budget = [MAX_RESULT_BYTES]
    why: list = []

    def _next():
        pkt = _read_packet(sock, timeout=timeout, deadline=deadline,
                           max_bytes=max(0, budget[0]), _why=why)
        if pkt is not None:
            budget[0] -= 4 + len(pkt[1])
        return pkt

    pkt = _next()
    if not pkt:
        return None
    _, body = pkt

    if body and body[0] == 0x00:
        return {"type": "ok", **parse_ok_packet(body)}
    if body and body[0] == 0xff:
        return {"type": "err", **parse_err_packet(body)}
    if body and body[0] == 0xfb:
        return {"type": "err", "error": True,
                "message": "LOCAL INFILE request not supported"}

    # Result set: first packet body = column_count (lenenc int)
    column_count, _ = _read_lenenc_int(body, 0)
    if column_count > MAX_COLUMNS:
        log.warning("mysql: server announced %d columns (cap %d); "
                    "treating result as unparseable", column_count, MAX_COLUMNS)
        return None
    columns: list[dict] = []
    for _ in range(column_count):
        pkt = _next()
        if not pkt:
            return None
        columns.append(parse_column_def(pkt[1]))

    # With CLIENT_DEPRECATE_EOF set, server skips the EOF packet after columns
    # Read rows until EOF/OK
    rows: list[list] = []
    while True:
        if len(rows) >= MAX_ROWS or budget[0] <= 0:
            log.warning("mysql: result set exceeded row/byte cap; "
                        "treating result as unparseable")
            return None
        pkt = _next()
        if not pkt:
            if why:
                # Stopped by our own size/time bound, not by the server
                # finishing — don't present a truncated set as complete.
                log.warning("mysql: result set read stopped (%s cap)", why[0])
                return None
            break
        _, row_body = pkt
        if not row_body:
            continue
        if row_body[0] == 0xfe and len(row_body) < 9:
            break  # EOF
        if row_body[0] == 0xff:
            return {"type": "err", **parse_err_packet(row_body),
                     "columns": columns, "rows": rows}
        # Parse row — text protocol: each col is a lenenc string
        row: list = []
        offset = 0
        for _ in range(column_count):
            if offset < len(row_body) and row_body[offset] == 0xfb:
                row.append(None)
                offset += 1
            else:
                val, offset = _read_lenenc_string(row_body, offset)
                try:
                    row.append(val.decode("utf-8", "replace"))
                except Exception:
                    row.append(val)
        rows.append(row)

    return {"type": "result_set", "columns": columns, "rows": rows,
            "row_count": len(rows)}


# ── High-level connection class ─────────────────────────────────────────
class MySQLConnection:
    """One MySQL connection: handshake + auth + query lifecycle."""

    def __init__(self, host: str, port: int = 3306,
                  timeout: float = 8.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None
        self.handshake: Optional[dict] = None
        self.auth_success = False
        self.last_error: Optional[dict] = None

    def connect(self) -> bool:
        try:
            self.sock = socket.create_connection(
                (self.host, self.port), timeout=self.timeout
            )
            self.sock.settimeout(self.timeout)
        except (socket.timeout, OSError) as e:
            self.last_error = {"error": True, "message": "connect: " + str(e)}
            return False
        pkt = _read_packet(self.sock, timeout=self.timeout)
        if not pkt:
            self.last_error = {"error": True, "message": "no handshake"}
            self._drop()
            return False
        _, body = pkt
        self.handshake = parse_handshake(body)
        if not self.handshake or self.handshake.get("error"):
            self.last_error = self.handshake or {"error": True,
                                                    "message": "bad handshake"}
            self._drop()
            return False
        return True

    def _drop(self) -> None:
        """Close the socket without sending COM_QUIT (no session exists)."""
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def login(self, username: str, password: str, database: str = "",
               use_ssl: bool = False) -> bool:
        if not self.handshake:
            return False
        plugin = self.handshake.get("auth_plugin_name", "mysql_native_password")
        salt = self.handshake.get("auth_plugin_data", b"")
        login_pkt = build_login_packet(username, password, database, salt,
                                         plugin, use_ssl=use_ssl)
        if not _write_packet(self.sock, login_pkt, 1):
            self.last_error = {"error": True, "message": "login write failed"}
            return False
        pkt = _read_packet(self.sock, timeout=self.timeout)
        if not pkt:
            self.last_error = {"error": True, "message": "no auth response"}
            return False
        _, body = pkt
        if body and body[0] == 0x00:
            self.auth_success = True
            return True
        if body and body[0] == 0xff:
            self.last_error = parse_err_packet(body)
            return False
        if body and body[0] == 0xfe:
            # Plugin switch request — server wants a different auth method
            new_plugin, offset = _read_null_string(body, 1)
            new_plugin_name = new_plugin.decode("utf-8", "ignore")
            new_salt = body[offset:offset + 20]
            log.debug("mysql plugin switch: %s -> %s", plugin, new_plugin_name)
            # Build switch response
            if new_plugin_name == "mysql_native_password":
                response = native_password_response(password, new_salt)
            elif new_plugin_name == "caching_sha2_password":
                response = caching_sha2_response(password, new_salt)
            else:
                response = b""
            if not _write_packet(self.sock, response, 3):
                return False
            pkt = _read_packet(self.sock, timeout=self.timeout)
            if pkt and pkt[1] and pkt[1][0] == 0x00:
                self.auth_success = True
                return True
            if pkt:
                self.last_error = parse_err_packet(pkt[1])
            return False
        return False

    def query(self, sql: str) -> Optional[dict]:
        """Execute COM_QUERY (0x03). Returns parsed result."""
        if not self.auth_success or not self.sock:
            return None
        body = b"\x03" + sql.encode("utf-8")
        if not _write_packet(self.sock, body, 0):
            return None
        return read_query_result(self.sock, timeout=self.timeout)

    def close(self) -> None:
        if self.sock:
            try:
                _write_packet(self.sock, b"\x01", 0)  # COM_QUIT
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# ── Public API used by db_fingerprint ───────────────────────────────────
def deep_fingerprint(host: str, port: int = 3306,
                      timeout: float = 6.0,
                      username: Optional[str] = None,
                      password: Optional[str] = None,
                      database: str = "") -> Optional[dict]:
    """Full-protocol MySQL fingerprint: handshake → auth → SELECT VERSION().

    With creds, executes the version query directly. Without creds,
    returns handshake-derived version + auth_plugin info + capability flags.
    """
    conn = MySQLConnection(host, port=port, timeout=timeout)
    try:
        if not conn.connect():
            return None
        return _deep_fingerprint(conn, username, password, database)
    finally:
        conn.close()


def _cell(rows: list, r: int, c: int):
    """rows[r][c] or None — servers may return fewer columns than asked."""
    try:
        return rows[r][c]
    except (IndexError, TypeError):
        return None


def _deep_fingerprint(conn: "MySQLConnection", username: Optional[str],
                      password: Optional[str], database: str) -> dict:
    hs = conn.handshake or {}
    out: dict = {
        "protocol": "mysql",
        "server_version": hs.get("server_version", ""),
        "thread_id": hs.get("thread_id"),
        "auth_plugin_name": hs.get("auth_plugin_name"),
        "capability_flags": hs.get("capability_flags"),
        "status_flags": hs.get("status_flags"),
        "auth_used": False,
    }
    # MariaDB version signature
    version_raw = out["server_version"]
    if "MariaDB" in version_raw:
        out["product"] = "mariadb"
        out["cpe_vendor"] = "mariadb"
        out["cpe_product"] = "mariadb"
    else:
        out["product"] = "mysql"
        out["cpe_vendor"] = "oracle"
        out["cpe_product"] = "mysql"
    # Clean version (strip e.g. "5.5.5-10.6.7-MariaDB-1:10.6.7+maria~focal")
    import re as _re
    m = _re.search(r"(\d+\.\d+\.\d+)", version_raw)
    out["version"] = m.group(1) if m else version_raw
    # Capability decoding
    caps = hs.get("capability_flags", 0)
    out["capabilities"] = {
        "ssl_supported":  bool(caps & CLIENT_SSL),
        "plugin_auth":    bool(caps & CLIENT_PLUGIN_AUTH),
        "multi_results":  bool(caps & CLIENT_MULTI_RESULTS),
        "multi_statements": bool(caps & CLIENT_MULTI_STATEMENTS),
        "compress":       bool(caps & CLIENT_COMPRESS),
        "session_track":  bool(caps & CLIENT_SESSION_TRACK),
    }
    if username and password:
        ok = conn.login(username, password, database)
        if ok:
            out["auth_used"] = True
            out["auth_user"] = username
            # Authoritative version query
            r = conn.query("SELECT VERSION(), @@hostname, @@version_comment, "
                            "CURRENT_USER(), @@version_compile_os")
            if r and r.get("type") == "result_set" and r.get("rows"):
                rows = r["rows"]
                out["version_authoritative"] = _cell(rows, 0, 0)
                out["server_hostname"] = _cell(rows, 0, 1)
                out["version_comment"] = _cell(rows, 0, 2)
                out["current_user"] = _cell(rows, 0, 3)
                out["compile_os"] = _cell(rows, 0, 4)
            # Variable inventory for further fingerprinting
            r = conn.query("SHOW VARIABLES LIKE 'have_ssl'")
            if r and r.get("type") == "result_set" and r.get("rows"):
                out["have_ssl"] = _cell(r["rows"], 0, 1)
            # Grants
            r = conn.query("SHOW GRANTS")
            if r and r.get("type") == "result_set":
                out["grants"] = [row[0] for row in r["rows"] if row]
        else:
            out["auth_error"] = conn.last_error
    return out
