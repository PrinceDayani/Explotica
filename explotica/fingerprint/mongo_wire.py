"""Minimal MongoDB wire-protocol client for read-only fingerprinting.

Used by protocol_probes.probe_mongodb and service_probes_v2.
probe_mongodb_listdbs. Builds correct BSON (length fields computed, never
hand-counted) and speaks:

  - OP_MSG (opcode 2013) — every server since 3.6; the ONLY protocol
    accepted by MongoDB 6.0+ (OP_QUERY commands were removed);
  - OP_QUERY (opcode 2004) — fallback for pre-3.6 servers only.

Commands sent are read-only and allowed before authentication:
``hello`` (``isMaster`` on servers that predate it), ``buildInfo`` for the
version string, and — only to decide whether auth is enforced —
``listDatabases`` with ``nameOnly``.
"""

from __future__ import annotations

import itertools
import socket
import struct
from typing import Any, Optional

OP_REPLY = 1
OP_QUERY = 2004
OP_MSG = 2013

_MAX_REPLY = 1 << 20          # never buffer more than 1 MiB from a server
_req_ids = itertools.count(0x1337)

# maxWireVersion → first server release that speaks it (for a version hint
# when buildInfo is unavailable).
WIRE_VERSION_RELEASE = {
    2: "2.6", 3: "3.0", 4: "3.2", 5: "3.4", 6: "3.6", 7: "4.0", 8: "4.2",
    9: "4.4", 13: "5.0", 17: "6.0", 21: "7.0", 25: "8.0",
}


# ── BSON ──────────────────────────────────────────────────────────────────
def bson_encode(doc: dict) -> bytes:
    """Encode a flat/nested dict of str/int/float/bool/dict/None to BSON."""
    body = bytearray()
    for key, val in doc.items():
        name = key.encode("utf-8") + b"\x00"
        if isinstance(val, bool):
            body += b"\x08" + name + (b"\x01" if val else b"\x00")
        elif isinstance(val, int):
            if -2**31 <= val < 2**31:
                body += b"\x10" + name + struct.pack("<i", val)
            else:
                body += b"\x12" + name + struct.pack("<q", val)
        elif isinstance(val, float):
            body += b"\x01" + name + struct.pack("<d", val)
        elif isinstance(val, str):
            enc = val.encode("utf-8")
            body += b"\x02" + name + struct.pack("<i", len(enc) + 1) + enc + b"\x00"
        elif isinstance(val, dict):
            body += b"\x03" + name + bson_encode(val)
        elif val is None:
            body += b"\x0a" + name
        else:
            raise TypeError(f"unsupported BSON value for {key!r}: {type(val)}")
    return struct.pack("<i", len(body) + 5) + bytes(body) + b"\x00"


def _cstring(data: bytes, off: int) -> tuple[str, int]:
    end = data.index(b"\x00", off)
    return data[off:end].decode("utf-8", "replace"), end + 1


def bson_decode(data: bytes, off: int = 0) -> tuple[dict, int]:
    """Decode one BSON document at `off`. Returns (doc, offset_after).

    Raises ValueError on malformed input. Unknown element types stop the
    decode of that document (the bytes after them can't be interpreted).
    """
    if off + 5 > len(data):
        raise ValueError("truncated BSON")
    (doc_len,) = struct.unpack_from("<i", data, off)
    end = off + doc_len
    if doc_len < 5 or end > len(data) or data[end - 1] != 0:
        raise ValueError("bad BSON length")
    out: dict[str, Any] = {}
    i = off + 4
    while i < end - 1:
        etype = data[i]
        name, i = _cstring(data, i + 1)
        if etype == 0x01:
            out[name] = struct.unpack_from("<d", data, i)[0]
            i += 8
        elif etype == 0x02:
            (slen,) = struct.unpack_from("<i", data, i)
            if slen < 1 or i + 4 + slen > end:
                raise ValueError("bad BSON string")
            out[name] = data[i + 4:i + 4 + slen - 1].decode("utf-8", "replace")
            i += 4 + slen
        elif etype in (0x03, 0x04):
            sub, i = bson_decode(data, i)
            out[name] = list(sub.values()) if etype == 0x04 else sub
        elif etype == 0x05:
            (blen,) = struct.unpack_from("<i", data, i)
            i += 5 + blen
            out[name] = b"<binary>"
        elif etype == 0x07:
            out[name] = data[i:i + 12].hex()
            i += 12
        elif etype == 0x08:
            out[name] = data[i] != 0
            i += 1
        elif etype in (0x09, 0x11, 0x12):
            out[name] = struct.unpack_from("<q", data, i)[0]
            i += 8
        elif etype == 0x0A:
            out[name] = None
        elif etype == 0x10:
            out[name] = struct.unpack_from("<i", data, i)[0]
            i += 4
        elif etype == 0x13:
            out[name] = data[i:i + 16].hex()
            i += 16
        else:
            break
        if i > end:
            raise ValueError("BSON element overruns document")
    return out, end


# ── Messages ──────────────────────────────────────────────────────────────
def build_op_msg(command: dict, request_id: Optional[int] = None) -> bytes:
    """OP_MSG with a single kind-0 body section."""
    rid = next(_req_ids) if request_id is None else request_id
    body = struct.pack("<I", 0) + b"\x00" + bson_encode(command)
    return struct.pack("<iiii", 16 + len(body), rid, 0, OP_MSG) + body


def build_op_query(command: dict, db: str = "admin",
                   request_id: Optional[int] = None) -> bytes:
    """Legacy OP_QUERY command against <db>.$cmd (pre-3.6 servers only)."""
    rid = next(_req_ids) if request_id is None else request_id
    body = (struct.pack("<i", 0) + f"{db}.$cmd".encode() + b"\x00"
            + struct.pack("<ii", 0, -1) + bson_encode(command))
    return struct.pack("<iiii", 16 + len(body), rid, 0, OP_QUERY) + body


def parse_reply(data: bytes) -> Optional[dict]:
    """First document of an OP_MSG / OP_REPLY message, or None."""
    if len(data) < 16:
        return None
    msg_len, _rid, _resp_to, opcode = struct.unpack_from("<iiii", data, 0)
    if msg_len < 16 or msg_len > len(data):
        return None
    try:
        if opcode == OP_MSG:
            off = 16 + 4                       # flagBits
            while off < msg_len:
                kind = data[off]
                off += 1
                if kind == 0:
                    doc, _ = bson_decode(data[:msg_len], off)
                    return doc
                if kind == 1:                  # document sequence: skip
                    (size,) = struct.unpack_from("<i", data, off)
                    off += size
                    continue
                return None
            return None
        if opcode == OP_REPLY:
            off = 16 + 4 + 8 + 4
            (n_returned,) = struct.unpack_from("<i", data, off)
            if n_returned < 1:
                return None
            doc, _ = bson_decode(data[:msg_len], off + 4)
            return doc
    except (ValueError, struct.error, IndexError):
        return None
    return None


def _recv_message(sock: socket.socket) -> Optional[bytes]:
    head = b""
    while len(head) < 4:
        chunk = sock.recv(4 - len(head))
        if not chunk:
            return None
        head += chunk
    (msg_len,) = struct.unpack("<i", head)
    if msg_len < 16 or msg_len > _MAX_REPLY:
        return None
    data = head
    while len(data) < msg_len:
        chunk = sock.recv(min(65536, msg_len - len(data)))
        if not chunk:
            return None
        data += chunk
    return data


def run_command(sock: socket.socket, command: dict, *,
                legacy: bool = False) -> Optional[dict]:
    """Send one command on an open socket; return the reply document."""
    msg = build_op_query(command) if legacy else build_op_msg(command)
    sock.sendall(msg)
    data = _recv_message(sock)
    return parse_reply(data) if data else None


def _cmd_error(doc: Optional[dict]) -> tuple[Optional[int], str]:
    if not doc:
        return (None, "")
    code = doc.get("code")
    return (code if isinstance(code, int) else None,
            str(doc.get("errmsg") or ""))


def fingerprint(host: str, port: int = 27017, timeout: float = 3.0,
                *, check_auth: bool = True,
                list_names: bool = False) -> Optional[dict]:
    """Identify a MongoDB server. Returns None if it doesn't speak the wire
    protocol at all.

    Result keys: is_mongodb, protocol ("op_msg"/"op_query"), version (from
    buildInfo), version_hint (from maxWireVersion), max_wire_version,
    auth_required (True / False / None = could not determine),
    auth_evidence, database_count, databases (only with list_names).
    "No auth" is claimed ONLY when listDatabases actually succeeded.
    """
    def connect() -> socket.socket:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        return s

    legacy = False
    try:
        sock = connect()
    except OSError:
        return None
    try:
        hello: Optional[dict] = None
        try:
            hello = run_command(sock, {"hello": 1, "$db": "admin"})
            code, _err = _cmd_error(hello)
            if hello is not None and not hello.get("ok") and code == 59:
                # CommandNotFound: server predates `hello` (< 4.4.2)
                hello = run_command(sock, {"isMaster": 1, "$db": "admin"})
        except OSError:
            hello = None
        if hello is None:
            # Pre-3.6 servers drop OP_MSG: reconnect and use OP_QUERY.
            try:
                sock.close()
            except OSError:
                pass
            try:
                sock = connect()
                hello = run_command(sock, {"isMaster": 1}, legacy=True)
                legacy = True
            except OSError:
                hello = None
        if not hello:
            return None
        # A reply that parses as a well-formed OP_MSG/OP_REPLY + BSON
        # document is MongoDB wire protocol (incl. mongos / compatibles).
        out: dict = {"responded": True, "is_mongodb": True,
                     "protocol": "op_query" if legacy else "op_msg"}
        mwv = hello.get("maxWireVersion")
        if isinstance(mwv, int):
            out["max_wire_version"] = mwv
            hint = max((v for w, v in WIRE_VERSION_RELEASE.items() if w <= mwv),
                       default=None, key=lambda v: tuple(map(int, v.split("."))))
            if hint:
                out["version_hint"] = f">= {hint}"
        if hello.get("setName"):
            out["replica_set"] = str(hello["setName"])[:64]

        try:
            bi = run_command(sock, {"buildInfo": 1, "$db": "admin"} if not legacy
                             else {"buildInfo": 1}, legacy=legacy)
        except OSError:
            bi = None
        if bi and isinstance(bi.get("version"), str):
            out["version"] = bi["version"][:32]

        out["auth_required"] = None
        if check_auth:
            cmd: dict = {"listDatabases": 1, "nameOnly": True}
            if not legacy:
                cmd["$db"] = "admin"
            try:
                ld = run_command(sock, cmd, legacy=legacy)
            except OSError:
                ld = None
            code, err = _cmd_error(ld)
            if ld is None:
                out["auth_evidence"] = "no reply to listDatabases"
            elif ld.get("ok") and isinstance(ld.get("databases"), list):
                out["auth_required"] = False
                out["auth_evidence"] = "listDatabases succeeded unauthenticated"
                dbs = [d.get("name") for d in ld["databases"]
                       if isinstance(d, dict) and d.get("name")]
                out["database_count"] = len(dbs)
                if list_names:
                    out["databases"] = sorted(str(d)[:64] for d in dbs)[:50]
            elif code in (13, 18) or "auth" in err.lower():
                out["auth_required"] = True
                out["auth_evidence"] = f"listDatabases refused (code {code})"
            else:
                out["auth_evidence"] = (f"listDatabases error code {code}: "
                                        f"{err[:80]}")
        return out
    finally:
        try:
            sock.close()
        except OSError:
            pass
