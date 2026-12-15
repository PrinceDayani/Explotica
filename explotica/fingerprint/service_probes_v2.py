"""High-impact service-specific probes for ports that leak rich data.

Each function probes ONE specific service and returns a dict of findings.
These are designed to be safe (no destructive operations, no credential
brute force, no exploits) but informationally aggressive.
"""

from __future__ import annotations

import logging
import re
import socket
import ssl
import struct
from typing import Optional

log = logging.getLogger(__name__)


# ── RDP NTLM disclosure (port 3389) ──────────────────────────────────────
# MS-RDPBCGR 2.2.1.1.1 requestedProtocols / selectedProtocol flags
PROTOCOL_RDP = 0x00          # standard RDP security (no TLS)
PROTOCOL_SSL = 0x01          # TLS
PROTOCOL_HYBRID = 0x02       # CredSSP (NLA)
PROTOCOL_RDSTLS = 0x04
PROTOCOL_HYBRID_EX = 0x08    # CredSSP + Early User Authorization

RDP_NEG_FAILURE_CODES = {
    1: "SSL_REQUIRED_BY_SERVER",
    2: "SSL_NOT_ALLOWED_BY_SERVER",
    3: "SSL_CERT_NOT_ON_SERVER",
    4: "INCONSISTENT_FLAGS",
    5: "HYBRID_REQUIRED_BY_SERVER",
    6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
}


def build_x224_connection_request(
        requested_protocols: int = PROTOCOL_SSL | PROTOCOL_HYBRID) -> bytes:
    """TPKT + X.224 Connection Request + RDP_NEG_REQ (lengths computed)."""
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 8, requested_protocols)
    # X.224 CR: LI, CR-CDT (0xE0), DST-REF(2), SRC-REF(2), CLASS(1).
    # LI counts the octets that follow it.
    body = bytes([0xE0, 0, 0, 0, 0, 0]) + neg_req
    x224 = bytes([len(body)]) + body
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def parse_x224_connection_confirm(resp: bytes) -> Optional[dict]:
    """Parse the server's X.224 Connection Confirm (normally 19 bytes).

    Returns {"neg_type": "response"|"failure"|"none", "selected_protocol",
    "failure_code", "legacy_rdp"} or None if it isn't an RDP CC. A CC with
    no RDP_NEG data comes from pre-Vista stacks (XP / Server 2003), which
    only speak standard RDP security.
    """
    if len(resp) < 11 or resp[0] != 0x03:
        return None
    tpkt_len = struct.unpack(">H", resp[2:4])[0]
    li = resp[4]
    if (resp[5] & 0xF0) != 0xD0 or tpkt_len < 11:
        return None
    out: dict = {}
    neg_end = 5 + li                      # end of the X.224 header
    if li >= 14 and len(resp) >= 19 and neg_end >= 19:
        neg_type = resp[11]
        value = struct.unpack("<I", resp[15:19])[0]
        if neg_type == 0x02:
            out["neg_type"] = "response"
            out["selected_protocol"] = value
            out["neg_flags"] = resp[12]
        elif neg_type == 0x03:
            out["neg_type"] = "failure"
            out["failure_code"] = value
            out["failure"] = RDP_NEG_FAILURE_CODES.get(value, f"code {value}")
        else:
            out["neg_type"] = "none"
    else:
        out["neg_type"] = "none"
        out["legacy_rdp"] = True
        out["selected_protocol"] = PROTOCOL_RDP
    return out


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + length + content


NTLM_NEGOTIATE = (
    b"NTLMSSP\x00"
    + struct.pack("<I", 1)                 # NEGOTIATE_MESSAGE
    + struct.pack("<I", 0xE20882B7)        # flags (unicode, NTLM, ESS, version…)
    + b"\x00" * 8                          # DomainNameFields (empty)
    + b"\x00" * 8                          # WorkstationFields (empty)
    + bytes([10, 0]) + struct.pack("<H", 19041) + b"\x00\x00\x00\x0f"  # version
)


def build_tsrequest_ntlm_negotiate(version: int = 2) -> bytes:
    """CredSSP TSRequest {version, negoTokens=[{negoToken: NTLM NEGOTIATE}]}."""
    nego_item = _der(0x30, _der(0xA0, _der(0x04, NTLM_NEGOTIATE)))
    nego_data = _der(0x30, nego_item)
    return _der(0x30, _der(0xA0, _der(0x02, bytes([version])))
                + _der(0xA1, nego_data))


def parse_ntlm_challenge(blob: bytes) -> dict:
    """Extract target name, OS version and AV pairs from an NTLM CHALLENGE."""
    result: dict = {}
    off = blob.find(b"NTLMSSP\x00")
    if off < 0:
        return result
    ntlm = blob[off:]
    if len(ntlm) < 48 or struct.unpack("<I", ntlm[8:12])[0] != 2:
        return result
    tn_len = struct.unpack("<H", ntlm[12:14])[0]
    tn_off = struct.unpack("<I", ntlm[16:20])[0]
    flags = struct.unpack("<I", ntlm[20:24])[0]
    ti_len = struct.unpack("<H", ntlm[40:42])[0]
    ti_off = struct.unpack("<I", ntlm[44:48])[0]
    if tn_len and tn_off + tn_len <= len(ntlm):
        result["target_name"] = ntlm[tn_off:tn_off + tn_len].decode(
            "utf-16-le", errors="replace")
    # Version structure is present when NEGOTIATE_VERSION (0x02000000) is set
    if flags & 0x02000000 and len(ntlm) >= 56:
        major, minor = ntlm[48], ntlm[49]
        build = struct.unpack("<H", ntlm[50:52])[0]
        result["os_version"] = f"{major}.{minor} build {build}"
    if ti_len and ti_off + ti_len <= len(ntlm):
        av_data = ntlm[ti_off:ti_off + ti_len]
        names = {1: "netbios_computer_name", 2: "netbios_domain_name",
                 3: "dns_computer_name", 4: "dns_domain_name",
                 5: "dns_tree_name"}
        av_pairs: dict[str, str] = {}
        i = 0
        while i + 4 <= len(av_data):
            av_id, av_len = struct.unpack("<HH", av_data[i:i + 4])
            i += 4
            if av_id == 0:
                break
            if av_id in names:
                av_pairs[names[av_id]] = av_data[i:i + av_len].decode(
                    "utf-16-le", errors="replace")
            i += av_len
        if av_pairs:
            result["ntlm_av_pairs"] = av_pairs
    return result


def _rdp_negotiate(host: str, port: int, timeout: float,
                   requested: int) -> tuple[Optional[socket.socket], Optional[dict]]:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(build_x224_connection_request(requested))
        resp = b""
        while len(resp) < 4 or len(resp) < struct.unpack(">H", resp[2:4])[0]:
            chunk = sock.recv(512)
            if not chunk:
                break
            resp += chunk
            if len(resp) >= 4 and resp[0] != 0x03:
                break
    except (socket.timeout, OSError):
        sock.close()
        raise
    return sock, parse_x224_connection_confirm(resp)


def probe_rdp_ntlm(host: str, port: int = 3389,
                   timeout: float = 4.0) -> Optional[dict]:
    """X.224 CR offering TLS + CredSSP; if the server picks CredSSP, a
    CredSSP NTLM NEGOTIATE inside TLS makes it answer with an NTLM
    CHALLENGE that leaks NetBIOS/DNS computer + domain names and the OS
    build.

    This is the single highest-ROI unauthenticated info disclosure on
    Windows networks. The old probe rejected the standard 19-byte
    Connection Confirm (it required >= 20 bytes), offered TLS only, and
    sent a malformed TSRequest — so it never produced NTLM data.
    """
    try:
        sock, cc = _rdp_negotiate(host, port, timeout,
                                  PROTOCOL_SSL | PROTOCOL_HYBRID)
    except (socket.timeout, OSError) as e:
        log.debug("RDP probe %s:%d failed: %s", host, port, e)
        return None
    if cc is None:
        sock.close()
        return None
    result: dict = {k: v for k, v in cc.items()}
    proto = cc.get("selected_protocol")
    if isinstance(proto, int):
        result["tls"] = bool(proto & (PROTOCOL_SSL | PROTOCOL_HYBRID
                                      | PROTOCOL_HYBRID_EX))
        result["credssp"] = bool(proto & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX))
    if cc.get("neg_type") == "failure":
        result["nla_required"] = cc.get("failure_code") == 5
    if not result.get("credssp"):
        sock.close()
        if cc.get("neg_type") == "response" and proto == PROTOCOL_SSL:
            result["nla_required"] = False      # server accepted TLS-only
        return result

    tls_resp = b""
    try:
        ctx = ssl._create_unverified_context()
        tls_sock = ctx.wrap_socket(sock, server_hostname=host)
        try:
            tls_sock.sendall(build_tsrequest_ntlm_negotiate())
            while len(tls_resp) < 8192:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                tls_resp += chunk
                if b"NTLMSSP\x00" in tls_resp and len(tls_resp) > 120:
                    break
        finally:
            tls_sock.close()
    except (ssl.SSLError, OSError) as e:
        log.debug("RDP TLS/CredSSP step failed for %s: %s", host, e)
        try:
            sock.close()
        except OSError:
            pass
    if tls_resp:
        result.update(parse_ntlm_challenge(tls_resp))

    # Is NLA *required*? Offer TLS only: HYBRID_REQUIRED_BY_SERVER => yes.
    try:
        sock2, cc2 = _rdp_negotiate(host, port, timeout, PROTOCOL_SSL)
        sock2.close()
        if cc2 and cc2.get("neg_type") == "failure":
            result["nla_required"] = cc2.get("failure_code") == 5
        elif cc2 and cc2.get("neg_type") == "response":
            result["nla_required"] = False
    except (socket.timeout, OSError):
        pass
    return result


# ── LDAP RootDSE (ports 389, 636) ────────────────────────────────────────
def probe_ldap_rootdse(host: str, port: int = 389,
                       timeout: float = 4.0) -> Optional[dict]:
    """Anonymous LDAP bind. Extracts printable strings (naming contexts)."""
    bind_req = bytes.fromhex("300c020101600702010304008000")
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(bind_req)
        resp = sock.recv(2048)
    except (socket.timeout, OSError) as e:
        log.debug("LDAP probe %s:%d failed: %s", host, port, e)
        return None

    if not resp or len(resp) < 7:
        sock.close()
        return None

    result: dict = {"responded": True}
    if b"\x0a\x01\x00" in resp[:14]:
        result["anonymous_bind"] = "allowed"
    elif b"\x0a\x01\x32" in resp[:14] or b"\x0a\x01\x07" in resp[:14]:
        result["anonymous_bind"] = "rejected"

    sock.close()
    return result


# ── NTP version + monlist (port 123 UDP) ──────────────────────────────────
def probe_ntp(host: str, timeout: float = 3.0) -> Optional[dict]:
    """NTP client mode 3 query -> version + stratum + reference ID."""
    pkt = b"\x1b" + b"\x00" * 47
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (host, 123))
        data, _ = sock.recvfrom(2048)
    except (socket.timeout, OSError):
        sock.close()
        return None

    result: dict = {"responded": True, "response_bytes": len(data)}
    if len(data) >= 4:
        result["version"] = (data[0] >> 3) & 0x7
        result["mode"] = data[0] & 0x7
    if len(data) >= 12:
        result["stratum"] = data[1]
        ref_id = data[12:16]
        if data[1] == 1 and all(0x20 <= b < 0x7F for b in ref_id):
            result["ref_id_text"] = ref_id.decode("ascii", errors="ignore")

    monlist = b"\x17\x00\x03\x2a" + b"\x00" * 4
    try:
        sock.sendto(monlist, (host, 123))
        mon_data, _ = sock.recvfrom(8192)
        if len(mon_data) > 100:
            result["monlist_responded"] = True
            result["monlist_size_bytes"] = len(mon_data)
            result["amp_ratio"] = round(len(mon_data) / len(monlist), 1)
    except (socket.timeout, OSError):
        result["monlist_responded"] = False
    finally:
        sock.close()
    return result


# ── NFS (port 2049) ───────────────────────────────────────────────────────
def probe_nfs(host: str, port: int = 2049,
              timeout: float = 3.0) -> Optional[dict]:
    """Connect and capture banner-ish data; suggest `showmount -e` for full list."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(b"\x80\x00\x00\x28\x00\x00\x00\x00"
                     b"\x00\x00\x00\x00\x00\x00\x00\x02"
                     b"\x00\x01\x86\xa0\x00\x00\x00\x02"
                     b"\x00\x00\x00\x00\x00\x00\x00\x00"
                     b"\x00\x00\x00\x00\x00\x00\x00\x00"
                     b"\x00\x00\x00\x00")
        data = sock.recv(2048)
        sock.close()
    except (socket.timeout, OSError):
        return None
    if not data or len(data) < 4:
        return None
    return {
        "responded": True,
        "response_bytes": len(data),
        "hint": f"Use `showmount -e {host}` for full export list",
    }


# ── Docker registry (port 5000) ───────────────────────────────────────────
def probe_docker_registry(host: str, port: int = 5000,
                          timeout: float = 4.0) -> Optional[dict]:
    """GET /v2/_catalog -> all hosted images if unauthenticated."""
    paths = ["/v2/", "/v2/_catalog?n=100"]
    findings: dict = {"responded": True, "paths": {}}
    for path in paths:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            req = f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: explotica\r\n\r\n"
            sock.sendall(req.encode())
            data = sock.recv(8192)
            sock.close()
        except (socket.timeout, OSError):
            continue
        if not data:
            continue
        text = data.decode("utf-8", errors="replace")
        first_line = text.split("\r\n", 1)[0] if "\r\n" in text else ""
        findings["paths"][path] = {
            "status_line": first_line[:80],
            "size": len(data),
        }
        if "200 OK" in first_line and "repositories" in text:
            m = re.search(r'"repositories"\s*:\s*\[([^\]]+)\]', text)
            if m:
                findings["repositories"] = [
                    r.strip().strip('"') for r in m.group(1).split(",")[:50]
                ]
    return findings if findings["paths"] else None


# ── Kubernetes API ────────────────────────────────────────────────────────
def probe_k8s_api(host: str, port: int, timeout: float = 4.0) -> Optional[dict]:
    """GET /version on a TLS-wrapped k8s API server."""
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        ctx = ssl._create_unverified_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        req = f"GET /version HTTP/1.0\r\nHost: {host}\r\nUser-Agent: explotica\r\n\r\n"
        sock.sendall(req.encode())
        data = sock.recv(4096)
        sock.close()
    except (socket.timeout, OSError, ssl.SSLError):
        return None
    if not data:
        return None
    text = data.decode("utf-8", errors="replace")
    if "kubernetes" not in text.lower() and "gitVersion" not in text:
        return None
    result: dict = {"responded": True}
    for field in ("gitVersion", "buildDate", "platform", "goVersion"):
        m = re.search(rf'"{field}"\s*:\s*"([^"]+)"', text)
        if m:
            result[field] = m.group(1)
    return result if len(result) > 1 else None


# ── Elasticsearch indices ─────────────────────────────────────────────────
def probe_elasticsearch_indices(host: str, port: int = 9200,
                                 timeout: float = 4.0) -> Optional[dict]:
    """GET /_cat/indices?format=json -> every index if unauth."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        req = f"GET /_cat/indices?format=json HTTP/1.0\r\nHost: {host}\r\nUser-Agent: explotica\r\n\r\n"
        sock.sendall(req.encode())
        data = sock.recv(16384)
        sock.close()
    except (socket.timeout, OSError):
        return None
    if not data:
        return None
    text = data.decode("utf-8", errors="replace")
    if "401" in text[:120]:
        return {"responded": True, "auth_required": True}
    if "[" not in text:
        return {"responded": True, "raw_bytes": len(data)}
    indices = re.findall(r'"index"\s*:\s*"([^"]+)"', text)
    return {
        "responded": True,
        "indices": indices[:100],
        "index_count": len(indices),
    }


# ── MongoDB listDatabases ─────────────────────────────────────────────────
def probe_mongodb_listdbs(host: str, port: int = 27017,
                          timeout: float = 4.0) -> Optional[dict]:
    """OP_MSG {listDatabases: 1, nameOnly: true} -> DB names if no auth.

    Uses the shared wire client (correct BSON lengths, OP_MSG for MongoDB
    3.6+ incl. 6.0+ where OP_QUERY commands no longer exist). auth_required
    is True/False only on evidence (refused / succeeded), else None.
    """
    from .mongo_wire import fingerprint as mongo_fingerprint
    try:
        info = mongo_fingerprint(host, port, timeout=timeout,
                                 check_auth=True, list_names=True)
    except Exception as e:  # noqa: BLE001
        log.debug("MongoDB listDatabases %s:%d failed: %s", host, port, e)
        return None
    if not info:
        return None
    out: dict = {"responded": True,
                 "auth_required": info.get("auth_required"),
                 "auth_evidence": info.get("auth_evidence")}
    for key in ("version", "version_hint", "max_wire_version", "protocol",
                "databases", "database_count", "replica_set"):
        if info.get(key) is not None:
            out[key] = info[key]
    return out


# ── Dispatch — port → list of (probe, default_port_kwargs) ────────────────
SERVICE_PROBES = {
    389:   probe_ldap_rootdse,
    636:   probe_ldap_rootdse,
    2049:  probe_nfs,
    3389:  probe_rdp_ntlm,
    5000:  probe_docker_registry,
    6443:  probe_k8s_api,
    9200:  probe_elasticsearch_indices,
    27017: probe_mongodb_listdbs,
}


def probe_service(host: str, port: int, timeout: float = 4.0) -> Optional[dict]:
    """Dispatch a service-specific probe by port.

    Default 4s — DB services (Mongo cold start, Postgres auth, etc.) can
    take >2s to respond. Parallel pipeline absorbs the cost; only the
    slowest probe per host matters for wall-clock.
    """
    handler = SERVICE_PROBES.get(port)
    if handler is None:
        return None
    try:
        return handler(host, port=port, timeout=timeout)
    except TypeError:
        # Some probes don't take port kwarg
        return handler(host, timeout=timeout)
    except Exception as e:
        log.debug("probe %s on %s:%d failed: %s",
                  handler.__name__, host, port, e)
        return None


def probe_udp_ntp(host: str, timeout: float = 3.0) -> Optional[dict]:
    """Convenience wrapper for the UDP probe orchestration."""
    return probe_ntp(host, timeout=timeout)
