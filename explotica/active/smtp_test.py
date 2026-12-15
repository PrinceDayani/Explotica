"""SMTP audits — open-relay test + VRFY/EXPN user enumeration.

  - Open relay test: speak SMTP enough to determine if the server accepts
    mail from an external sender to an external recipient. Critically we
    DON'T actually deliver — we send MAIL FROM + RCPT TO + QUIT (no DATA).
    A 250 OK on RCPT for an external recipient = open relay.

  - VRFY/EXPN enumeration: many MTAs respond to VRFY (verify user exists)
    or EXPN (expand mailing list). When enabled, these allow username
    enumeration. Disabled by default on modern Postfix/Sendmail/Exim.
"""

from __future__ import annotations

import logging
import socket
import time
from typing import Optional

from ..core.notices import add_notice

log = logging.getLogger(__name__)

_SOURCE = "smtp_audit"

# One SMTP reply (multi-line EHLO included) is a few hundred bytes; 16 KiB
# is plenty, and stops a hostile server from streaming forever.
MAX_REPLY_BYTES = 16384


def _is_final_line(line: bytes) -> bool:
    # Final line of a reply: 3 digits + space (continuation lines use '-').
    # A bare "NNN" with nothing after it is also final (RFC 5321 §4.2).
    line = line.rstrip(b"\r")
    return (len(line) >= 3 and line[:3].isdigit()
            and (len(line) == 3 or line[3:4] == b" "))


def _read_response(sock: socket.socket, timeout: float = 3.0) -> str:
    """Read a SMTP response (one or more lines ending in 'NNN ').

    Bounded three ways: MAX_REPLY_BYTES total, `timeout` per recv, and a
    wall-clock deadline of 3 × `timeout` for the whole reply — a server
    that drips one byte at a time can't hold the scan open, while a merely
    slow multi-packet reply still completes.
    """
    deadline = time.monotonic() + max(0.05, 3 * float(timeout))
    buf = b""
    while len(buf) <= MAX_REPLY_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock.settimeout(min(float(timeout), remaining))
            chunk = sock.recv(1024)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        buf += chunk
        # Complete lines only (the last element is the unterminated tail).
        # Accept bare-LF line ends too, so such servers don't cost a full
        # timeout per command.
        if any(_is_final_line(line) for line in buf.split(b"\n")[:-1]):
            break
    return buf[:MAX_REPLY_BYTES].decode("utf-8", errors="replace")


def _send_cmd(sock: socket.socket, cmd: str, timeout: float = 3.0) -> str:
    """Send an SMTP command line, return response."""
    sock.sendall((cmd + "\r\n").encode())
    return _read_response(sock, timeout=timeout)


def _close_quietly(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def test_open_relay(host: str, port: int = 25, *,
                     from_addr: str = "explotica-relay-test@example.com",
                     to_addr: str = "external-recipient@example.org",
                     timeout: float = 6.0) -> Optional[dict]:
    """Test whether the SMTP server accepts external→external mail.

    We DO NOT send DATA — we abort right after RCPT TO.
    """
    where = host + ":" + str(port)
    sock: Optional[socket.socket] = None
    try:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.settimeout(timeout)
            greeting = _read_response(sock, timeout=timeout)
            if not greeting.startswith("220"):
                _no_greeting_notice(where)
                return None

            # EHLO
            ehlo_resp = _send_cmd(sock, "EHLO explotica.example.com")
            if not ehlo_resp.startswith("250"):
                # Fall back to HELO
                _send_cmd(sock, "HELO explotica.example.com")

            # MAIL FROM
            mail_resp = _send_cmd(sock, f"MAIL FROM:<{from_addr}>")
            mail_ok = mail_resp.startswith("250")

            # RCPT TO (external)
            rcpt_resp = _send_cmd(sock, f"RCPT TO:<{to_addr}>")
            rcpt_ok = rcpt_resp.startswith("250")
        except (socket.timeout, OSError, ValueError) as e:
            # ValueError: UnicodeError from an un-encodable host name.
            log.warning("SMTP relay test %s failed: %s", where, e)
            add_notice(_SOURCE, "open-relay test failed ("
                       + type(e).__name__ + ") — relay status unknown",
                       "error", target=where)
            return None

        # IMMEDIATELY abort — don't send DATA. Best-effort: the verdict is
        # already measured, and a server that drops us after RCPT must not
        # turn a measured result into "nothing found".
        try:
            _send_cmd(sock, "RSET")
            _send_cmd(sock, "QUIT")
        except OSError as e:
            log.debug("SMTP relay test %s: RSET/QUIT failed: %s", where, e)
    finally:
        _close_quietly(sock)

    result = {
        "greeting": greeting.strip()[:100],
        "ehlo_response": ehlo_resp.strip()[:200],
        "mail_from_accepted": mail_ok,
        "rcpt_to_accepted": rcpt_ok,
        "rcpt_response": rcpt_resp.strip()[:200],
        "from_addr": from_addr,
        "to_addr": to_addr,
    }

    if mail_ok and rcpt_ok:
        result["finding"] = "OPEN_RELAY"
        result["severity"] = "CRITICAL"
        result["note"] = ("Server accepted MAIL FROM external + RCPT TO external — "
                          "open relay. Verify manually before exploitation.")
    elif mail_ok and not rcpt_ok:
        result["finding"] = "PROTECTED"
        result["severity"] = "INFO"
        result["note"] = "Server requires recipient be local — not an open relay"
    else:
        result["finding"] = "UNCLEAR"
        result["severity"] = "INFO"
        result["note"] = "Server rejected MAIL FROM (may require auth or specific senders)"
    return result


def vrfy_expn_enum(host: str, port: int = 25,
                    usernames: Optional[list[str]] = None,
                    timeout: float = 4.0) -> dict:
    """Test VRFY/EXPN commands against a list of usernames.

    Returns dict with:
      - vrfy_enabled (bool)
      - expn_enabled (bool)
      - users_found: list of usernames with positive VRFY/EXPN responses
    """
    usernames = usernames or [
        "root", "admin", "administrator", "test", "user",
        "postmaster", "info", "webmaster", "noreply", "support",
        "service", "backup", "sales", "ftp", "mysql",
    ]

    where = host + ":" + str(port)
    sock: Optional[socket.socket] = None
    try:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            greeting = _read_response(sock, timeout=timeout)
            if not greeting.startswith("220"):
                _no_greeting_notice(where)
                return {"error": "no_smtp_greeting"}
            _send_cmd(sock, "EHLO explotica.example.com")
        except (socket.timeout, OSError, ValueError) as e:
            log.warning("SMTP VRFY/EXPN test %s failed: %s", where, e)
            add_notice(_SOURCE, "VRFY/EXPN test failed ("
                       + type(e).__name__ + ") — user-enumeration status "
                       "unknown", "error", target=where)
            return {"error": "connection_failed"}

        probes_done = False
        lost: Optional[BaseException] = None
        vrfy_enabled = expn_enabled = False
        users_found: list[dict] = []
        try:
            # Check VRFY availability with a known-bad name
            vrfy_probe = _send_cmd(sock, "VRFY nonexistent-user-12345")
            vrfy_enabled = not (vrfy_probe.startswith("502")
                                or vrfy_probe.startswith("252"))

            expn_probe = _send_cmd(sock, "EXPN nonexistent-list-12345")
            expn_enabled = not expn_probe.startswith("502")
            probes_done = True
            if not vrfy_probe or not expn_probe:
                # The verdict below reads "no reply" as "not refused";
                # make sure the operator knows it rests on silence.
                add_notice(_SOURCE, "no reply to the VRFY/EXPN probe — the "
                           "enabled/disabled verdict is unreliable",
                           "warning", target=where)

            if vrfy_enabled or expn_enabled:
                for user in usernames:
                    if vrfy_enabled:
                        r = _send_cmd(sock, f"VRFY {user}")
                        code = r[:3] if len(r) >= 3 else "000"
                        if code.startswith("250"):
                            users_found.append({"user": user, "via": "VRFY",
                                                 "response": r.strip()[:120]})
                    if expn_enabled:
                        r = _send_cmd(sock, f"EXPN {user}")
                        if r.startswith("250"):
                            users_found.append({"user": user, "via": "EXPN",
                                                 "response": r.strip()[:120]})
        except OSError as e:
            lost = e
            log.warning("SMTP VRFY/EXPN test %s interrupted: %s", where, e)

        if lost is None:
            try:
                _send_cmd(sock, "QUIT")
            except OSError:
                pass
    finally:
        _close_quietly(sock)

    if lost is not None and not probes_done:
        add_notice(_SOURCE, "VRFY/EXPN test failed (" + type(lost).__name__
                   + ") — user-enumeration status unknown", "error",
                   target=where)
        return {"error": "connection_lost"}

    result = {
        "vrfy_enabled": vrfy_enabled,
        "expn_enabled": expn_enabled,
        "users_found": users_found,
        "severity": ("MEDIUM" if (vrfy_enabled or expn_enabled) else "INFO"),
        "note": ("VRFY/EXPN enabled — user enumeration possible"
                 if (vrfy_enabled or expn_enabled)
                 else "VRFY/EXPN disabled (modern default)"),
    }
    if lost is not None:
        result["error"] = "connection_lost"
        result["incomplete"] = True
        add_notice(_SOURCE, "VRFY/EXPN enumeration interrupted ("
                   + type(lost).__name__ + ") — user list incomplete",
                   "warning", target=where)
    return result


def _no_greeting_notice(where: str) -> None:
    add_notice(_SOURCE, "no SMTP 220 greeting (implicit-TLS port or "
               "non-SMTP service?) — relay/VRFY tests not run", "warning",
               target=where)


def audit_smtp(host: str, port: int = 25, timeout: float = 6.0) -> dict:
    """Run all SMTP audits on one host:port.

    Each audit is isolated: an unexpected error in one host's audit is
    reported as a notice instead of aborting the SMTP phase for every
    remaining host.
    """
    findings: dict = {}
    where = host + ":" + str(port)
    try:
        relay = test_open_relay(host, port, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        log.warning("SMTP relay test %s crashed: %s", where, e)
        add_notice(_SOURCE, "open-relay test crashed (" + type(e).__name__
                   + ") — relay status unknown", "error", target=where)
        relay = None
    if relay:
        findings["relay_test"] = relay
    try:
        vrfy = vrfy_expn_enum(host, port, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        log.warning("SMTP VRFY/EXPN test %s crashed: %s", where, e)
        add_notice(_SOURCE, "VRFY/EXPN test crashed (" + type(e).__name__
                   + ") — user-enumeration status unknown", "error",
                   target=where)
        vrfy = None
    if vrfy:
        findings["vrfy_expn"] = vrfy
    return findings
