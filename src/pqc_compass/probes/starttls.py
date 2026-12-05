# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""The plaintext opening a client sends before TLS on protocols that upgrade an
existing connection, and nothing more (AGENTS.md hard rule 1).

    SMTP (RFC 3207): greeting 220, EHLO, 250 listing STARTTLS, STARTTLS, 220
    IMAP (RFC 9051): greeting * OK, "a1 STARTTLS", "a1 OK"
    POP3 (RFC 2595): greeting +OK, STLS, +OK
    PostgreSQL: SSLRequest (8 bytes), one byte "S" (PostgreSQL protocol docs,
        "SSL Session Encryption")
    MySQL / MariaDB: read the server's Initial Handshake packet, send an
        SSLRequest packet with CLIENT_SSL (MySQL client/server protocol docs,
        "Protocol::SSLRequest"); no credentials are ever sent

After a successful exchange the socket is handed to the ClientHello logic.
"""

from __future__ import annotations

import socket
import struct

# Sent in EHLO. ".invalid" is reserved (RFC 2606), so it never names a real host.
EHLO_NAME = "pqc-compass.invalid"
_MAX_LINE = 4096
_MAX_LINES = 64


class StartTLSError(ValueError):
    pass


def _readline(sock: socket.socket) -> str:
    # Byte by byte: reading ahead could swallow the first bytes of the TLS handshake.
    buf = b""
    while not buf.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("connection closed during STARTTLS")
        buf += ch
        if len(buf) > _MAX_LINE:
            raise StartTLSError("line too long")
    return buf.decode("utf-8", "replace").rstrip("\r\n")


def _smtp_reply(sock: socket.socket) -> tuple[int, list[str]]:
    """A (possibly multi-line) SMTP reply: "250-..." lines, ending with "250 ..."."""
    lines = []
    for _ in range(_MAX_LINES):
        line = _readline(sock)
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            break
    try:
        return int(lines[-1][:3]), lines
    except ValueError:
        raise StartTLSError(f"not an SMTP reply: {lines[-1][:60]!r}")


def smtp(sock: socket.socket) -> None:
    code, _ = _smtp_reply(sock)
    if code != 220:
        raise StartTLSError(f"SMTP greeting {code}")
    sock.sendall(f"EHLO {EHLO_NAME}\r\n".encode())
    code, lines = _smtp_reply(sock)
    if code != 250:
        raise StartTLSError(f"EHLO answered {code}")
    if not any(line[4:].strip().upper().startswith("STARTTLS") for line in lines):
        raise StartTLSError("server does not offer STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    code, _ = _smtp_reply(sock)
    if code != 220:
        raise StartTLSError(f"STARTTLS answered {code}")


def imap(sock: socket.socket) -> None:
    greeting = _readline(sock)
    if not greeting.upper().startswith("* OK"):
        raise StartTLSError(f"IMAP greeting {greeting[:60]!r}")
    sock.sendall(b"a1 STARTTLS\r\n")
    for _ in range(_MAX_LINES):  # untagged lines may come first
        line = _readline(sock)
        if line.startswith("a1 "):
            if line[3:].upper().startswith("OK"):
                return
            raise StartTLSError(f"STARTTLS answered {line[3:60]!r}")
    raise StartTLSError("no answer to STARTTLS")


def pop3(sock: socket.socket) -> None:
    greeting = _readline(sock)
    if not greeting.startswith("+OK"):
        raise StartTLSError(f"POP3 greeting {greeting[:60]!r}")
    sock.sendall(b"STLS\r\n")
    answer = _readline(sock)
    if not answer.startswith("+OK"):
        raise StartTLSError(f"STLS answered {answer[:60]!r}")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed before TLS")
        buf += chunk
    return buf


def postgres(sock: socket.socket) -> None:
    sock.sendall(struct.pack("!II", 8, 80877103))   # SSLRequest
    answer = _recv_exact(sock, 1)
    if answer != b"S":
        raise StartTLSError("server does not accept TLS (SSLRequest answered "
                            f"{answer.decode('ascii', 'replace')!r})")


_CLIENT_LONG_PASSWORD = 0x00000001
_CLIENT_PROTOCOL_41 = 0x00000200
_CLIENT_SSL = 0x00000800
_CLIENT_SECURE_CONNECTION = 0x00008000


def mysql(sock: socket.socket) -> None:
    header = _recv_exact(sock, 4)
    length = int.from_bytes(header[:3], "little")
    if length > 65536:
        raise StartTLSError("MySQL greeting too large")
    payload = _recv_exact(sock, length)
    if payload[:1] == b"\xff":
        raise StartTLSError("MySQL server refused the connection: "
                            + payload[9:].decode("utf-8", "replace")[:80])
    if payload[:1] != b"\x0a":
        raise StartTLSError(f"not a MySQL protocol-10 greeting ({payload[:1].hex()})")
    end = payload.index(b"\x00", 1)               # server version, NUL-terminated
    pos = end + 1 + 4 + 8 + 1                      # thread id, auth data part 1, filler
    caps = struct.unpack("<H", payload[pos:pos + 2])[0]
    if not caps & _CLIENT_SSL:
        raise StartTLSError("server does not offer TLS (no CLIENT_SSL)")
    flags = _CLIENT_LONG_PASSWORD | _CLIENT_PROTOCOL_41 | _CLIENT_SSL | _CLIENT_SECURE_CONNECTION
    body = struct.pack("<IIB", flags, 16 * 1024 * 1024, 255) + b"\x00" * 23   # SSLRequest
    sock.sendall(len(body).to_bytes(3, "little") + b"\x01" + body)


DIALECTS = {"smtp": smtp, "imap": imap, "pop3": pop3, "postgres": postgres, "mysql": mysql}
