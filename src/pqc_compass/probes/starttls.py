# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""STARTTLS for SMTP, IMAP and POP3: the plaintext opening a mail client sends
before TLS, and nothing more (AGENTS.md hard rule 1).

    SMTP (RFC 3207): greeting 220, EHLO, 250 listing STARTTLS, STARTTLS, 220
    IMAP (RFC 9051): greeting * OK, "a1 STARTTLS", "a1 OK"
    POP3 (RFC 2595): greeting +OK, STLS, +OK

After a successful exchange the socket is handed to the ClientHello logic.
"""

from __future__ import annotations

import socket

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


DIALECTS = {"smtp": smtp, "imap": imap, "pop3": pop3}
