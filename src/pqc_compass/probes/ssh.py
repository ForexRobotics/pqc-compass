# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""SSH probe: exchange version banners and read the server's KEXINIT.

No authentication is attempted and no key exchange is completed: the server
announces its algorithm lists in plaintext right after the banners.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from .. import __version__
from ..model import CIPHER, HOSTKEY, KEX, Observation
from .tls import Cursor

NAME_LISTS = [
    "kex_algorithms", "server_host_key_algorithms",
    "encryption_c2s", "encryption_s2c", "mac_c2s", "mac_s2c",
    "compression_c2s", "compression_s2c", "languages_c2s", "languages_s2c",
]

# OpenSSH 10.x client default KexAlgorithms order.
MODERN_CLIENT_KEX = [
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
]

# Pseudo-algorithms that only signal protocol extensions.
_MARKERS = ("ext-info-", "kex-strict-")


@dataclass
class SSHReport:
    target: str
    banner: str | None = None
    lists: dict[str, list[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _read_banner(sock: socket.socket) -> str:
    # RFC 4253 4.2: the server may send other lines before the version string.
    for _ in range(32):
        line = b""
        while not line.endswith(b"\n"):
            ch = sock.recv(1)
            if not ch:
                raise ConnectionError("connection closed before banner")
            line += ch
            if len(line) > 1024:
                raise ValueError("banner line too long")
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if text.startswith("SSH-"):
            return text
    raise ValueError("no SSH version string")


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != 20:
        raise ValueError(f"expected KEXINIT (20), got {payload[:1].hex()}")
    c = Cursor(payload)
    c.take(1 + 16)  # message type + cookie
    out: dict[str, list[str]] = {}
    for name in NAME_LISTS:
        raw = c.take(c.u32()).decode("ascii", "replace")
        out[name] = [a for a in raw.split(",") if a]
    return out


def probe_ssh(host: str, port: int = 22, *, timeout: float = 5.0) -> SSHReport:
    rep = SSHReport(f"ssh://{host}:{port}")
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(f"SSH-2.0-PQCCompass_{__version__}\r\n".encode())
            rep.banner = _read_banner(s)
            plen = struct.unpack("!I", _recv_exact(s, 4))[0]
            if plen > 256 * 1024:
                raise ValueError("packet too large")
            pkt = _recv_exact(s, plen)
            pad = pkt[0]
            rep.lists = parse_kexinit(pkt[1:plen - pad])
    except (OSError, ConnectionError, ValueError, IndexError, struct.error) as e:
        rep.errors.append(str(e) or e.__class__.__name__)
    return rep


def observations(rep: SSHReport) -> list[Observation]:
    t = rep.target
    obs: list[Observation] = []
    kex = [a for a in rep.lists.get("kex_algorithms", []) if not a.startswith(_MARKERS)]
    # SSH picks the first algorithm in the CLIENT's list that the server supports.
    chosen = next((a for a in MODERN_CLIENT_KEX if a in kex), None)
    if chosen:
        obs.append(Observation(t, "ssh", KEX, chosen, "negotiated",
                               {"client": "OpenSSH 10 defaults"}))
    for i, a in enumerate(kex):
        # Server preference order: a client normally gets the first algorithm both support.
        obs.append(Observation(t, "ssh", KEX, a, "supported", {"server_rank": i + 1}))
    for i, a in enumerate(rep.lists.get("server_host_key_algorithms", [])):
        obs.append(Observation(t, "ssh", HOSTKEY, a, "supported", {"server_rank": i + 1}))
    for a in rep.lists.get("encryption_s2c", []):
        obs.append(Observation(t, "ssh", CIPHER, a, "supported"))
    if rep.banner:
        for o in obs:
            o.detail["banner"] = rep.banner
    return obs
