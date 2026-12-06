# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""TLS probe built from raw ClientHello messages.

Key-exchange groups are tested by offering a group in ``supported_groups`` with an
*empty* ``key_share`` list.  A TLS 1.3 server that supports the group must answer
with a HelloRetryRequest naming it (RFC 8446, 4.1.4); one that does not answers
with an alert.  This means we never have to generate ML-KEM key shares ourselves,
and the probe works with any group codepoint, including ones not yet standardised.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..model import CERTIFICATE, KEX, PROTOCOL, Observation
from .certs import validity_observation
from .starttls import DIALECTS, StartTLSError

# --- registries -------------------------------------------------------------

# IANA TLS Supported Groups (selection).  Name -> codepoint.
GROUPS: dict[str, int] = {
    # hybrid / PQ (draft-ietf-tls-ecdhe-mlkem, draft-ietf-tls-mlkem)
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
    "MLKEM512": 0x0200,
    "MLKEM768": 0x0201,
    "MLKEM1024": 0x0202,
    "X25519Kyber768Draft00": 0x6399,  # obsolete pre-standard Kyber
    # classical ECDHE
    "x25519": 0x001D,
    "x448": 0x001E,
    "secp256r1": 0x0017,
    "secp384r1": 0x0018,
    "secp521r1": 0x0019,
    # finite-field DHE
    "ffdhe2048": 0x0100,
    "ffdhe3072": 0x0101,
    "ffdhe4096": 0x0102,
}
GROUP_NAMES = {v: k for k, v in GROUPS.items()}

# Order a modern client (Chrome / OpenSSL 3.5) would offer, used to learn which
# group the server actually picks for real-world clients.
MODERN_CLIENT_ORDER = [
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "x25519", "secp256r1", "secp384r1", "x448", "secp521r1",
]

VERSIONS = {"TLS1.0": 0x0301, "TLS1.1": 0x0302, "TLS1.2": 0x0303, "TLS1.3": 0x0304}
VERSION_NAMES = {v: k for k, v in VERSIONS.items()}

SIG_ALGS = [
    0x0403, 0x0503, 0x0603,          # ecdsa_secp{256,384,521}r1_sha{256,384,512}
    0x0807, 0x0808,                  # ed25519, ed448
    0x0804, 0x0805, 0x0806,          # rsa_pss_rsae_*
    0x0809, 0x080A, 0x080B,          # rsa_pss_pss_*
    0x0401, 0x0501, 0x0601,          # rsa_pkcs1_*
    0x0904, 0x0905, 0x0906,          # mldsa44/65/87 (draft-ietf-tls-mldsa)
    0x0201, 0x0203,                  # legacy sha1
]

TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,  # ECDHE AEAD
    0x009E, 0x009F,                                  # DHE-RSA GCM
    0xC009, 0xC013, 0xC00A, 0xC014,                  # ECDHE CBC
    0x009C, 0x009D, 0x002F, 0x0035,                  # static RSA key exchange
    0x000A,                                          # 3DES
]

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

ALERTS = {
    10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter",
    50: "decode_error", 70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 109: "missing_extension", 112: "unrecognized_name",
}


# --- ClientHello construction ----------------------------------------------

def _u8(b: bytes) -> bytes:
    return struct.pack("!B", len(b)) + b


def _u16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!H", ext_type) + _u16(body)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_client_hello(host: str, *, version: int = 0x0304, groups: list[int],
                       key_share_empty: bool = True) -> bytes:
    """Return a full TLS record containing a ClientHello."""
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna")
        exts += _ext(0x0000, _u16(b"\x00" + _u16(name)))
    exts += _ext(0x000A, _u16(b"".join(struct.pack("!H", g) for g in groups)))
    exts += _ext(0x000B, _u8(b"\x00"))  # ec_point_formats: uncompressed
    exts += _ext(0x000D, _u16(b"".join(struct.pack("!H", s) for s in SIG_ALGS)))
    exts += _ext(0xFF01, b"\x00")       # renegotiation_info (empty)
    if version == 0x0304:
        suites = TLS13_SUITES + TLS12_SUITES
        exts += _ext(0x002B, _u8(struct.pack("!H", 0x0304)))  # supported_versions
        exts += _ext(0x002D, _u8(b"\x01"))                     # psk_dhe_ke
        if key_share_empty:
            exts += _ext(0x0033, _u16(b""))
        legacy_version = 0x0303
    else:
        suites = TLS12_SUITES
        legacy_version = version

    body = struct.pack("!H", legacy_version)
    body += os.urandom(32)
    body += _u8(os.urandom(32))  # legacy_session_id
    body += _u16(b"".join(struct.pack("!H", s) for s in suites))
    body += _u8(b"\x00")         # compression: null
    body += _u16(exts)

    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _u16(hs)


# --- response parsing -------------------------------------------------------

@dataclass
class HelloResult:
    kind: str                     # "hrr", "server_hello", "alert", "error"
    version: int | None = None    # negotiated version (ServerHello) if known
    group: int | None = None      # selected group (HRR or ServerHello key_share)
    cipher_suite: int | None = None
    alert: str | None = None
    error: str | None = None


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _read_first_handshake(sock: socket.socket) -> HelloResult:
    hs_buf = b""
    while True:
        hdr = _recv_exact(sock, 5)
        ctype, _ver, length = hdr[0], hdr[1:3], struct.unpack("!H", hdr[3:5])[0]
        payload = _recv_exact(sock, length)
        if ctype == 0x15:  # alert
            desc = payload[1] if len(payload) > 1 else -1
            return HelloResult("alert", alert=ALERTS.get(desc, f"alert_{desc}"))
        if ctype != 0x16:
            return HelloResult("error", error=f"unexpected record type {ctype}")
        hs_buf += payload
        if len(hs_buf) >= 4:
            mlen = struct.unpack("!I", b"\x00" + hs_buf[1:4])[0]
            if len(hs_buf) >= 4 + mlen:
                if hs_buf[0] != 2:
                    return HelloResult("error", error=f"unexpected handshake type {hs_buf[0]}")
                return parse_server_hello(hs_buf[4:4 + mlen])


class Cursor:
    """Bounds-checked reader over a byte string."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise IndexError("truncated message")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("!I", self.take(4))[0]

    def remaining(self) -> int:
        return len(self.data) - self.pos


def parse_server_hello(body: bytes) -> HelloResult:
    c = Cursor(body)
    legacy_version = c.u16()
    random = c.take(32)
    c.take(c.u8())        # legacy_session_id_echo
    suite = c.u16()
    c.u8()                # compression method
    version, group = legacy_version, None
    if c.remaining() >= 2:
        exts = Cursor(c.take(c.u16()))
        while exts.remaining() >= 4:
            ext_type = exts.u16()
            ext_data = exts.take(exts.u16())
            if ext_type == 0x002B and len(ext_data) >= 2:      # supported_versions
                version = struct.unpack("!H", ext_data[:2])[0]
            elif ext_type == 0x0033 and len(ext_data) >= 2:    # key_share
                group = struct.unpack("!H", ext_data[:2])[0]
    kind = "hrr" if random == HRR_RANDOM else "server_hello"
    return HelloResult(kind, version=version, group=group, cipher_suite=suite)


def send_hello(host: str, port: int, record: bytes, timeout: float,
               starttls: Callable[[socket.socket], None] | None = None) -> HelloResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if starttls:
                starttls(s)
            s.sendall(record)
            try:
                return _read_first_handshake(s)
            except ConnectionError:
                # Some servers (Dovecot, for one) reject a ClientHello by closing the
                # connection without an alert: that is a "no", not a network failure.
                return HelloResult("alert", alert="closed_without_alert")
    except (OSError, ConnectionError, struct.error, IndexError, StartTLSError) as e:
        return HelloResult("error", error=str(e) or e.__class__.__name__)


# --- high level probe -------------------------------------------------------

@dataclass
class TLSReport:
    target: str
    versions: dict[str, bool] = field(default_factory=dict)
    groups: dict[str, bool] = field(default_factory=dict)
    preferred_group: str | None = None
    certificate: dict | None = None
    chain: list[dict] = field(default_factory=list)     # CA certificates the server sends
    errors: list[str] = field(default_factory=list)


def probe_tls(host: str, port: int = 443, *, timeout: float = 5.0,
              delay: float = 0.1, groups: list[str] | None = None,
              scheme: str = "tls", starttls: str | None = None) -> TLSReport:
    """Probe a TLS endpoint. `starttls` ("smtp", "imap", "pop3") runs that
    protocol's plaintext STARTTLS exchange on every connection first; `scheme`
    only labels the target (e.g. "smtp://host:25")."""
    target = f"{scheme}://{host}:{port}"
    upgrade = DIALECTS[starttls] if starttls else None
    rep = TLSReport(target)
    groups = groups or list(GROUPS)

    # 1. which group does the server pick for a modern client?
    offer = [GROUPS[g] for g in MODERN_CLIENT_ORDER]
    r = send_hello(host, port, build_client_hello(host, groups=offer), timeout, upgrade)
    if r.kind == "hrr" and r.group is not None:
        rep.preferred_group = GROUP_NAMES.get(r.group, f"0x{r.group:04x}")
        rep.versions["TLS1.3"] = True
    elif r.kind == "server_hello" and r.version == 0x0304:
        rep.versions["TLS1.3"] = True
    elif r.kind == "error":
        rep.errors.append(f"connect: {r.error}")
        return rep
    else:
        rep.versions["TLS1.3"] = False

    # 2. enumerate individual groups (TLS 1.3 only)
    if rep.versions.get("TLS1.3"):
        for name in groups:
            time.sleep(delay)
            r = send_hello(host, port, build_client_hello(host, groups=[GROUPS[name]]), timeout, upgrade)
            rep.groups[name] = r.kind == "hrr" and r.group == GROUPS[name]
            if r.kind == "error":
                rep.errors.append(f"{name}: {r.error}")

    # 3. legacy protocol versions
    for vname in ("TLS1.2", "TLS1.1", "TLS1.0"):
        time.sleep(delay)
        rec = build_client_hello(host, version=VERSIONS[vname],
                                 groups=[GROUPS["x25519"], GROUPS["secp256r1"], GROUPS["secp384r1"]])
        r = send_hello(host, port, rec, timeout, upgrade)
        rep.versions[vname] = r.kind == "server_hello" and r.version == VERSIONS[vname]

    # 4. certificates: the leaf, and the CA certificates the server sends with it
    time.sleep(delay)
    rep.certificate = fetch_certificate(host, port, timeout, upgrade)
    if rep.certificate and "chain_der" in rep.certificate:
        ders = rep.certificate.pop("chain_der")
    elif rep.versions.get("TLS1.2"):
        # Python before 3.13 cannot return the chain; in TLS 1.2 the Certificate
        # message is sent in the clear, so one more ordinary handshake reads it.
        time.sleep(delay)
        ders = fetch_chain_tls12(host, port, timeout, upgrade)
    else:
        ders = []
        if rep.certificate and "error" not in rep.certificate:
            rep.errors.append("certificate chain not read (TLS 1.3 only; needs Python 3.13+)")
    from .certs import describe_certificate
    for i, der in enumerate(ders[1:], start=1):
        try:
            rep.chain.append({**describe_certificate(der), "position": i})
        except ValueError:
            continue
    return rep


def fetch_certificate(host: str, port: int, timeout: float,
                      starttls: Callable[[socket.socket], None] | None = None) -> dict | None:
    """Fetch the leaf certificate (no validation: inventory only)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            if starttls:
                starttls(raw)
            sni = None if _is_ip(host) else host
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                der = s.getpeercert(binary_form=True)
                chain = _unverified_chain(s)
    except (OSError, ssl.SSLError, StartTLSError) as e:
        return {"error": str(e)}
    if not der:
        return None
    from .certs import describe_certificate
    out = describe_certificate(der)
    if chain is not None:
        out["chain_der"] = chain
    return out


def _unverified_chain(s: ssl.SSLSocket) -> list[bytes] | None:
    """The certificates as the server sent them (Python 3.13+), else None."""
    get = getattr(s, "get_unverified_chain", None)
    if get is None:
        return None
    try:
        items = get() or []
    except (ssl.SSLError, ValueError):
        return None
    return [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in items]


def fetch_chain_tls12(host: str, port: int, timeout: float,
                      starttls: Callable[[socket.socket], None] | None = None) -> list[bytes]:
    """The Certificate message of an ordinary TLS 1.2 handshake (sent in the clear).
    The connection is closed right after it; nothing else is sent."""
    rec = build_client_hello(host, version=VERSIONS["TLS1.2"],
                             groups=[GROUPS["x25519"], GROUPS["secp256r1"], GROUPS["secp384r1"]])
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if starttls:
                starttls(s)
            s.sendall(rec)
            buf = b""
            for _ in range(64):                       # bounded: a few records at most
                hdr = _recv_exact(s, 5)
                payload = _recv_exact(s, struct.unpack("!H", hdr[3:5])[0])
                if hdr[0] != 0x16:
                    return []
                buf += payload
                while len(buf) >= 4:
                    mtype, mlen = buf[0], struct.unpack("!I", b"\x00" + buf[1:4])[0]
                    if len(buf) < 4 + mlen:
                        break
                    body, buf = buf[4:4 + mlen], buf[4 + mlen:]
                    if mtype == 11:                   # Certificate
                        return _cert_list(body)
                    if mtype == 14:                   # ServerHelloDone without a Certificate
                        return []
    except (OSError, ConnectionError, StartTLSError, struct.error):
        return []
    return []


def _cert_list(body: bytes) -> list[bytes]:
    total = int.from_bytes(body[:3], "big")
    pos, end, out = 3, min(3 + total, len(body)), []
    while pos + 3 <= end:
        n = int.from_bytes(body[pos:pos + 3], "big")
        out.append(body[pos + 3:pos + 3 + n])
        pos += 3 + n
    return out


def observations(rep: TLSReport) -> list[Observation]:
    obs: list[Observation] = []
    t = rep.target
    for v, ok in rep.versions.items():
        if ok:
            obs.append(Observation(t, "tls", PROTOCOL, v, "supported"))
    if rep.preferred_group:
        obs.append(Observation(t, "tls", KEX, rep.preferred_group, "negotiated",
                               {"client": "modern (hybrid PQ offered first)"}))
    for g, ok in rep.groups.items():
        if ok:
            obs.append(Observation(t, "tls", KEX, g, "supported"))
    if rep.versions.get("TLS1.2") and not rep.versions.get("TLS1.3"):
        obs.append(Observation(t, "tls", KEX, "TLS1.2-ECDHE", "negotiated",
                               {"reason": "server has no TLS 1.3, no PQ key exchange possible"}))
    c = rep.certificate
    if c and "error" not in c:
        obs.append(Observation(t, "tls", CERTIFICATE, c["public_key"], "in-use", c))
        obs.append(Observation(t, "tls", "signature", c["signature_algorithm"], "in-use",
                               {"subject": c.get("subject")}))
        v = validity_observation(t, "tls", c, "in-use")
        if v:
            obs.append(v)
    for ca in rep.chain:
        obs.append(Observation(t, "tls", CERTIFICATE, ca["public_key"], "chain", ca))
        v = validity_observation(t, "tls", ca, "chain")
        if v:
            obs.append(v)
    return obs
