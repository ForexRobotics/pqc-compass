# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""OPC UA endpoint discovery over opc.tcp (OPC 10000-6 UA TCP / UA Binary).

Sends exactly what any OPC UA client sends before it chooses an endpoint:

    HEL                     transport Hello
    OPN  SecurityPolicy#None OpenSecureChannel (discovery channel, no certificate)
    MSG  GetEndpoints        no session, no user, no authentication
    CLO  CloseSecureChannel

and reads each endpoint's SecurityPolicyUri, SecurityMode, SecurityLevel,
user token types and ServerCertificate (public). It never creates a session,
never activates one and never reads or writes a node.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Any

from ..model import CERTIFICATE, Observation
from .certs import describe_certificate, validity_observation

SECURITY_POLICY = "security-policy"
SECURITY_MODE = "security-mode"

_POLICY_PREFIX = "http://opcfoundation.org/UA/SecurityPolicy#"
_MODES = {1: "None", 2: "Sign", 3: "SignAndEncrypt"}
_TOKENS = {0: "Anonymous", 1: "UserName", 2: "Certificate", 3: "IssuedToken"}

# Binary encoding NodeIds (namespace 0), OPC 10000-6 / NodeIds.csv
_OPEN_REQ, _OPEN_RESP = 446, 449
_GETEP_REQ, _GETEP_RESP = 428, 431
_CLOSE_REQ = 452
_SERVICE_FAULT = 397

MAX_MESSAGE = 1 << 22                    # what we accept from the server


# --- encoding -------------------------------------------------------------------------

def _string(s: str | None) -> bytes:
    if s is None:
        return struct.pack("<i", -1)
    b = s.encode()
    return struct.pack("<i", len(b)) + b


def _bytestring(b: bytes | None) -> bytes:
    return struct.pack("<i", -1) if b is None else struct.pack("<i", len(b)) + b


def _nodeid(i: int) -> bytes:
    return bytes([1, 0]) + struct.pack("<H", i)          # four-byte encoding, ns 0


def _request_header(handle: int) -> bytes:
    return (b"\x00\x00"                                  # AuthenticationToken: null NodeId
            + struct.pack("<q", 0)                       # Timestamp
            + struct.pack("<I", handle)                  # RequestHandle
            + struct.pack("<I", 0)                       # ReturnDiagnostics
            + _string(None)                              # AuditEntryId
            + struct.pack("<I", 10000)                   # TimeoutHint (ms)
            + b"\x00\x00\x00")                           # AdditionalHeader: null ExtensionObject


def hello(endpoint_url: str) -> bytes:
    body = struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + _string(endpoint_url)
    return b"HELF" + struct.pack("<I", 8 + len(body)) + body


def open_secure_channel() -> bytes:
    sec = struct.pack("<I", 0) + _string(_POLICY_PREFIX + "None") + _bytestring(None) + _bytestring(None)
    seq = struct.pack("<II", 1, 1)                       # SequenceNumber, RequestId
    body = (_nodeid(_OPEN_REQ) + _request_header(1)
            + struct.pack("<I", 0)                       # ClientProtocolVersion
            + struct.pack("<I", 0)                       # RequestType: Issue
            + struct.pack("<I", 1)                       # SecurityMode: None
            + _bytestring(b"")                           # ClientNonce
            + struct.pack("<I", 60000))                  # RequestedLifetime
    msg = sec + seq + body
    return b"OPNF" + struct.pack("<I", 8 + len(msg)) + msg


def _symmetric(kind: bytes, channel: int, token: int, seq: int, body: bytes) -> bytes:
    msg = struct.pack("<IIII", channel, token, seq, seq) + body
    return kind + b"F" + struct.pack("<I", 8 + len(msg)) + msg


def get_endpoints(channel: int, token: int, endpoint_url: str) -> bytes:
    body = (_nodeid(_GETEP_REQ) + _request_header(2) + _string(endpoint_url)
            + struct.pack("<i", 0)                       # LocaleIds: empty
            + struct.pack("<i", 0))                      # ProfileUris: empty
    return _symmetric(b"MSG", channel, token, 2, body)


def close_secure_channel(channel: int, token: int) -> bytes:
    return _symmetric(b"CLO", channel, token, 3, _nodeid(_CLOSE_REQ) + _request_header(3))


# --- decoding -------------------------------------------------------------------------

class _Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data, self.pos = data, pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("truncated OPC UA message")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def bytestring(self) -> bytes | None:
        n = self.i32()
        return None if n < 0 else self.take(n)

    def string(self) -> str | None:
        b = self.bytestring()
        return None if b is None else b.decode("utf-8", "replace")

    def array(self, item) -> list:
        n = self.i32()
        if n > 10000:
            raise ValueError("implausible array length")
        return [item() for _ in range(max(n, 0))]

    def nodeid(self) -> int | str:
        enc = self.u8()
        kind = enc & 0x3F
        if kind == 0:
            return self.u8()
        if kind == 1:
            self.u8()
            return struct.unpack("<H", self.take(2))[0]
        if kind == 2:
            self.take(2)
            return self.u32()
        if kind == 3:
            self.take(2)
            return f"s={self.string()}"
        if kind == 4:
            self.take(2)
            return "g=" + self.take(16).hex()
        if kind == 5:
            self.take(2)
            return f"b={self.bytestring()!r}"
        raise ValueError(f"unknown NodeId encoding {enc}")

    def localized_text(self) -> str | None:
        mask = self.u8()
        if mask & 1:
            self.string()
        return self.string() if mask & 2 else None

    def extension_object(self) -> None:
        self.nodeid()
        enc = self.u8()
        if enc in (1, 2):
            self.bytestring()

    def diagnostic_info(self) -> None:
        mask = self.u8()
        for bit in (1, 2, 4, 8):
            if mask & bit:
                self.i32()
        if mask & 0x10:
            self.string()
        if mask & 0x20:
            self.u32()
        if mask & 0x40:
            self.diagnostic_info()

    def response_header(self) -> int:
        self.take(8)                                     # Timestamp
        self.u32()                                       # RequestHandle
        status = self.u32()                              # ServiceResult
        self.diagnostic_info()
        self.array(self.string)                          # StringTable
        self.extension_object()                          # AdditionalHeader
        return status


@dataclass
class Endpoint:
    url: str | None
    security_policy: str
    security_mode: str
    security_level: int
    user_tokens: list[str]
    transport_profile: str | None
    application_uri: str | None
    product_uri: str | None
    application_name: str | None
    certificate: bytes | None


def _endpoint(r: _Reader) -> Endpoint:
    url = r.string()
    app_uri, product_uri = r.string(), r.string()        # ApplicationDescription
    app_name = r.localized_text()
    r.u32()                                              # ApplicationType
    r.string()                                           # GatewayServerUri
    r.string()                                           # DiscoveryProfileUri
    r.array(r.string)                                    # DiscoveryUrls
    cert = r.bytestring()
    mode = r.u32()
    policy = r.string() or ""

    def token() -> str:
        r.string()                                       # PolicyId
        t = r.u32()
        r.string()                                       # IssuedTokenType
        r.string()                                       # IssuerEndpointUrl
        r.string()                                       # SecurityPolicyUri
        return _TOKENS.get(t, str(t))

    tokens = r.array(token)
    profile = r.string()
    level = r.u8()
    return Endpoint(url, policy.removeprefix(_POLICY_PREFIX), _MODES.get(mode, str(mode)), level,
                    tokens, profile, app_uri, product_uri, app_name, cert or None)


def parse_get_endpoints_response(message: bytes) -> list[Endpoint]:
    """`message` is a whole MSG chunk (header included)."""
    r = _Reader(message, 8 + 16)                         # header, channel/token/seq/request
    typ = r.nodeid()
    if typ == _SERVICE_FAULT:
        r.response_header()
        raise ValueError("server returned a ServiceFault for GetEndpoints")
    if typ != _GETEP_RESP:
        raise ValueError(f"unexpected response type {typ}")
    status = r.response_header()
    if status & 0x80000000:
        raise ValueError(f"GetEndpoints failed: status 0x{status:08X}")
    return r.array(lambda: _endpoint(r))


def parse_open_response(message: bytes) -> tuple[int, int]:
    """(SecureChannelId, TokenId) from an OPN response."""
    r = _Reader(message, 8)
    r.u32()                                              # SecureChannelId (header)
    r.string()                                           # SecurityPolicyUri
    r.bytestring()                                       # SenderCertificate
    r.bytestring()                                       # ReceiverCertificateThumbprint
    r.take(8)                                            # SequenceNumber, RequestId
    typ = r.nodeid()
    if typ != _OPEN_RESP:
        raise ValueError(f"OpenSecureChannel refused (response type {typ})")
    status = r.response_header()
    if status & 0x80000000:
        raise ValueError(f"OpenSecureChannel failed: status 0x{status:08X}")
    r.u32()                                              # ServerProtocolVersion
    channel, token = r.u32(), r.u32()                    # ChannelSecurityToken
    return channel, token


def _error_message(message: bytes) -> str:
    r = _Reader(message, 8)
    code = r.u32()
    reason = r.string() or ""
    return f"server error 0x{code:08X} {reason}".strip()


# --- probe ----------------------------------------------------------------------------

@dataclass
class OpcuaReport:
    target: str
    endpoint_url: str
    endpoints: list[Endpoint] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _recv_message(sock: socket.socket) -> bytes:
    head = _recv_exact(sock, 8)
    size = struct.unpack("<I", head[4:8])[0]
    if not 8 <= size <= MAX_MESSAGE:
        raise ValueError(f"implausible message size {size}")
    msg = head + _recv_exact(sock, size - 8)
    if msg[:3] == b"ERR":
        raise ValueError(_error_message(msg))
    if msg[3:4] != b"F":
        raise ValueError("chunked responses are not supported")
    return msg


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def probe_opcua(host: str, port: int, path: str = "", timeout: float = 5.0) -> OpcuaReport:
    url = f"opc.tcp://{host}:{port}{path}"
    rep = OpcuaReport(target=f"opc.tcp://{host}:{port}", endpoint_url=url)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(hello(url))
            ack = _recv_message(s)
            if ack[:3] != b"ACK":
                raise ValueError(f"expected ACK, got {ack[:3]!r}")
            s.sendall(open_secure_channel())
            channel, token = parse_open_response(_recv_message(s))
            s.sendall(get_endpoints(channel, token, url))
            rep.endpoints = parse_get_endpoints_response(_recv_message(s))
            try:
                s.sendall(close_secure_channel(channel, token))
            except OSError:
                pass
    except (OSError, ValueError, ConnectionError) as e:
        rep.errors.append(str(e) or e.__class__.__name__)
    return rep


def chosen(endpoints: list[Endpoint]) -> Endpoint | None:
    """The endpoint a client picks: the highest SecurityLevel among those that
    sign and encrypt (OPC 10000-4, EndpointDescription: "a higher value means more
    secure"), else the highest of all."""
    best = [e for e in endpoints if e.security_mode == "SignAndEncrypt"] or endpoints
    return max(best, key=lambda e: e.security_level) if best else None


def observations(rep: OpcuaReport) -> list[Observation]:
    obs: list[Observation] = []
    t = rep.target
    seen_certs: set[bytes] = set()
    pick = chosen(rep.endpoints)
    for ep in rep.endpoints:
        d: dict[str, Any] = {"endpoint_url": ep.url, "security_mode": ep.security_mode,
                             "security_level": ep.security_level, "user_tokens": ep.user_tokens,
                             "application_uri": ep.application_uri, "product_uri": ep.product_uri,
                             "application_name": ep.application_name}
        role = "negotiated" if ep is pick else "supported"
        obs.append(Observation(t, "opcua", SECURITY_POLICY, ep.security_policy, role, d))
        if ep.security_mode in ("None", "Sign") and ep.security_policy != "None":
            obs.append(Observation(t, "opcua", SECURITY_MODE, f"mode-{ep.security_mode}", "supported", d))
        if ep.certificate and ep.certificate not in seen_certs:
            seen_certs.add(ep.certificate)
            try:
                c = describe_certificate(ep.certificate)
            except ValueError:
                continue
            obs.append(Observation(t, "opcua", CERTIFICATE, c["public_key"], "in-use", c))
            obs.append(Observation(t, "opcua", "signature", c["signature_algorithm"], "in-use",
                                   {"subject": c.get("subject")}))
            v = validity_observation(t, "opcua", c, "in-use")
            if v:
                obs.append(v)
    return obs
