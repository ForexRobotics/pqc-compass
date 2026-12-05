# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""OpenVPN: the TLS control channel (tls-groups, ecdh-curve, tls-version-min, cert).

OpenVPN's control channel is TLS through OpenSSL; with no tls-groups it uses
OpenSSL's default groups (X25519MLKEM768 first from OpenSSL 3.5). The data
channel keys are derived from that handshake, so its key exchange is what a
recording attacker would need to break.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import PROTOCOL, Observation
from .base import ParseResult, Plugin, lines, tls_directives

_DIRECTIVES = [
    (re.compile(r"^(?:tls-groups|ecdh-curve)\s+(.+)$", re.I), "groups"),
    (re.compile(r"^cert\s+(.+)$", re.I), "cert"),
]
_MIN = re.compile(r"^tls-version-min\s+(1\.[0-3])\b", re.I)


def parse(paths: list[Path]) -> ParseResult:
    result = tls_directives(paths, "openvpn", _DIRECTIVES)
    for p in paths:
        for n, line in lines(p):
            m = _MIN.match(line)
            if m:
                result.observations.append(Observation(
                    f"file://{p}", "openvpn", PROTOCOL, "TLS" + m.group(1), "configured",
                    {"line": n, "product": "openvpn", "directive": "tls-version-min"}))
    return result


PLUGIN = Plugin(
    name="openvpn",
    paths=["/etc/openvpn/*.conf", "/etc/openvpn/server/*.conf", "/etc/openvpn/client/*.conf"],
    parse=parse,
    default_kex="openssl",
)
