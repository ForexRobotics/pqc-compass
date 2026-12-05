# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""strongSwan: IKEv2 key exchange in swanctl.conf (proposals, esp_proposals) and
the legacy ipsec.conf (ike=, esp=).

strongSwan 6.0 adds ML-KEM as an additional key exchange (RFC 9370): a proposal
such as aes256-sha256-x25519-ke1_mlkem768 runs X25519 first and ML-KEM-768 next
(strongSwan 6.0.0 release notes). This is reported as "x25519+mlkem768".
A connection with ppk_required = yes also mixes in a post-quantum preshared key
(RFC 8784); "+ppk" is added then.

`secrets { }` blocks and ipsec.secrets are never read (AGENTS.md hard rule 3).
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import KEX, Observation
from .base import ParseResult, Plugin, lines

_KE = re.compile(r"^(?:(ke[1-7])_)?(x25519|curve25519|x448|curve448|ecp(?:192|224|256|384|521)(?:bp)?"
                 r"|modp\d+(?:s\d+)?|mlkem(?:512|768|1024))$", re.I)
_CANON = {"x25519": "x25519", "curve25519": "x25519", "x448": "x448", "curve448": "x448",
          "ecp256": "secp256r1", "ecp384": "secp384r1", "ecp521": "secp521r1"}


def _canon(name: str) -> str:
    name = name.lower()
    if name.startswith("mlkem"):
        return name.upper()                       # MLKEM768, as the rules spell it
    return _CANON.get(name, name)


def key_exchanges(proposals: str) -> list[str]:
    """'aes256-sha256-x25519-ke1_mlkem768, aes256-sha256-ecp256' -> ['x25519+mlkem768', 'secp256r1']"""
    out: list[str] = []
    for proposal in proposals.split(","):
        base: list[str] = []
        extra: dict[str, list[str]] = {}
        for tok in proposal.strip().rstrip("!").split("-"):
            m = _KE.match(tok.strip())
            if not m:
                continue
            if m.group(1):
                extra.setdefault(m.group(1).lower(), []).append(_canon(m.group(2)))
            else:
                base.append(_canon(m.group(2)))
        adds = [extra[k][0].lower() for k in sorted(extra)]       # each additional exchange's first choice
        for b in base:
            out.append("+".join([b] + adds) if adds else b)
    return list(dict.fromkeys(out))


def _swanctl(p: Path, result: ParseResult) -> None:
    stack: list[str] = []
    pending: list[tuple[int, str, list[str]]] = []      # (line, connection, key exchanges)
    ppk: set[str] = set()
    for n, line in lines(p):
        if line.endswith("{"):
            stack.append(line[:-1].strip())
            continue
        if line == "}":
            if stack:
                stack.pop()
            continue
        if stack and stack[0] == "secrets":
            continue                                   # never read secrets
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        conn = stack[1] if len(stack) > 1 and stack[0] == "connections" else ""
        if key in ("proposals", "esp_proposals") and stack[:1] == ["connections"]:
            pending.append((n, conn, key_exchanges(value)))
        elif key == "ppk_required" and value.lower() in ("yes", "true", "1"):
            ppk.add(conn)
    for n, conn, kes in pending:
        for ke in kes:
            alg = ke + "+ppk" if conn in ppk else ke
            result.observations.append(Observation(f"file://{p}", "strongswan", KEX, alg, "configured",
                                                   {"line": n, "connection": conn}))


def _ipsec_conf(p: Path, result: ParseResult) -> None:
    conn = ""
    for n, line in lines(p):
        if line.startswith("conn "):
            conn = line.split(None, 1)[1].strip()
            continue
        key, _, value = line.partition("=")
        if key.strip() in ("ike", "esp"):
            for ke in key_exchanges(value):
                result.observations.append(Observation(f"file://{p}", "strongswan", KEX, ke, "configured",
                                                       {"line": n, "connection": conn}))


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    for p in paths:
        if p.name == "ipsec.conf" or p.parent.name == "ipsec.d":
            _ipsec_conf(p, result)
        else:
            _swanctl(p, result)
    return result


PLUGIN = Plugin(
    name="strongswan",
    paths=["/etc/swanctl/swanctl.conf", "/etc/swanctl/conf.d/*.conf",
           "/etc/strongswan/swanctl/swanctl.conf", "/etc/strongswan/swanctl/conf.d/*.conf",
           "/etc/ipsec.conf", "/etc/ipsec.d/*.conf", "/etc/strongswan/ipsec.conf"],
    parse=parse,
)
