# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""WireGuard: one finding per [Peer], with or without a PresharedKey.

The WireGuard handshake is Curve25519 (classical). wg(8) describes PresharedKey
as "an additional layer of symmetric-key cryptography to be mixed into the
already existing public-key cryptography, for post-quantum resistance".

These files hold secrets (PrivateKey, PresharedKey). AGENTS.md hard rule 3: only
the *names* of the settings are looked at; no value is kept or reported.
"""

from __future__ import annotations

from pathlib import Path

from ..model import KEX, Observation
from .base import ParseResult, Plugin, lines


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    for p in paths:
        peers: list[tuple[int, bool]] = []          # (line of [Peer], has PresharedKey)
        section = ""
        for n, line in lines(p):
            if line.startswith("["):
                section = line.strip("[]").strip().lower()
                if section == "peer":
                    peers.append((n, False))
                continue
            key = line.split("=", 1)[0].strip().lower()   # the value is never looked at
            if section == "peer" and key == "presharedkey" and peers:
                peers[-1] = (peers[-1][0], True)
        for n, psk in peers:
            result.observations.append(Observation(
                f"file://{p}", "wireguard", KEX, "x25519+psk" if psk else "x25519", "configured",
                {"line": n, "peer_section": n}))
    return result


PLUGIN = Plugin(
    name="wireguard",
    paths=["/etc/wireguard/*.conf"],
    parse=parse,
)
