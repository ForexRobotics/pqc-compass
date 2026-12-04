# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""OpenSSH server: KexAlgorithms, HostKeyAlgorithms, Ciphers."""

from __future__ import annotations

from pathlib import Path

from ..model import CIPHER, HOSTKEY, KEX, Observation
from .base import ParseResult, Plugin, lines, split_list

_DIRECTIVES = {"kexalgorithms": KEX, "hostkeyalgorithms": HOSTKEY, "ciphers": CIPHER}
_MODES = {"+": "append", "-": "remove", "^": "prepend"}


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    for p in paths:
        for n, line in lines(p):
            parts = line.split(None, 1)
            if len(parts) != 2 or parts[0].lower() not in _DIRECTIVES:
                continue
            value, mode = parts[1], "replace"
            if value[:1] in _MODES:
                mode, value = _MODES[value[0]], value[1:]
            if mode == "remove":  # "-alg" takes an algorithm away: nothing to inventory
                continue
            for alg in split_list(value, ","):
                result.observations.append(Observation(
                    f"file://{p}", "sshd", _DIRECTIVES[parts[0].lower()], alg, "configured",
                    {"line": n, "directive": parts[0], "mode": mode}))
    return result


PLUGIN = Plugin(
    name="sshd",
    paths=["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"],
    parse=parse,
    default_kex="openssh",
    one_config=True,
)
