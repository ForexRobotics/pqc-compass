# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""HAProxy: ssl-default-bind-curves / curves."""

from __future__ import annotations

import re
from pathlib import Path

from .base import ParseResult, Plugin, tls_directives

_DIRECTIVES = [
    (re.compile(r"^(?:ssl-default-bind-curves|curves)\s+(.+)$", re.I), "groups"),
]


def parse(paths: list[Path]) -> ParseResult:
    return tls_directives(paths, "haproxy", _DIRECTIVES)


PLUGIN = Plugin(
    name="haproxy",
    paths=["/etc/haproxy/haproxy.cfg"],
    parse=parse,
    default_kex="openssl",
)
