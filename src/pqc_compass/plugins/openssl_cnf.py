# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""OpenSSL's own configuration (openssl.cnf, RHEL crypto-policies): Groups, MinProtocol."""

from __future__ import annotations

import re
from pathlib import Path

from .base import ParseResult, Plugin, tls_directives

_DIRECTIVES = [
    (re.compile(r"^(?:Groups|Curves)\s*=\s*(.+)$", re.I), "groups"),
    (re.compile(r"^MinProtocol\s*=\s*(\S+)$", re.I), "minproto"),
]


def parse(paths: list[Path]) -> ParseResult:
    return tls_directives(paths, "openssl", _DIRECTIVES)


PLUGIN = Plugin(
    name="openssl",
    paths=["/etc/ssl/openssl.cnf", "/usr/lib/ssl/openssl.cnf",
           "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config"],
    parse=parse,
)
