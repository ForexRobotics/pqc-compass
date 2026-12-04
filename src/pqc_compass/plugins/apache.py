# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Apache httpd (mod_ssl): SSLProtocol, SSLOpenSSLConfCmd Groups/Curves, SSLCertificateFile."""

from __future__ import annotations

import re
from pathlib import Path

from .base import ParseResult, Plugin, tls_directives

_DIRECTIVES = [
    (re.compile(r"^SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(.+)$", re.I), "groups"),
    (re.compile(r"^SSLProtocol\s+(.+)$", re.I), "protocols"),
    (re.compile(r"^SSLCertificateFile\s+(\S+)$", re.I), "cert"),
]
_SERVER_ROOT = re.compile(r"^ServerRoot\s+(\S+)$", re.I)


def parse(paths: list[Path]) -> ParseResult:
    return tls_directives(paths, "apache", _DIRECTIVES)


def include_base(entry: str, line: str) -> str:
    """Relative includes resolve against ServerRoot: the main file's directory on
    Debian/Ubuntu/Alpine, /etc/httpd on RHEL, unless ServerRoot says otherwise."""
    m = _SERVER_ROOT.match(line)
    return m.group(1).strip("\"'") if m else ""


PLUGIN = Plugin(
    name="apache",
    paths=["/etc/apache2/**/*.conf", "/etc/apache2/sites-enabled/*",   # Debian/Ubuntu/Alpine
           "/etc/httpd/conf/*.conf", "/etc/httpd/conf.d/*.conf"],      # RHEL
    parse=parse,
    entry=["/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf"],
    include=re.compile(r"^Include(?:Optional)?\s+(\S+)$", re.I),
    include_base=include_base,
    default_kex="openssl",
)
