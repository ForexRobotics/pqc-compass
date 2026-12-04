# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""nginx: ssl_protocols, ssl_ecdh_curve / ssl_conf_command Groups, ssl_certificate."""

from __future__ import annotations

import re
from pathlib import Path

from ..model import PROTOCOL
from .base import ParseResult, Plugin, tls_directives

_DIRECTIVES = [
    (re.compile(r"^ssl_ecdh_curve\s+(.+?);?$", re.I), "groups"),
    (re.compile(r"^ssl_conf_command\s+(?:Groups|Curves)\s+(.+?);?$", re.I), "groups"),
    (re.compile(r"^ssl_protocols\s+(.+?);?$", re.I), "protocols"),
    (re.compile(r"^ssl_certificate\s+(\S+?);?$", re.I), "cert"),
]


def _context(blocks: list[str]) -> str:
    return "server" if "server" in blocks else "http"


def parse(paths: list[Path]) -> ParseResult:
    result = tls_directives(paths, "nginx", _DIRECTIVES, context_of=_context)
    _mark_overridden_protocols(result)
    return result


def _mark_overridden_protocols(result: ParseResult) -> None:
    """ssl_protocols in a server block replaces the http-level value.

    Ubuntu's stock nginx.conf sets `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`
    at http level, while the sites override it. Those http-level versions only
    reach server blocks that set no ssl_protocols of their own, so they are
    reported as "overridden" (low score) rather than as in use. A network scan
    shows what is really offered.
    """
    obs = result.observations
    if not any(o.category == PROTOCOL and o.detail.get("context") == "server" for o in obs):
        return
    for o in obs:
        if o.category == PROTOCOL and o.detail.get("context") == "http":
            o.role = "overridden"
            o.detail["note"] = ("http-level ssl_protocols; server blocks that set their own "
                                "ssl_protocols do not use it. Confirm with `pqc-compass scan`.")


PLUGIN = Plugin(
    name="nginx",
    paths=["/etc/nginx/nginx.conf", "/etc/nginx/**/*.conf", "/etc/nginx/sites-enabled/*"],
    parse=parse,
    entry=["/etc/nginx/nginx.conf"],
    include=re.compile(r"^include\s+(\S+?);?$", re.I),   # relative to the prefix, /etc/nginx
    default_kex="openssl",
)
