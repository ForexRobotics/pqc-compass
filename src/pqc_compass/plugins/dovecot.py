# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Dovecot IMAP/POP3: ssl, ssl_min_protocol, ssl_curve_list, certificate.

With `ssl_curve_list` empty (the default), Dovecot leaves the groups to OpenSSL,
so the system OpenSSL's default applies (default_kex). On this host the plugin
asks `doveconf` for effective values; under --root it reads dovecot.conf and
conf.d. Setting names: Dovecot 2.3 (Ubuntu 24.04), plus `ssl_server_cert_file`
(2.4).
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import KEX, PROTOCOL, Observation
from .base import ParseResult, Plugin, canon_group, is_file, lines, run_tool, split_list, versions_from

_KEYS = ["ssl", "ssl_min_protocol", "ssl_curve_list", "ssl_cert", "ssl_server_cert_file"]
_SETTING = re.compile(r"^([a-z_]+)\s*=\s*(.*)$")


def _files_values(paths: list[Path]) -> dict[str, str]:
    values: dict[str, str] = {}
    for p in paths:
        for _n, line in lines(p):
            m = _SETTING.match(line)
            if m and m.group(1) in _KEYS:
                values[m.group(1)] = m.group(2).strip()
    return values


def _doveconf() -> tuple[dict[str, str], set[str]] | None:
    explicit_text = run_tool(["doveconf", "-n"])
    if explicit_text is None:
        return None
    values: dict[str, str] = {}
    for key in _KEYS:
        out = run_tool(["doveconf", "-h", key])
        if out is not None:
            values[key] = out.strip()
    explicit = {m.group(1) for line in explicit_text.splitlines() if (m := _SETTING.match(line.strip()))}
    return values, explicit


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    main = next((p for p in paths if p.name == "dovecot.conf"), None)
    if main is None:
        return result
    queried = _doveconf() if str(main) == "/etc/dovecot/dovecot.conf" else None
    if queried:
        values, explicit = queried
    else:
        values = _files_values(paths)
        explicit = set(values)
    target = f"file://{main}"
    role = lambda key: "configured" if key in explicit else "default"  # noqa: E731
    add = lambda cat, alg, key: result.observations.append(  # noqa: E731
        Observation(target, "dovecot", cat, alg, role(key), {"setting": key}))

    if values.get("ssl", "yes").lower() == "no":
        add(PROTOCOL, "plaintext", "ssl")
        return result
    for version in versions_from(values.get("ssl_min_protocol", "")):
        add(PROTOCOL, version, "ssl_min_protocol")
    for group in split_list(values.get("ssl_curve_list", ""), ":,"):
        add(KEX, canon_group(group), "ssl_curve_list")
    cert = (values.get("ssl_server_cert_file") or values.get("ssl_cert", "")).lstrip("<").strip()
    if cert and is_file(cert):
        result.add_cert(cert, main)
    return result


PLUGIN = Plugin(
    name="dovecot",
    paths=["/etc/dovecot/dovecot.conf", "/etc/dovecot/conf.d/*.conf", "/etc/dovecot/local.conf"],
    parse=parse,
    entry=["/etc/dovecot/dovecot.conf"],
    default_kex="openssl",
    one_config=True,
)
