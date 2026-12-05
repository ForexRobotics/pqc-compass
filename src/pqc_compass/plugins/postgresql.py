# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""PostgreSQL: ssl, ssl_min/max_protocol_version, ssl_ecdh_curve / ssl_groups,
ssl_cert_file, listen_addresses.

PostgreSQL chooses its own key-exchange groups instead of following OpenSSL:
up to 17 a single curve (`ssl_ecdh_curve`, default prime256v1), from 18 a list
(`ssl_groups`, default X25519:prime256v1). The defaults below were read with
`postgres --describe-config` from each distro's own package in this project's CI
(December 2026); a version missing here gets no inferred default.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import KEX, PROTOCOL, Observation
from .base import (
    ParseResult,
    Plugin,
    canon_group,
    is_file,
    lines,
    loopback_only,
    mark_local_only,
    versions_from,
)

# Built-in defaults by major version (upstream; distros may set ssl = on in the
# file). Seen in CI with `postgres -C` on 14 (Ubuntu 22.04), 15 (Debian 12),
# 16 (Ubuntu 24.04), 17 (Debian 13) and 18 (Ubuntu 26.04). PostgreSQL 13
# raised the default ssl_min_protocol_version to TLSv1.2 (13 release notes);
# 18 added the ssl_groups list in place of the single ssl_ecdh_curve.
_BASE = {"ssl": "off", "listen_addresses": "localhost"}
_UP_TO_17 = {**_BASE, "ssl_min_protocol_version": "TLSv1.2", "ssl_ecdh_curve": "prime256v1"}
_FROM_18 = {**_BASE, "ssl_min_protocol_version": "TLSv1.2", "ssl_groups": "X25519:prime256v1"}


def defaults_for(version: int | None) -> dict[str, str]:
    if version is None:
        return dict(_BASE)
    if version >= 18:
        return dict(_FROM_18)
    if version >= 13:
        return dict(_UP_TO_17)
    return dict(_BASE)          # 12 and older: out of upstream support, defaults not verified


_SETTING = re.compile(r"^([a-z_]+)\s*=?\s*(.*?)\s*$")
_ON = {"on", "true", "yes", "1"}


def _value(raw: str) -> str:
    return raw.strip().strip("'\"")


def _read(path: Path, values: dict[str, str], depth: int = 0) -> None:
    """Settings in file order; include / include_if_exists / include_dir are
    followed where they appear (later settings win, as in PostgreSQL)."""
    if depth > 5:
        return
    for _n, line in lines(path):
        m = _SETTING.match(line)
        if not m:
            continue
        key, val = m.group(1), _value(m.group(2))
        if key in ("include", "include_if_exists"):
            target = Path(val) if val.startswith("/") else path.parent / val
            if is_file(target):
                _read(target, values, depth + 1)
        elif key == "include_dir":
            d = Path(val) if val.startswith("/") else path.parent / val
            for conf in sorted(d.glob("*.conf")) if d.is_dir() else []:
                _read(conf, values, depth + 1)
        else:
            values[key] = val


def major_version(main: Path, values: dict[str, str]) -> int | None:
    m = re.search(r"/postgresql/(\d+)/", str(main))
    if m:
        return int(m.group(1))
    for d in (Path(values.get("data_directory", "")), main.parent):
        ver = d / "PG_VERSION"
        if is_file(ver):
            try:
                return int(ver.read_text().strip().split(".")[0])
            except ValueError:
                return None
    return None


def _adder(into: ParseResult, target: str, explicit: dict[str, str], detail: dict):
    def add(cat: str, alg: str, key: str) -> None:
        role = "configured" if key in explicit else "default"
        into.observations.append(Observation(target, "postgresql", cat, alg, role,
                                             {**detail, "setting": key}))
    return add


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    for main in (p for p in paths if p.name == "postgresql.conf"):
        explicit: dict[str, str] = {}
        _read(main, explicit)
        version = major_version(main, explicit)
        defaults = defaults_for(version)
        values = {**defaults, **explicit}
        cluster = ParseResult()
        add = _adder(cluster, f"file://{main}", explicit, {"version": version} if version else {})
        if values.get("ssl", "off").lower() not in _ON:
            add(PROTOCOL, "plaintext", "ssl")
        else:
            allowed = versions_from(values.get("ssl_min_protocol_version", ""))
            top = values.get("ssl_max_protocol_version", "")
            if top and versions_from(top):
                allowed = [v for v in allowed if v not in versions_from(top)[1:]]
            for v in allowed:
                add(PROTOCOL, v, "ssl_min_protocol_version")
            key = "ssl_groups" if "ssl_groups" in values else "ssl_ecdh_curve"
            for group in [g for g in values.get(key, "").split(":") if g]:
                add(KEX, canon_group(group), key)
            cert = values.get("ssl_cert_file", "")
            if cert and not cert.startswith("/") and values.get("data_directory"):
                cert = str(Path(values["data_directory"]) / cert)
            if cert and is_file(cert):
                result.add_cert(cert, main)
        listen = values.get("listen_addresses", "")
        if listen and loopback_only([a for a in listen.split(",")]):
            mark_local_only(cluster, f"listen_addresses = '{listen}': loopback only")
        result.observations += cluster.observations
    return result


PLUGIN = Plugin(
    name="postgresql",
    paths=["/etc/postgresql/*/*/postgresql.conf",                  # Debian/Ubuntu
           "/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf",  # RHEL
           "/var/lib/postgresql/data/postgresql.conf",             # Alpine, containers
           "/var/lib/postgresql/*/data/postgresql.conf"],
    parse=parse,
)
