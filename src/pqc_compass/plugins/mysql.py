# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""MySQL and MariaDB: TLS on/off, tls_version, certificate, bind_address.

Seen in this project's CI on each distro's own packages (December 2026):
MySQL 8.0.46 and 8.4.13 offer only P-256/P-384/P-521 for key exchange, also with
OpenSSL 3.5, and have no setting for it that we know of; MariaDB follows
OpenSSL's default groups (11.8 with OpenSSL 3.5 negotiates X25519MLKEM768), and
MariaDB 10.11 ships with TLS off.

On this host the plugin asks `mysqld` / `mariadbd --verbose --help` for
effective values (read-only: it prints options and exits); under --root it reads
the [mysqld]/[mariadb]/[mariadbd]/[server] sections of the option files.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from ..model import KEX, PROTOCOL, Observation
from .base import (
    ParseResult,
    Plugin,
    canon_group,
    is_file,
    loopback_only,
    mark_local_only,
    read,
    run_tool,
    split_list,
)

MYSQL_GROUPS = ["secp256r1", "secp384r1", "secp521r1"]   # observed, see module docstring
_KEYS = {"ssl", "tls_version", "ssl_cert", "bind_address", "datadir", "require_secure_transport", "tls_kex"}
# MySQL 26.7 added PQ key exchange: with OpenSSL 3.5+ it prefers PQ groups by
# default and takes a list in tls_kex (MySQL 26.7 Reference Manual, "Post-Quantum
# Cryptography"). Before that, MySQL picks P-256/P-384/P-521 itself.
PQ_FROM = (26, 7)
_VER = re.compile(r"\bVer\s+(\d+)\.(\d+)")


def server_version(server: str) -> tuple[int, int] | None:
    m = _VER.search(run_tool([server, "--version"]) or "")
    return (int(m.group(1)), int(m.group(2))) if m else None
_SECTIONS = {"mysqld", "mariadb", "mariadbd", "server"}
_NAMES = {"tlsv1": "TLS1.0", "tlsv1.0": "TLS1.0", "tlsv1.1": "TLS1.1", "tlsv1.2": "TLS1.2",
          "tlsv1.3": "TLS1.3"}


def _norm(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _from_help(text: str) -> dict[str, str]:
    """Rows of the "Variables (--variable-name=value)" table of --verbose --help."""
    values: dict[str, str] = {}
    in_table = False
    for line in text.splitlines():
        if line.startswith("Variables (--variable-name=value)"):
            in_table = True
            continue
        if not in_table or line.startswith("---") or not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and _norm(parts[0]) in _KEYS:
            v = parts[1].strip()
            values[_norm(parts[0])] = "" if v == "(No default value)" else v
    return values


def _from_files(paths: list[Path]) -> dict[str, str]:
    values: dict[str, str] = {}
    for p in paths:
        section = None
        for raw in read(p).splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(";"):
                continue
            m = re.match(r"^\[([^\]]+)\]$", line)
            if m:
                section = m.group(1).strip().lower()
                continue
            if section in _SECTIONS:
                key, _, val = line.partition("=")
                if _norm(key) in _KEYS:
                    values[_norm(key)] = val.strip().strip("'\"") if _ else "ON"
    return values


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    if not paths:
        return result
    main = next((p for p in paths if p.name in ("my.cnf", "mariadb.cnf")), paths[0])
    server = shutil.which("mariadbd") or shutil.which("mysqld")
    flavour = "mariadb" if server and "mariadb" in server else "mysql"
    here = str(main).startswith(("/etc/mysql/", "/etc/my.cnf"))
    if here and not server:
        return result            # option files left behind, or a client only: no server here
    explicit = _from_files(paths)
    values = None
    if server and here:
        out = run_tool([server, "--verbose", "--help"], timeout=15)
        values = _from_help(out) if out else None
    if values is None:
        values = explicit
        if any("mariadb" in p.name or "mariadb" in p.parent.name for p in paths):
            flavour = "mariadb"
    target = f"file://{main}"
    found = ParseResult()

    def add(cat: str, alg: str, key: str) -> None:
        role = "configured" if key in explicit else "default"
        found.observations.append(Observation(target, flavour, cat, alg, role, {"setting": key}))

    ssl = values.get("ssl", "").upper()
    if ssl in ("FALSE", "OFF", "0") or (flavour == "mariadb" and ssl == "" and not values.get("ssl_cert")):
        add(PROTOCOL, "plaintext", "ssl")
    else:
        for tok in split_list(values.get("tls_version", ""), ","):
            name = _NAMES.get(tok.lower())
            if name:
                add(PROTOCOL, name, "tls_version")
        version = server_version(server) if (server and here and flavour == "mysql") else None
        if flavour == "mysql" and values.get("tls_kex"):
            for group in split_list(values["tls_kex"], ":,"):
                add(KEX, canon_group(group), "tls_kex")
        elif flavour == "mysql" and version is not None and version >= PQ_FROM:
            pass                 # follows OpenSSL's defaults: added by `local` as for other services
        elif flavour == "mysql":
            for group in MYSQL_GROUPS:
                found.observations.append(Observation(
                    target, flavour, KEX, group, "default",
                    {"setting": "(none)", "note": "MySQL picks P-256/P-384/P-521 itself"}))
        cert = values.get("ssl_cert") or ""
        if not cert and values.get("datadir"):
            auto = Path(values["datadir"]) / "server-cert.pem"   # MySQL's auto-generated certificate
            cert = str(auto) if is_file(auto) else ""
        if cert and is_file(cert):
            result.add_cert(cert, main)
    bind = values.get("bind_address", "")
    if bind and loopback_only(bind.split(",")):
        mark_local_only(found, f"bind_address = {bind}: loopback only")
    result.observations += found.observations
    return result


PLUGIN = Plugin(
    name="mysql",
    paths=["/etc/mysql/my.cnf", "/etc/mysql/mariadb.cnf", "/etc/mysql/**/*.cnf",   # Debian/Ubuntu
           "/etc/my.cnf", "/etc/my.cnf.d/*.cnf"],                                   # RHEL, Alpine
    parse=parse,
    default_kex="openssl",   # MariaDB follows OpenSSL; MySQL's own groups are reported above
    one_config=True,
)
