# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Redis and Valkey: tls-port, tls-protocols, tls-cert-file, bind.

Redis has no key-exchange setting and follows OpenSSL's default groups: in this
project's CI, Redis 7.0.15 and 8.0.x with TLS on negotiate x25519 on OpenSSL
3.0 and X25519MLKEM768 on OpenSSL 3.5, offering TLS 1.2 and 1.3 when
tls-protocols is not set. TLS is off unless tls-port is set.
"""

from __future__ import annotations

from pathlib import Path

from ..model import PROTOCOL, Observation
from .base import PROTO_NAMES, ParseResult, Plugin, is_file, lines, loopback_only, mark_local_only

_DEFAULT_PROTOCOLS = "TLSv1.2 TLSv1.3"


def _read(path: Path, values: dict[str, str], depth: int = 0) -> None:
    for _n, line in lines(path):
        key, _, val = line.partition(" ")
        key, val = key.lower(), val.strip().strip("\"'")
        if key == "include" and depth < 5:
            inc = Path(val)
            if is_file(inc):
                _read(inc, values, depth + 1)
        elif key:
            values[key] = val


def _adder(into: ParseResult, target: str, flavour: str, values: dict[str, str]):
    def add(alg: str, key: str) -> None:
        role = "configured" if key in values else "default"
        into.observations.append(Observation(target, flavour, PROTOCOL, alg, role, {"setting": key}))
    return add


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    for conf in paths:
        if "sentinel" in conf.name:
            continue
        values: dict[str, str] = {}
        _read(conf, values)
        flavour = "valkey" if "valkey" in str(conf) else "redis"
        found = ParseResult()
        add = _adder(found, f"file://{conf}", flavour, values)
        if values.get("tls-port", "0") in ("", "0"):
            if values.get("port", "6379") != "0":
                add("plaintext", "tls-port")
        else:
            for tok in values.get("tls-protocols", _DEFAULT_PROTOCOLS).split():
                name = PROTO_NAMES.get(tok.lower())
                if name:
                    add(name, "tls-protocols")
            cert = values.get("tls-cert-file", "")
            if cert and is_file(cert):
                result.add_cert(cert, conf)
        bind = values.get("bind", "")
        if bind and loopback_only(bind.split()):
            mark_local_only(found, f"bind {bind}: loopback only")
        result.observations += found.observations
    return result


PLUGIN = Plugin(
    name="redis",
    paths=["/etc/redis/redis.conf", "/etc/redis/redis-*.conf", "/etc/redis.conf",
           "/etc/valkey/valkey.conf", "/etc/valkey/valkey-*.conf"],
    parse=parse,
    default_kex="openssl",
)
