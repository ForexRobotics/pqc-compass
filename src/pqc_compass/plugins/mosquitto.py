# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Mosquitto (MQTT broker): one target per listener, `file://<conf>#listener-<port>`.

Observed on Mosquitto 2.0.18 (Ubuntu 24.04, OpenSSL 3.0) and re-checked in CI:
- a listener with `certfile` speaks TLS 1.2 and 1.3 unless `tls_version` says
  otherwise, and `tls_version` is a minimum (tlsv1.2 -> 1.2 and 1.3);
- Mosquitto sets no key-exchange groups, so OpenSSL's defaults apply;
- a listener without `certfile` (or `psk_hint`) is plain MQTT.
With no listener at all, Mosquitto 2.x listens on loopback only.
"""

from __future__ import annotations

from pathlib import Path

from ..model import PROTOCOL, Observation
from .base import ParseResult, Plugin, is_file, lines, loopback_only, mark_local_only

_MIN = {"tlsv1.1": ["TLS1.1", "TLS1.2", "TLS1.3"], "tlsv1.2": ["TLS1.2", "TLS1.3"], "tlsv1.3": ["TLS1.3"]}


class _Listener:
    def __init__(self, path: Path, line: int, port: str, address: str):
        self.path, self.line, self.port, self.address = path, line, port, address
        self.cert = self.psk = ""
        self.tls_version = ""
        self.tls_line = 0


def _listeners(paths: list[Path]) -> list[_Listener]:
    out: list[_Listener] = []
    for p in paths:
        current: _Listener | None = None
        for n, line in lines(p):
            key, _, value = line.partition(" ")
            key, value = key.lower(), value.strip()
            if key == "listener":
                port, _, addr = value.partition(" ")
                current = _Listener(p, n, port, addr.strip())
                out.append(current)
            elif current is None:
                continue
            elif key == "certfile":
                current.cert = value
            elif key == "psk_hint":
                current.psk = "yes"            # only whether it is set; never the PSK file
            elif key == "tls_version":
                current.tls_version, current.tls_line = value.lower(), n
            elif key == "bind_interface" and value == "lo":
                current.address = "127.0.0.1"
    return out


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    listeners = _listeners(paths)
    if paths and not listeners:
        main = next((p for p in paths if p.name == "mosquitto.conf"), paths[0])
        found = ParseResult()
        found.observations.append(Observation(f"file://{main}#listener-1883", "mosquitto", PROTOCOL,
                                              "plaintext", "default", {"setting": "(no listener)"}))
        mark_local_only(found, "no listener configured: Mosquitto 2.x listens on loopback only")
        return found
    for lst in listeners:
        target = f"file://{lst.path}#listener-{lst.port}"
        found = ParseResult()
        d = {"line": lst.line, "listener": lst.port}
        if not lst.cert and not lst.psk:
            found.observations.append(Observation(target, "mosquitto", PROTOCOL, "plaintext",
                                                  "configured", d))
        elif lst.tls_version in _MIN:
            for v in _MIN[lst.tls_version]:
                found.observations.append(Observation(target, "mosquitto", PROTOCOL, v, "configured",
                                                      {**d, "line": lst.tls_line, "setting": "tls_version"}))
        else:
            for v in ("TLS1.2", "TLS1.3"):
                found.observations.append(Observation(target, "mosquitto", PROTOCOL, v, "default", d))
        if lst.cert and is_file(lst.cert):
            result.add_cert(lst.cert, lst.path)
        if lst.address and loopback_only([lst.address]):
            mark_local_only(found, f"listener {lst.port} {lst.address}: loopback only")
        result.observations += found.observations
    return result


PLUGIN = Plugin(
    name="mosquitto",
    paths=["/etc/mosquitto/mosquitto.conf", "/etc/mosquitto/conf.d/*.conf"],
    parse=parse,
    default_kex="openssl",
)
