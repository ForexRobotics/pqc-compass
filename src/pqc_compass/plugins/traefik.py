# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Traefik: TLS options from the file provider (YAML or TOML), one target per option.

Traefik terminates TLS with Go's crypto/tls (Traefik documentation, "TLS Options"
and "TLS Algorithms and Post-Quantum Key Exchange"):
- `minVersion` defaults to VersionTLS12; `maxVersion` to the newest Go supports;
- without `curvePreferences` Go's defaults apply (X25519MLKEM768 from Go 1.24);
  the binary's Go version decides that; setting the list replaces the defaults;
- the option named `default` applies to routers that name none. When no file
  defines it but Traefik does serve TLS (a certificate resolver or certificates
  in the config), the built-in default option is reported on the static config.
Certificates: `tls.certificates[].certFile` and `tls.stores.*.defaultCertificate`.
ACME storage (acme.json) holds private keys next to the certificates and is
not read; probe the entry point over the network instead.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from ..model import KEX, PROTOCOL, Observation
from .base import ParseResult, Plugin, canon_group, read

_VERSIONS = ["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
_NAME = {"versiontls10": "TLS1.0", "versiontls11": "TLS1.1", "versiontls12": "TLS1.2",
         "versiontls13": "TLS1.3"}


def _load(p: Path):
    text = read(p)
    if p.suffix == ".toml":
        try:
            import tomllib  # Python 3.11+
        except ImportError:                     # 3.10: TOML configs are skipped
            return None
        try:
            return tomllib.loads(text)
        except ValueError:
            return None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None


def _line_of(p: Path, name: str) -> int:
    """Line where a TLS option is defined, for the report (0 when not found)."""
    rx = re.compile(rf"^\s*(?:\[tls\.options\.)?\"?{re.escape(name)}\"?\]?\s*[:=\]]?")
    for n, line in enumerate(read(p).splitlines(), 1):
        if rx.match(line):
            return n
    return 0


def _get(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def _option(result: ParseResult, p: Path, name: str, opt: dict, role: str = "configured") -> None:
    target = f"file://{p}#tlsoption-{name}"
    d = {"line": _line_of(p, name) if role == "configured" else 0, "product": "traefik", "option": name}
    low = _NAME.get(str(opt.get("minVersion", "")).lower(), "")
    high = _NAME.get(str(opt.get("maxVersion", "")).lower(), "")
    lo = _VERSIONS.index(low) if low else _VERSIONS.index("TLS1.2")
    hi = _VERSIONS.index(high) if high else len(_VERSIONS) - 1
    proto_role = "configured" if (low or high) and role == "configured" else "default"
    for v in _VERSIONS[lo:hi + 1]:
        result.observations.append(Observation(target, "traefik", PROTOCOL, v, proto_role,
                                               {**d, "setting": "minVersion/maxVersion"}))
    for c in opt.get("curvePreferences") or []:
        result.observations.append(Observation(target, "traefik", KEX, canon_group(str(c)), "configured",
                                               {**d, "setting": "curvePreferences"}))


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    has_default = False
    serves_tls = False
    static: Path | None = None
    for p in paths:
        cfg = _load(p)
        if not isinstance(cfg, dict):
            continue
        if p.stem == "traefik" and static is None:
            static = p
        if _get(cfg, "certificatesResolvers"):
            serves_tls = True
        for name, opt in (_get(cfg, "tls", "options") or {}).items():
            if isinstance(opt, dict):
                _option(result, p, str(name), opt)
                has_default = has_default or name == "default"
        for c in _get(cfg, "tls", "certificates") or []:
            if isinstance(c, dict) and c.get("certFile"):
                result.add_cert(str(c["certFile"]), p)
                serves_tls = True
        for store in (_get(cfg, "tls", "stores") or {}).values():
            cert = _get(store, "defaultCertificate", "certFile")
            if cert:
                result.add_cert(str(cert), p)
                serves_tls = True
    if serves_tls and not has_default and (static or paths):
        _option(result, static or paths[0], "default", {}, role="default")
    return result


PLUGIN = Plugin(
    name="traefik",
    paths=["/etc/traefik/traefik.yml", "/etc/traefik/traefik.yaml", "/etc/traefik/traefik.toml",
           "/etc/traefik/**/*.yml", "/etc/traefik/**/*.yaml", "/etc/traefik/**/*.toml"],
    parse=parse,
    default_kex="go",
    binaries=["/usr/local/bin/traefik", "/usr/bin/traefik"],
)
