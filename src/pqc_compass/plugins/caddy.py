# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Caddy: Caddyfile sites and JSON config, one target per site / server.

Caddy terminates TLS with Go's crypto/tls (Caddy documentation, `tls` directive):
- `protocols <min> [<max>]`: default min TLS 1.2, max TLS 1.3; nothing older exists;
- `curves ...`: with none set, Caddy 2.9 and later leave the choice to Go
  (Caddy #6542, in the 2.9.0 release notes), so the binary's Go version decides:
  X25519MLKEM768 from Go 1.24, which Caddy 2.10 and later require. Before 2.9
  Caddy set its own list, x25519 and secp256r1: Caddy 2.6.2 offers only those
  even when built with Go 1.24 / 1.25 (Debian 13, Ubuntu 26.04; ci/integration-web.sh).
  The Caddy version comes from the binary's module info or the dpkg database;
  when neither tells, no default is inferred;
- a site serves HTTPS unless every address is `http://...` or port 80.
Certificates: files named by `tls <cert> <key>` / `load_files`, and the ones Caddy
obtains itself under its data directory (`.../caddy/certificates/`). Private keys
are never opened. Sites in snippets (`(name) { ... }`) are not followed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..model import KEX, PROTOCOL, Observation
from ..probes.configs import go_default_group
from .base import ParseResult, Plugin, canon_group, dpkg_version, lines, module_version, read

_VERSIONS = ["TLS1.2", "TLS1.3"]
_NAME = {"tls1.2": "TLS1.2", "tls1.3": "TLS1.3"}


def _allowed(low: str, high: str) -> list[str]:
    lo = _VERSIONS.index(_NAME.get(low.lower(), "TLS1.2"))
    hi = _VERSIONS.index(_NAME.get(high.lower(), "TLS1.3")) if high else len(_VERSIONS) - 1
    return _VERSIONS[lo:hi + 1]


def _https(addresses: list[str]) -> bool:
    for a in addresses:
        a = a.strip().rstrip(",")
        if not a:
            continue
        if a.startswith("http://") or re.search(r":80$", a):
            continue
        return True
    return False


class _Site:
    def __init__(self, path: Path, line: int, addresses: list[str]):
        self.path, self.line, self.addresses = path, line, addresses
        self.protocols: tuple[str, str, int] | None = None
        self.curves: tuple[list[str], int] | None = None


def _caddyfile(p: Path, result: ParseResult) -> None:
    depth = 0
    site: _Site | None = None
    in_snippet = False
    in_tls = False
    sites: list[_Site] = []
    for n, line in lines(p):
        opens, closes = line.count("{"), line.count("}")
        words = line.replace("{", " ").replace("}", " ").split()
        if depth == 0 and opens and words:
            if words[0].startswith("("):
                in_snippet = True
            elif not words[0].startswith("("):
                site = _Site(p, n, words)
                sites.append(site)
        elif depth == 0 and opens and not words:
            site = None                          # global options block
        elif site is not None and not in_snippet and words:
            key = words[0].lower()
            if key == "tls" and depth == 1:
                args = words[1:]
                if len(args) >= 2 and "@" not in args[0] and args[0] != "internal":
                    result.add_cert(args[0], p)
                in_tls = bool(opens)
            elif in_tls and key == "protocols" and len(words) >= 2:
                site.protocols = (words[1], words[2] if len(words) > 2 else "", n)
            elif in_tls and key == "curves" and len(words) >= 2:
                site.curves = (words[1:], n)
        depth = max(0, depth + opens - closes)
        if depth <= 1:
            in_tls = False
        if depth == 0:
            site, in_snippet = None, False
    for s in sites:
        if not _https(s.addresses):
            continue
        _emit(result, f"file://{s.path}#site-{s.addresses[0].rstrip(',')}", s.line,
              s.protocols, s.curves, {"site": " ".join(a.rstrip(",") for a in s.addresses)})


def _emit(result: ParseResult, target: str, line: int, protocols, curves, extra: dict) -> None:
    obs = result.observations
    d = {"line": line, "product": "caddy", **extra}
    if protocols:
        low, high, pline = protocols
        for v in _allowed(low, high):
            obs.append(Observation(target, "caddy", PROTOCOL, v, "configured",
                                   {**d, "line": pline, "setting": "protocols"}))
    else:
        for v in _VERSIONS:
            obs.append(Observation(target, "caddy", PROTOCOL, v, "default", dict(d)))
    if curves:
        names, cline = curves
        for c in names:
            obs.append(Observation(target, "caddy", KEX, canon_group(c), "configured",
                                   {**d, "line": cline, "setting": "curves"}))


def _json_config(p: Path, result: ParseResult) -> None:
    try:
        cfg = json.loads(read(p) or "null")
    except ValueError:
        return
    if not isinstance(cfg, dict):
        return
    apps = cfg.get("apps") or {}
    for item in ((apps.get("tls") or {}).get("certificates") or {}).get("load_files") or []:
        if isinstance(item, dict) and item.get("certificate"):
            result.add_cert(item["certificate"], p)
    servers = ((apps.get("http") or {}).get("servers")) or {}
    for name, server in servers.items():
        if not isinstance(server, dict):
            continue
        listen = [str(a) for a in server.get("listen") or []]
        policies = server.get("tls_connection_policies")
        if policies is None and not any(a.endswith(":443") for a in listen):
            continue
        for i, pol in enumerate(policies or [{}]):
            if not isinstance(pol, dict):
                continue
            low, high = pol.get("protocol_min", ""), pol.get("protocol_max", "")
            curves = pol.get("curves") or []
            _emit(result, f"file://{p}#server-{name}" + (f"-policy-{i}" if i else ""), 0,
                  (low, high, 0) if low or high else None, (curves, 0) if curves else None,
                  {"server": name, "listen": listen})


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    for p in paths:
        if "certificates" in p.parts and p.suffix == ".crt":
            result.add_cert(str(p), p)            # obtained by Caddy itself (ACME)
        elif p.suffix == ".json":
            _json_config(p, result)
        else:
            _caddyfile(p, result)
    return result


def _vt(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def go_default(root: str, binary: str, go: str, modinfo: str) -> tuple[str, str] | None:
    caddy = module_version(modinfo, "github.com/caddyserver/caddy/v2") or dpkg_version("caddy", root)
    if not caddy:
        return None
    if _vt(caddy) < (2, 9):
        return "x25519", f"Caddy-{caddy}"
    return go_default_group(go), f"Caddy-{caddy}"


_DATA = ["/var/lib/caddy/.local/share/caddy", "/root/.local/share/caddy"]

PLUGIN = Plugin(
    name="caddy",
    paths=["/etc/caddy/Caddyfile", "/etc/caddy/*.caddyfile", "/etc/caddy/conf.d/*",
           "/etc/caddy/*.json", "/var/lib/caddy/.config/caddy/autosave.json"]
    + [d + "/certificates/*/*/*.crt" for d in _DATA],
    parse=parse,
    default_kex="go",
    binaries=["/usr/bin/caddy", "/usr/local/bin/caddy"],
    go_default=go_default,
)
