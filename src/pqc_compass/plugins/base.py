# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""What a plugin is, and the helpers plugins share.

A plugin teaches `pqc-compass local` about one service. It is one module in
this package that defines a module-level `PLUGIN = Plugin(...)`; it is found
automatically. See CONTRIBUTING.md ("Add a service").
"""

from __future__ import annotations

import glob
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from ..model import KEX, PROTOCOL, Observation


@dataclass
class ParseResult:
    observations: list[Observation] = field(default_factory=list)
    # certificate path -> configuration files that name it
    cert_refs: dict[str, set[str]] = field(default_factory=dict)

    def add_cert(self, cert: str, config_file: Path) -> None:
        self.cert_refs.setdefault(cert, set()).add(str(config_file))


@dataclass
class Plugin:
    name: str
    """Short name, used as the observation's `protocol` (e.g. "nginx")."""

    paths: list[str]
    """Default config file globs. Cover Ubuntu/Debian, Alpine and RHEL where they differ."""

    parse: Callable[[list[Path]], ParseResult]
    """Read the files found under `paths`. Never open private keys."""

    entry: list[str] = field(default_factory=list)
    """Main config files, tried in order. With `include`, only files reachable
    from the first one that exists count as loaded; the rest are "unused"."""

    include: re.Pattern | None = None
    """Matches an include directive in one (comment-stripped) line; group 1 is the path or glob."""

    include_base: Callable[[str, str], str] | None = None
    """(entry, line) -> new base for relative includes, or "" if the line is not a base directive."""

    default_kex: str | None = None
    """When no key exchange is configured, whose built-in default applies:
    "openssl" (TLS servers) or "openssh"."""

    binaries: list[str] = field(default_factory=list)
    """For default_kex "go": the service's binary, tried in order. Its Go version
    (read from the build info, never by running it) decides the default groups."""

    go_default: Callable[[str, str, str, str], tuple[str, str] | None] | None = None
    """For default_kex "go" when the service sets its own defaults on top of Go's:
    (root, binary, Go version, module info) -> (group, what it was inferred from),
    or None when it cannot tell."""

    one_config: bool = False
    """All files form one configuration (sshd_config + sshd_config.d): the default
    key exchange is reported once, on the first file, if none of them sets one."""


# --- helpers ---------------------------------------------------------------------


def is_file(path) -> bool:
    """Path.is_file() that answers False, not PermissionError, for a file in a
    directory we may not enter (/var/lib/mysql, /var/lib/postgresql are 0700)."""
    try:
        return Path(path).is_file()
    except OSError:
        return False

def files(patterns: list[str], root: str = "") -> list[Path]:
    seen: dict[str, Path] = {}
    for pat in patterns:
        for p in glob.glob(root + pat, recursive=True):
            pp = Path(p)
            if is_file(pp):
                seen[str(pp.resolve())] = pp
    return sorted(seen.values())


def read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def lines(p: Path) -> list[tuple[int, str]]:
    """(line number, text) without comments or blank lines."""
    out = []
    for n, line in enumerate(read(p).splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            out.append((n, line))
    return out


def split_list(value: str, seps: str = ",:") -> list[str]:
    return [a for a in re.split(f"[{re.escape(seps)}\\s]+", value.strip().strip(";\"'")) if a]


PROTO_NAMES = {"tlsv1": "TLS1.0", "tlsv1.0": "TLS1.0", "tlsv1.1": "TLS1.1", "tlsv1.2": "TLS1.2",
               "tlsv1.3": "TLS1.3", "sslv2": "SSLv2", "sslv3": "SSLv3"}

_GROUP_ALIASES = {
    "x25519mlkem768": "X25519MLKEM768", "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024", "mlkem768": "MLKEM768", "mlkem1024": "MLKEM1024",
    "prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1", "p-521": "secp521r1",
    "x25519": "x25519", "x448": "x448", "secp256r1": "secp256r1", "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
    # Go crypto/tls names (Caddy, Traefik)
    "curvep256": "secp256r1", "curvep384": "secp384r1", "curvep521": "secp521r1",
}


def canon_group(g: str) -> str:
    """OpenSSL / server spellings of a TLS group -> the names the rules use."""
    return _GROUP_ALIASES.get(g.lstrip("?*").lower(), g)


def tls_directives(paths: list[Path], product: str, directives: list[tuple[re.Pattern, str]],
                   context_of: Callable[[list[str]], str] | None = None) -> ParseResult:
    """Shared parser for TLS servers.

    `directives` maps a line regex (group 1 = value) to one of:
      "groups"    key-exchange groups/curves, ":"- or ","-separated
      "protocols" protocol versions as in nginx/Apache ("TLSv1.2 +TLSv1.3 -SSLv3")
      "minproto"  a single minimum version (openssl.cnf MinProtocol)
      "cert"      a certificate file
    `context_of(blocks)` names the block a line is in, for servers with nested
    blocks (nginx); blocks are tracked by "{" and "}".
    """
    result = ParseResult()
    for p in paths:
        blocks: list[str] = []
        for n, line in lines(p):
            context = context_of(blocks) if context_of else "global"
            if context_of:
                for ch in line:
                    if ch == "{":
                        blocks.append(line.split(None, 1)[0].rstrip("{"))
                    elif ch == "}" and blocks:
                        blocks.pop()
            for rx, kind in directives:
                m = rx.match(line)
                if not m:
                    continue
                val = m.group(1)
                d = {"line": n, "product": product, "context": context}
                t = f"file://{p}"
                obs = result.observations
                if kind == "groups":
                    for g in split_list(val, ":,"):
                        if g.lower() != "auto":
                            obs.append(Observation(t, product, KEX, canon_group(g), "configured", dict(d)))
                elif kind == "protocols":
                    for tok in val.split():
                        name = PROTO_NAMES.get(tok.lstrip("+-").lower())
                        if name and not tok.startswith("-"):
                            obs.append(Observation(t, product, PROTOCOL, name, "configured", dict(d)))
                elif kind == "minproto":
                    name = PROTO_NAMES.get(val.lower())
                    if name:
                        obs.append(Observation(t, product, PROTOCOL, name, "configured",
                                               {**d, "directive": "MinProtocol"}))
                elif kind == "cert":
                    cert = val.strip("\"'")
                    if cert:
                        result.add_cert(cert, p)   # existence is checked by local (it knows --root)
                break
    return result


_GO_MAGIC = b"\xff Go buildinf:"


def go_build_info(path) -> tuple[str, str] | None:
    """(Go version, module info) a binary was built with, from the build info Go
    1.18+ embeds (the data `go version -m <binary>` reads). The file is searched,
    never executed. None for other files and older Go. Module info is "" when the
    binary was built outside module mode (some distro packages)."""
    import mmap

    def uvarint(m, pos):
        n = shift = 0
        while True:
            b = m[pos]
            pos += 1
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return n, pos

    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            i = m.find(_GO_MAGIC)
            if i < 0 or not m[i + 15] & 2:         # flags: 2 = inline strings (Go 1.18+)
                return None
            n, pos = uvarint(m, i + 32)
            raw = m[pos:pos + min(n, 64)].decode("ascii", "replace")
            n, pos = uvarint(m, pos + n)
            mod = m[pos:pos + min(n, 1 << 20)].decode("utf-8", "replace")
    except (OSError, ValueError, IndexError):
        return None
    mt = re.match(r"go(\d+\.\d+(?:\.\d+)?)", raw)
    return (mt.group(1), mod) if mt else None


def go_version(path) -> str | None:
    info = go_build_info(path)
    return info[0] if info else None


def module_version(modinfo: str, module: str) -> str | None:
    """Version of `module` in `go version -m` module info ("v2.10.0" -> "2.10.0")."""
    for line in modinfo.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] in ("path", "mod", "dep") and parts[1] == module:
            v = parts[2].lstrip("v")
            if re.match(r"\d+\.\d+", v):
                return v
    return None


def dpkg_version(package: str, root: str = "") -> str | None:
    """Installed version of a Debian/Ubuntu package ("2.6.2-6" -> "2.6.2"), from
    /var/lib/dpkg/status; None elsewhere."""
    text = read(Path(root + "/var/lib/dpkg/status"))
    for block in text.split("\n\n"):
        if re.search(rf"^Package: {re.escape(package)}$", block, re.M) and \
                re.search(r"^Status: .* installed$", block, re.M):
            mt = re.search(r"^Version: (?:\d+:)?(\d+(?:\.\d+)+)", block, re.M)
            if mt:
                return mt.group(1)
    return None


def follow_includes(plugin: Plugin, root: str = "") -> set[str] | None:
    """Files the service loads, following includes from its main config.

    None when the plugin does not trace includes or no main config exists, so
    callers treat every file as loaded rather than guess.
    """
    if plugin.include is None or not plugin.entry:
        return None
    entry = next((e for e in plugin.entry if is_file(root + e)), None)
    if entry is None:
        return None
    base = str(Path(entry).parent)
    seen: set[str] = set()
    queue = [Path(root + entry)]
    while queue:
        p = queue.pop()
        key = str(p.resolve())
        if key in seen or not is_file(p):
            continue
        seen.add(key)
        for _n, line in lines(p):
            if plugin.include_base:
                new_base = plugin.include_base(entry, line)
                if new_base:
                    base = new_base
                    continue
            m = plugin.include.match(line)
            if not m:
                continue
            pattern = m.group(1).strip("\"'")
            if not pattern.startswith("/"):
                pattern = f"{base}/{pattern}"
            for hit in sorted(glob.glob(root + pattern)):
                hp = Path(hit)
                if hp.is_dir():  # Apache: including a directory loads every file in it
                    queue += [c for c in sorted(hp.rglob("*")) if is_file(c)]
                else:
                    queue.append(hp)
    return seen


# --- asking a service's own tools ---------------------------------------------------

def on_this_host(paths: list[Path], prefix: str) -> bool:
    """True when the files are this machine's own (not under --root), so the
    service's read-only query tool (postconf, doveconf, ...) describes them."""
    return bool(paths) and str(paths[0]).startswith(prefix)


def run_tool(cmd: list[str], timeout: float = 5.0) -> str | None:
    """Run a read-only query tool; None if it is missing or fails."""
    import shutil
    import subprocess

    if not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def versions_from(minimum: str) -> list[str]:
    """A minimum TLS version -> the versions it allows (TLSv1.2 -> TLS1.2, TLS1.3)."""
    order = ["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
    name = PROTO_NAMES.get(minimum.strip().lower())
    return order[order.index(name):] if name in order else []


_LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]", "ip6-localhost"}


def loopback_only(addresses: list[str]) -> bool:
    """True when a service listens on loopback addresses only (none means "unknown").

    Accepts the spellings services use: "localhost", "127.0.0.1", "::1", Redis's
    optional "-::1", and any 127.x address.
    """
    cleaned = [a.strip().strip("'\"").lstrip("-") for a in addresses if a.strip()]
    if not cleaned:
        return False
    return all(a in _LOOPBACK or a.startswith("127.") for a in cleaned)


def mark_local_only(result: ParseResult, why: str) -> None:
    """Loopback-only services cannot be recorded off the network: keep the findings
    for the inventory, but out of the posture and the plan (role "local-only")."""
    for o in result.observations:
        o.role = "local-only"
        o.detail["note"] = why
