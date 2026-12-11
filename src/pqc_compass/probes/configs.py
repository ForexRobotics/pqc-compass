# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""`pqc-compass local`: run every service plugin (src/pqc_compass/plugins/), then
add what the host itself tells us: the OS, the installed OpenSSL/OpenSSH, and the
key exchange each service falls back to when its configuration sets none.

Only reads configuration and public certificates; private keys are never opened.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

from ..model import KEX, Observation
from ..plugins import discover
from ..plugins.base import files, follow_includes, go_build_info, is_file, read
from .certs import scan_cert_files

LIBRARY = "library"


# --- built-in defaults ---------------------------------------------------------
#
# When a server's configuration does not choose its key exchange, the library's
# built-in default decides. These tables record which algorithm each release
# prefers by default (a fact from the projects' release notes); how good that
# algorithm is stays in the rules file.
#
#   OpenSSH 9.0  default KEX sntrup761x25519-sha512@openssh.com
#   OpenSSH 10.0 default KEX mlkem768x25519-sha256       (https://www.openssh.com/pq.html)
#   OpenSSL 3.5  default TLS groups prefer X25519MLKEM768 (OpenSSL 3.5.0 release notes)
#   Go 1.23      crypto/tls enables X25519Kyber768Draft00 by default (Go 1.23 release notes)
#   Go 1.24      crypto/tls replaces it with X25519MLKEM768, on by default (Go 1.24 release notes)
#   (services that set their own list on top of Go's say so in their plugin: Caddy before 2.9)

def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def openssh_default_kex(version: str) -> str:
    v = _version_tuple(version)
    if v >= (10, 0):
        return "mlkem768x25519-sha256"
    if v >= (9, 0):
        return "sntrup761x25519-sha512@openssh.com"
    return "curve25519-sha256"


def openssl_default_group(version: str) -> str:
    return "X25519MLKEM768" if _version_tuple(version) >= (3, 5) else "x25519"


def go_default_group(version: str) -> str:
    v = _version_tuple(version)
    if v >= (1, 24):
        return "X25519MLKEM768"
    if v >= (1, 23):
        return "X25519Kyber768Draft00"
    return "x25519"


# --- installed libraries -------------------------------------------------------

def _version_of(cmd: list[str]) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return (r.stdout or r.stderr).strip().splitlines()[0] if (r.stdout or r.stderr) else None


def scan_os(root: str = "") -> list[Observation]:
    """The distribution and release, from /etc/os-release (works under --root too)."""
    text = read(Path(root + "/etc/os-release")) or read(Path(root + "/usr/lib/os-release"))
    info: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            info[key.strip()] = value.strip().strip('"')
    if not info.get("ID"):
        return []
    distro, version = info["ID"].lower(), info.get("VERSION_ID", "")
    return [Observation("host://localhost", "host", "os", f"{distro}-{version}" if version else distro,
                        "installed", {"id": distro, "version_id": version,
                                      "pretty_name": info.get("PRETTY_NAME", "")})]


def scan_libraries() -> list[Observation]:
    obs = []
    v = _version_of(["openssl", "version"])
    if v and (m := re.search(r"OpenSSL (\d+\.\d+\.\d+)", v)):
        obs.append(Observation("host://localhost", "host", LIBRARY, f"OpenSSL-{m.group(1)}", "installed",
                               {"raw": v}))
    v = _version_of(["ssh", "-V"]) or _version_of(["sshd", "-V"])
    if v and (m := re.search(r"OpenSSH_(\d+\.\d+)", v)):
        obs.append(Observation("host://localhost", "host", LIBRARY, f"OpenSSH-{m.group(1)}", "installed",
                               {"raw": v}))
    return obs


# --- entry point ----------------------------------------------------------------

def _under_root(cert: str, root: str) -> Path:
    """A certificate path named in a config file, seen from --root (a fake /)."""
    if not root or not cert.startswith("/"):
        return Path(cert)
    base = Path(root)
    if Path(cert).is_relative_to(base):      # a plugin already resolved it under root
        return Path(cert)
    return base / cert.lstrip("/")


def scan_local(root: str = "", include_libraries: bool = True) -> list[Observation]:
    """Scan the local host's default config locations.  `root` lets tests point at a fake /."""
    obs: list[Observation] = scan_os(root)
    by_plugin: list[tuple] = []            # (plugin, files, observations)
    cert_refs: dict[str, set[str]] = {}
    loaded: set[str] = set()               # files reachable from a main config
    checked: set[str] = set()              # files of services whose includes were traced
    for plugin in discover():
        found = files(plugin.paths, root)
        active = follow_includes(plugin, root)
        try:
            result = plugin.parse(found)
        except OSError as e:     # an unreadable file must not end the whole scan
            print(f"pqc-compass: {plugin.name}: {e}", file=sys.stderr)
            continue
        if active is not None:
            loaded |= active
            checked |= {str(p.resolve()) for p in found}
            for o in result.observations:
                path = o.target[len("file://"):]
                if path not in active and str(Path(path).resolve()) not in active:
                    o.role = "unused"
                    o.detail["note"] = "not included from the main configuration"
        for cert, naming in result.cert_refs.items():
            cert_refs.setdefault(cert, set()).update(naming)
        obs += result.observations
        by_plugin.append((plugin, found, result.observations))

    for cert in sorted(cert_refs):
        path = _under_root(cert, root)
        if not is_file(path):        # named in a config, but not there (or not a file)
            continue
        cert_obs = scan_cert_files(path)
        refs = {str(Path(r).resolve()) for r in cert_refs[cert]}
        # unused only when every file that names it was checked and none is loaded
        if refs and refs <= checked and not (refs & loaded):
            for o in cert_obs:
                o.role = "unused"
                o.detail["note"] = "referenced only from configuration that is not loaded"
        obs += cert_obs

    if include_libraries:
        libs = scan_libraries()
        obs += libs
        obs += _infer_defaults(by_plugin, libs, root)
    return obs


def _go_default(plugin, root: str) -> tuple[str, str] | None:
    """(library label, default group) for a Go-based service, or None."""
    for b in plugin.binaries:
        info = go_build_info(root + b)
        if not info:
            continue
        version, modinfo = info
        if plugin.go_default:
            got = plugin.go_default(root, b, version, modinfo)
            if got is None:
                return None
            group, source = got
            return f"{source}, Go-{version} ({b})", group
        return f"Go-{version} ({b})", go_default_group(version)
    return None


def _infer_defaults(by_plugin, libs, root: str = "") -> list[Observation]:
    """Add the key exchange a service falls back to when its configuration sets none."""
    versions = {o.algorithm.split("-", 1)[0]: o.algorithm.split("-", 1)[1] for o in libs}
    out: list[Observation] = []
    for plugin, found, observations in by_plugin:
        if plugin.default_kex == "openssh" and versions.get("OpenSSH"):
            lib, alg = f"OpenSSH-{versions['OpenSSH']}", openssh_default_kex(versions["OpenSSH"])
        elif plugin.default_kex == "openssl" and versions.get("OpenSSL"):
            lib, alg = f"OpenSSL-{versions['OpenSSL']}", openssl_default_group(versions["OpenSSL"])
        elif plugin.default_kex == "go" and (found_go := _go_default(plugin, root)):
            lib, alg = found_go
        else:
            continue
        # Nothing to infer for files that are not loaded, services on loopback only,
        # or services with TLS switched off.
        skip = {o.target for o in observations
                if o.role == "local-only" or o.algorithm == "plaintext"}
        live = [o for o in observations if o.role != "unused" and o.target not in skip]
        if plugin.one_config and skip:
            continue
        if plugin.one_config:
            if found and not any(o.category == KEX for o in live):
                main = next((p for p in found if str(p).endswith(tuple(plugin.entry))), found[0]) \
                    if plugin.entry else found[0]
                out.append(_default(f"file://{main}", plugin.name, alg, lib))
            continue
        targets = dict.fromkeys(o.target for o in live)
        with_kex = {o.target for o in live if o.category == KEX}
        out += [_default(t, plugin.name, alg, lib) for t in targets if t not in with_kex]
    return out


def _default(target: str, service: str, alg: str, lib: str) -> Observation:
    if lib.startswith("OpenSSH"):
        reason = "KexAlgorithms not set"
    elif "Go-" in lib:
        reason = "no curves configured; Go crypto/tls defaults of the version the binary was built with"
    else:
        reason = "no key-exchange groups configured; assumes the service uses the system OpenSSL"
    return Observation(target, service, KEX, alg, "default", {"inferred_from": lib, "reason": reason})
