# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Local configuration scanner: sshd, nginx, Apache, HAProxy, OpenSSL, and the
crypto library versions installed on the host.

Covers default locations on Ubuntu/Debian, Alpine and RHEL-family systems.
Only reads configuration and public certificates; private keys are never opened.
"""

from __future__ import annotations

import glob
import re
import shutil
import subprocess
from pathlib import Path

from ..model import CIPHER, HOSTKEY, KEX, PROTOCOL, Observation
from .certs import scan_cert_files

LIBRARY = "library"

DEFAULT_GLOBS = {
    "sshd": ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"],
    "nginx": ["/etc/nginx/nginx.conf", "/etc/nginx/**/*.conf", "/etc/nginx/sites-enabled/*"],
    "apache": ["/etc/apache2/**/*.conf", "/etc/apache2/sites-enabled/*",   # Debian/Ubuntu/Alpine
               "/etc/httpd/conf/*.conf", "/etc/httpd/conf.d/*.conf"],      # RHEL
    "haproxy": ["/etc/haproxy/haproxy.cfg"],
    "openssl": ["/etc/ssl/openssl.cnf", "/usr/lib/ssl/openssl.cnf",
                "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config"],
}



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


def _files(patterns: list[str], root: str = "") -> list[Path]:
    seen: dict[str, Path] = {}
    for pat in patterns:
        for p in glob.glob(root + pat, recursive=True):
            pp = Path(p)
            if pp.is_file():
                seen[str(pp.resolve())] = pp
    return sorted(seen.values())


def _strip_comments(text: str) -> list[tuple[int, str]]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            out.append((n, line))
    return out


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _split_list(value: str, seps: str = ",:") -> list[str]:
    return [a for a in re.split(f"[{re.escape(seps)}\\s]+", value.strip().strip(";\"'")) if a]


# --- sshd -------------------------------------------------------------------

def scan_sshd(paths: list[Path]) -> list[Observation]:
    obs: list[Observation] = []
    directives = {"kexalgorithms": KEX, "hostkeyalgorithms": HOSTKEY, "ciphers": CIPHER}
    found = set()
    for p in paths:
        for n, line in _strip_comments(_read(p)):
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts[0].lower(), parts[1]
            if key in directives:
                found.add(key)
                mode = "replace"
                if val[:1] in "+-^":
                    mode = {"+": "append", "-": "remove", "^": "prepend"}[val[0]]
                    val = val[1:]
                for a in _split_list(val, ","):
                    role = "configured-removed" if mode == "remove" else "configured"
                    obs.append(Observation(f"file://{p}", "sshd", directives[key], a, role,
                                           {"line": n, "directive": parts[0], "mode": mode}))
    return [o for o in obs if o.role != "configured-removed"]


# --- TLS servers --------------------------------------------------------------

_TLS_DIRECTIVES = [
    # (regex, kind) ; kind = groups | protocols | cert
    (re.compile(r"^ssl_ecdh_curve\s+(.+?);?$", re.I), "groups"),
    (re.compile(r"^ssl_conf_command\s+(?:Groups|Curves)\s+(.+?);?$", re.I), "groups"),
    (re.compile(r"^ssl_protocols\s+(.+?);?$", re.I), "protocols"),
    (re.compile(r"^ssl_certificate\s+(\S+?);?$", re.I), "cert"),
    (re.compile(r"^SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(.+)$", re.I), "groups"),
    (re.compile(r"^SSLProtocol\s+(.+)$", re.I), "protocols"),
    (re.compile(r"^SSLCertificateFile\s+(\S+)$", re.I), "cert"),
    (re.compile(r"^(?:ssl-default-bind-curves|curves)\s+(.+)$", re.I), "groups"),          # HAProxy
    (re.compile(r"^(?:Groups|Curves)\s*=\s*(.+)$", re.I), "groups"),                        # openssl.cnf
    (re.compile(r"^MinProtocol\s*=\s*(\S+)$", re.I), "minproto"),
]

_PROTO_NAMES = {"tlsv1": "TLS1.0", "tlsv1.0": "TLS1.0", "tlsv1.1": "TLS1.1", "tlsv1.2": "TLS1.2",
                "tlsv1.3": "TLS1.3", "sslv2": "SSLv2", "sslv3": "SSLv3"}


# Entry points and include directives, to tell loaded configuration from files
# that only sit in the directory (field test: an unused snippets/snakeoil.conf
# made its self-signed certificate look "in use").
_INCLUDES = {
    "nginx": (re.compile(r"^include\s+(\S+?);?$", re.I),
              ["/etc/nginx/nginx.conf"]),
    "apache": (re.compile(r"^Include(?:Optional)?\s+(\S+)$", re.I),
               ["/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf"]),
}
_SERVER_ROOT = re.compile(r"^ServerRoot\s+(\S+)$", re.I)


def active_files(product: str, root: str = "") -> set[str] | None:
    """Files the server actually loads, following includes from its main config.

    Returns None when no main config is found, so callers treat every file as
    loaded rather than guess.
    """
    spec = _INCLUDES.get(product)
    if not spec:
        return None
    rx, entries = spec
    entry = next((e for e in entries if Path(root + e).is_file()), None)
    if entry is None:
        return None
    # nginx resolves relative includes against its prefix (/etc/nginx); Apache
    # against ServerRoot (the main file's directory, or /etc/httpd on RHEL).
    base = str(Path(entry).parent)
    if entry == "/etc/httpd/conf/httpd.conf":
        base = "/etc/httpd"
    seen: set[str] = set()
    queue = [Path(root + entry)]
    while queue:
        p = queue.pop()
        key = str(p.resolve())
        if key in seen or not p.is_file():
            continue
        seen.add(key)
        for _n, line in _strip_comments(_read(p)):
            m = _SERVER_ROOT.match(line)
            if m and product == "apache":
                base = m.group(1).strip("\"'")
                continue
            m = rx.match(line)
            if not m:
                continue
            pattern = m.group(1).strip("\"'")
            if not pattern.startswith("/"):
                pattern = f"{base}/{pattern}"
            for hit in sorted(glob.glob(root + pattern)):
                hp = Path(hit)
                if hp.is_dir():  # Apache: including a directory loads every file in it
                    queue += [c for c in sorted(hp.rglob("*")) if c.is_file()]
                else:
                    queue.append(hp)
    return seen


def scan_tls_configs(paths: list[Path], product: str, active: set[str] | None = None,
                     ) -> tuple[list[Observation], dict[str, set[str]]]:
    """Parse TLS directives. Returns observations and {certificate path: files naming it}."""
    obs: list[Observation] = []
    cert_refs: dict[str, set[str]] = {}
    for p in paths:
        blocks: list[str] = []  # nginx block nesting, e.g. ["http", "server"]
        for n, line in _strip_comments(_read(p)):
            context = "server" if "server" in blocks else ("http" if product == "nginx" else "global")
            if product == "nginx":
                for ch in line:
                    if ch == "{":
                        blocks.append(line.split(None, 1)[0].rstrip("{"))
                    elif ch == "}" and blocks:
                        blocks.pop()
            for rx, kind in _TLS_DIRECTIVES:
                m = rx.match(line)
                if not m:
                    continue
                val = m.group(1)
                d = {"line": n, "product": product, "context": context}
                t = f"file://{p}"
                if kind == "groups":
                    for g in _split_list(val, ":,"):
                        if g.lower() == "auto":
                            continue
                        obs.append(Observation(t, product, KEX, _canon_group(g), "configured", d))
                elif kind == "protocols":
                    for tok in val.split():
                        name = _PROTO_NAMES.get(tok.lstrip("+-").lower())
                        if name and not tok.startswith("-") and tok.lower() != "all":
                            obs.append(Observation(t, product, PROTOCOL, name, "configured", d))
                elif kind == "minproto":
                    name = _PROTO_NAMES.get(val.lower())
                    if name:
                        obs.append(Observation(t, product, PROTOCOL, name, "configured",
                                               {**d, "directive": "MinProtocol"}))
                elif kind == "cert":
                    cp = Path(val.strip("\"'"))
                    if cp.is_file():
                        cert_refs.setdefault(str(cp), set()).add(str(p))
                break
    if product == "nginx":
        _mark_overridden_nginx_protocols(obs)
    if active is not None:
        loaded = [o for o in obs if o.target[len("file://"):] in active
                  or str(Path(o.target[len("file://"):]).resolve()) in active]
        for o in obs:
            if o not in loaded:
                o.role = "unused"
                o.detail["note"] = "not included from the main configuration"
    return obs, cert_refs


def _mark_overridden_nginx_protocols(obs: list[Observation]) -> None:
    """nginx: ssl_protocols in a server block replaces the http-level value.

    Ubuntu's stock nginx.conf sets `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`
    at http level, while the sites override it. Those http-level versions only
    reach server blocks that set no ssl_protocols of their own, so they are
    reported as "overridden" (low score) rather than as in use. A network scan
    shows what is really offered.
    """
    if not any(o.category == PROTOCOL and o.detail.get("context") == "server" for o in obs):
        return
    for o in obs:
        if o.category == PROTOCOL and o.detail.get("context") == "http":
            o.role = "overridden"
            o.detail["note"] = ("http-level ssl_protocols; server blocks that set their own "
                                "ssl_protocols do not use it. Confirm with `pqc-compass scan`.")


_GROUP_ALIASES = {
    "x25519mlkem768": "X25519MLKEM768", "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024", "mlkem768": "MLKEM768", "mlkem1024": "MLKEM1024",
    "prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1", "p-521": "secp521r1",
    "x25519": "x25519", "x448": "x448", "secp256r1": "secp256r1", "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
}


def _canon_group(g: str) -> str:
    return _GROUP_ALIASES.get(g.lstrip("?*").lower(), g)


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
    text = _read(Path(root + "/etc/os-release")) or _read(Path(root + "/usr/lib/os-release"))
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

def scan_local(root: str = "", include_libraries: bool = True) -> list[Observation]:
    """Scan the local host's default config locations.  `root` lets tests point at a fake /."""
    obs: list[Observation] = scan_os(root)
    sshd_paths = _files(DEFAULT_GLOBS["sshd"], root)
    sshd_obs = scan_sshd(sshd_paths)
    obs += sshd_obs
    cert_refs: dict[str, set[str]] = {}
    tls_obs: list[Observation] = []
    loaded: set[str] = set()
    unknown_products: set[str] = set()
    for product in ("nginx", "apache", "haproxy", "openssl"):
        files = _files(DEFAULT_GLOBS[product], root)
        active = active_files(product, root)
        if active is None:
            unknown_products.add(product)
        else:
            loaded |= active
        o, refs = scan_tls_configs(files, product, active)
        tls_obs += o
        for cert, files_naming in refs.items():
            cert_refs.setdefault(cert, set()).update(files_naming)
    obs += tls_obs
    checked = {str(p.resolve()) for prod in ("nginx", "apache")
               if prod not in unknown_products for p in _files(DEFAULT_GLOBS[prod], root)}
    for cert in sorted(cert_refs):
        cert_obs = scan_cert_files(Path(cert))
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
        obs += _infer_defaults(sshd_paths, sshd_obs, tls_obs, libs)
    return obs


def _infer_defaults(sshd_paths, sshd_obs, tls_obs, libs) -> list[Observation]:
    """Add the key exchange a server falls back to when its config sets none."""
    versions = {o.algorithm.split("-", 1)[0]: o.algorithm.split("-", 1)[1] for o in libs}
    out: list[Observation] = []
    ssh_v = versions.get("OpenSSH")
    if ssh_v and sshd_paths and not any(o.category == KEX for o in sshd_obs):
        out.append(Observation(f"file://{sshd_paths[0]}", "sshd", KEX, openssh_default_kex(ssh_v),
                               "default", {"inferred_from": f"OpenSSH-{ssh_v}",
                                           "reason": "KexAlgorithms not set"}))
    ssl_v = versions.get("OpenSSL")
    if ssl_v:
        servers: dict[str, str] = {}
        with_groups: set[str] = set()
        for o in tls_obs:
            if o.protocol == "openssl" or o.role == "unused":
                continue
            servers.setdefault(o.target, o.protocol)
            if o.category == KEX:
                with_groups.add(o.target)
        for target, product in servers.items():
            if target not in with_groups:
                out.append(Observation(target, product, KEX, openssl_default_group(ssl_v), "default",
                                       {"inferred_from": f"OpenSSL-{ssl_v}",
                                        "reason": "no key-exchange groups configured; "
                                                  "assumes the server uses the system OpenSSL"}))
    return out
