# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import datetime
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pqc_compass.plugins import caddy, traefik
from pqc_compass.plugins.base import dpkg_version, go_build_info, go_version, module_version
from pqc_compass.probes.configs import go_default_group, scan_local
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()


def _write(root: Path, rel: str, text: str | bytes) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text)
    return p


def _uvarint(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def _fake_go_binary(version: str, modinfo: str = "") -> bytes:
    """What `go build` embeds (Go 1.18+): magic, pointer size, flags=2, padding,
    then the version and module info as uvarint-prefixed strings."""
    v, m = f"go{version}".encode(), modinfo.encode()
    header = b"\xff Go buildinf:" + bytes([8, 2]) + b"\0" * 16
    return (b"\x7fELF" + b"\0" * 4000 + header + _uvarint(len(v)) + v + _uvarint(len(m)) + m
            + b"\0" * 64)


def _caddy_mod(version: str) -> str:
    return (f"path\tgithub.com/caddyserver/caddy/v2/cmd/caddy\n"
            f"mod\tgithub.com/caddyserver/caddy/v2\tv{version}\t\n")


DPKG_CADDY = """Package: openssl
Status: install ok installed
Version: 3.5.1-1

Package: caddy
Status: install ok installed
Priority: optional
Version: 2.6.2-6+b2
"""


def _pem(cn: str) -> bytes:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(Encoding.PEM)


def _seen(obs, service):
    return sorted((o.target.rsplit("#", 1)[1], o.category, o.algorithm, o.role)
                  for o in obs if o.protocol == service)


# --- Go build info ------------------------------------------------------------------

def test_go_version_from_build_info(tmp_path):
    assert go_version(_write(tmp_path, "caddy", _fake_go_binary("1.24.7"))) == "1.24.7"
    b = _write(tmp_path, "caddy2", _fake_go_binary("1.25.3", _caddy_mod("2.10.2") + "x" * 300))
    version, modinfo = go_build_info(b)
    assert version == "1.25.3"
    assert module_version(modinfo, "github.com/caddyserver/caddy/v2") == "2.10.2"
    assert go_version(_write(tmp_path, "old", _fake_go_binary("1.21"))) == "1.21"
    assert go_version(_write(tmp_path, "text", "not a binary")) is None
    assert go_version(tmp_path / "missing") is None


def test_go_default_groups():
    assert go_default_group("1.26.1") == "X25519MLKEM768"
    assert go_default_group("1.24.0") == "X25519MLKEM768"
    assert go_default_group("1.23.4") == "X25519Kyber768Draft00"
    assert go_default_group("1.22") == "x25519"


# --- Caddy ----------------------------------------------------------------------------

CADDYFILE = """{
    email admin@example.com
}

(common) {
    tls {
        protocols tls1.3
    }
}

example.com, www.example.com {
    reverse_proxy localhost:8080
}

legacy.example.com {
    tls /etc/ssl/legacy.crt /etc/ssl/legacy.key {
        protocols tls1.2 tls1.2
        curves x25519 secp256r1
    }
}

pq.example.com {
    tls admin@example.com {
        curves x25519mlkem768
    }
}

http://intranet.example.com {
    respond "plain"
}

:80 {
    respond "plain"
}
"""


def test_caddyfile_sites(tmp_path):
    p = _write(tmp_path, "/etc/caddy/Caddyfile", CADDYFILE)
    r = caddy.parse([p])
    assert _seen(r.observations, "caddy") == sorted([
        ("site-example.com", "protocol-version", "TLS1.2", "default"),
        ("site-example.com", "protocol-version", "TLS1.3", "default"),
        ("site-legacy.example.com", "protocol-version", "TLS1.2", "configured"),
        ("site-legacy.example.com", "key-exchange", "x25519", "configured"),
        ("site-legacy.example.com", "key-exchange", "secp256r1", "configured"),
        ("site-pq.example.com", "protocol-version", "TLS1.2", "default"),
        ("site-pq.example.com", "protocol-version", "TLS1.3", "default"),
        ("site-pq.example.com", "key-exchange", "X25519MLKEM768", "configured"),
    ])
    assert set(r.cert_refs) == {"/etc/ssl/legacy.crt"}      # never the key, never an email


def test_caddy_json(tmp_path):
    p = _write(tmp_path, "/etc/caddy/caddy.json", """{"apps": {
      "tls": {"certificates": {"load_files": [{"certificate": "/etc/ssl/a.crt", "key": "/etc/ssl/a.key"}]}},
      "http": {"servers": {
        "srv0": {"listen": [":443"], "tls_connection_policies": [
            {"protocol_min": "tls1.3", "curves": ["x25519mlkem768", "x25519"]}]},
        "plain": {"listen": [":8080"]}}}}}""")
    r = caddy.parse([p])
    assert _seen(r.observations, "caddy") == sorted([
        ("server-srv0", "protocol-version", "TLS1.3", "configured"),
        ("server-srv0", "key-exchange", "X25519MLKEM768", "configured"),
        ("server-srv0", "key-exchange", "x25519", "configured"),
    ])
    assert set(r.cert_refs) == {"/etc/ssl/a.crt"}


def test_caddy_local_scan_infers_go_default_and_reads_acme_certs(tmp_path):
    _write(tmp_path, "/etc/caddy/Caddyfile", "example.com {\n    reverse_proxy localhost:8080\n}\n")
    _write(tmp_path, "/usr/bin/caddy", _fake_go_binary("1.25.3", _caddy_mod("2.10.2")))
    _write(tmp_path, "/var/lib/caddy/.local/share/caddy/certificates/"
           "acme-v02.api.letsencrypt.org-directory/example.com/example.com.crt", _pem("example.com"))
    _write(tmp_path, "/var/lib/caddy/.local/share/caddy/certificates/"
           "acme-v02.api.letsencrypt.org-directory/example.com/example.com.key", b"never read")
    obs = scan_local(str(tmp_path))
    kex = [o for o in obs if o.protocol == "caddy" and o.category == "key-exchange"]
    assert [(o.algorithm, o.role) for o in kex] == [("X25519MLKEM768", "default")]
    assert kex[0].detail["inferred_from"] == "Caddy-2.10.2, Go-1.25.3 (/usr/bin/caddy)"
    certs = [o for o in obs if o.protocol == "file" and o.target.endswith("example.com.crt")]
    assert certs, "Caddy's own ACME certificate is scanned"
    assert not [o for o in obs if o.target.endswith(".key")]
    levels = {f.observation.algorithm: f.level for f in RULES.evaluate(kex, lang="en")}
    assert levels["X25519MLKEM768"] == "L2"


def test_old_caddy_keeps_its_own_curves_whatever_the_go(tmp_path):
    # Caddy 2.6.2 built with Go 1.24 (Debian 13) offers x25519 / secp256r1 only:
    # before 2.9 Caddy set its own list (observed in ci/integration-web.sh)
    _write(tmp_path, "/etc/caddy/Caddyfile", "example.com {\n    reverse_proxy localhost:8080\n}\n")
    _write(tmp_path, "/usr/bin/caddy", _fake_go_binary("1.24.4"))          # no module info
    _write(tmp_path, "/var/lib/dpkg/status", DPKG_CADDY)
    assert dpkg_version("caddy", str(tmp_path)) == "2.6.2"
    obs = scan_local(str(tmp_path))
    kex = [o for o in obs if o.protocol == "caddy" and o.category == "key-exchange"]
    assert [(o.algorithm, o.detail["inferred_from"]) for o in kex] == [
        ("x25519", "Caddy-2.6.2, Go-1.24.4 (/usr/bin/caddy)")]


def test_caddy_version_unknown_infers_nothing(tmp_path):
    _write(tmp_path, "/etc/caddy/Caddyfile", "example.com {\n    reverse_proxy localhost:8080\n}\n")
    _write(tmp_path, "/usr/bin/caddy", _fake_go_binary("1.25.3"))
    obs = scan_local(str(tmp_path))
    assert not [o for o in obs if o.protocol == "caddy" and o.category == "key-exchange"]


def test_caddy_without_binary_infers_nothing(tmp_path):
    _write(tmp_path, "/etc/caddy/Caddyfile", "example.com {\n    reverse_proxy localhost:8080\n}\n")
    obs = scan_local(str(tmp_path))
    assert not [o for o in obs if o.protocol == "caddy" and o.category == "key-exchange"]


# --- Traefik --------------------------------------------------------------------------

TRAEFIK_STATIC = """entryPoints:
  websecure:
    address: ":443"
certificatesResolvers:
  le:
    acme:
      storage: /etc/traefik/acme.json
providers:
  file:
    directory: /etc/traefik/dynamic
"""

TRAEFIK_DYNAMIC = """tls:
  certificates:
    - certFile: /etc/traefik/certs/site.crt
      keyFile: /etc/traefik/certs/site.key
  options:
    default:
      minVersion: VersionTLS12
    modern:
      minVersion: VersionTLS13
      curvePreferences:
        - X25519MLKEM768
        - CurveP384
"""


def test_traefik_options(tmp_path):
    s = _write(tmp_path, "/etc/traefik/traefik.yml", TRAEFIK_STATIC)
    d = _write(tmp_path, "/etc/traefik/dynamic/tls.yml", TRAEFIK_DYNAMIC)
    r = traefik.parse([s, d])
    assert _seen(r.observations, "traefik") == sorted([
        ("tlsoption-default", "protocol-version", "TLS1.2", "configured"),
        ("tlsoption-default", "protocol-version", "TLS1.3", "configured"),
        ("tlsoption-modern", "protocol-version", "TLS1.3", "configured"),
        ("tlsoption-modern", "key-exchange", "X25519MLKEM768", "configured"),
        ("tlsoption-modern", "key-exchange", "secp384r1", "configured"),
    ])
    assert set(r.cert_refs) == {"/etc/traefik/certs/site.crt"}
    modern = [o for o in r.observations if o.target.endswith("modern")][0]
    assert modern.detail["line"] == 8


def test_traefik_builtin_default_option(tmp_path):
    s = _write(tmp_path, "/etc/traefik/traefik.yml", TRAEFIK_STATIC)
    r = traefik.parse([s])
    assert _seen(r.observations, "traefik") == [
        ("tlsoption-default", "protocol-version", "TLS1.2", "default"),
        ("tlsoption-default", "protocol-version", "TLS1.3", "default")]


def test_traefik_without_tls_reports_nothing(tmp_path):
    s = _write(tmp_path, "/etc/traefik/traefik.yml", "entryPoints:\n  web:\n    address: ':80'\n")
    assert traefik.parse([s]).observations == []


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib is Python 3.11+")
def test_traefik_toml(tmp_path):
    d = _write(tmp_path, "/etc/traefik/dynamic/tls.toml", """[tls.options]
  [tls.options.default]
    minVersion = "VersionTLS13"
    curvePreferences = ["CurveP521", "X25519"]
""")
    r = traefik.parse([d])
    assert _seen(r.observations, "traefik") == sorted([
        ("tlsoption-default", "protocol-version", "TLS1.3", "configured"),
        ("tlsoption-default", "key-exchange", "secp521r1", "configured"),
        ("tlsoption-default", "key-exchange", "x25519", "configured"),
    ])


def test_traefik_local_scan_infers_go_default(tmp_path):
    _write(tmp_path, "/etc/traefik/traefik.yml", TRAEFIK_STATIC)
    _write(tmp_path, "/usr/local/bin/traefik", _fake_go_binary("1.23.2"))
    obs = scan_local(str(tmp_path))
    kex = [o for o in obs if o.protocol == "traefik" and o.category == "key-exchange"]
    assert [(o.algorithm, o.role) for o in kex] == [("X25519Kyber768Draft00", "default")]
