# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import json
import struct
from pathlib import Path

import pytest

from pqc_compass.cli import main, parse_target
from pqc_compass.model import Observation
from pqc_compass.output import to_cbom
from pqc_compass.probes import configs, ssh, tls
from pqc_compass.rules import RuleSet, posture

RULES = RuleSet.load()


def level(alg, category):
    f = RULES.evaluate([Observation("t", "x", category, alg, "negotiated")])[0]
    return f.level


@pytest.mark.parametrize("alg,cat,expected", [
    ("X25519MLKEM768", "key-exchange", "L2"),
    ("mlkem768x25519-sha256", "key-exchange", "L2"),
    ("sntrup761x25519-sha512@openssh.com", "key-exchange", "L2"),
    ("x25519", "key-exchange", "L1"),
    ("curve25519-sha256", "key-exchange", "L1"),
    ("diffie-hellman-group1-sha1", "key-exchange", "L0"),
    ("ffdhe2048", "key-exchange", "L1"),
    ("ffdhe3072", "key-exchange", "L1"),
    ("ssh-rsa", "host-key", "L0"),
    ("ssh-ed25519", "host-key", "L1"),
    ("RSA-1024", "certificate", "L0"),
    ("RSA-3072", "certificate", "L1"),
    ("ML-DSA-65", "certificate", "L2"),
    ("SLH-DSA-SHA2-128s", "signature", "L3"),
    ("HSS-LMS", "signature", "L3"),
    ("X25519MLKEM768-mceliece460896", "key-exchange", "L3"),
    ("TLS1.0", "protocol-version", "L0"),
    ("TLS1.3", "protocol-version", "INFO"),
    ("OpenSSL-3.0.13", "library", "L1"),
    ("OpenSSL-3.5.4", "library", "INFO"),
    ("OpenSSH-9.6", "library", "L2"),
    ("OpenSSH-10.2", "library", "INFO"),
])
def test_levels(alg, cat, expected):
    assert level(alg, cat) == expected


def test_kex_ranks_above_certificate():
    obs = [Observation("t", "tls", "certificate", "RSA-2048", "in-use"),
           Observation("t", "tls", "key-exchange", "x25519", "negotiated")]
    fs = RULES.evaluate(obs)
    assert fs[0].observation.category == "key-exchange"


def test_parse_target():
    assert parse_target("example.com") == ("tls", "example.com", 443)
    assert parse_target("10.0.0.1:22") == ("ssh", "10.0.0.1", 22)
    assert parse_target("ssh://h:2200") == ("ssh", "h", 2200)
    assert parse_target("[::1]:8443") == ("tls", "::1", 8443)
    assert parse_target("https://h") == ("tls", "h", 443)


def test_client_hello_is_well_formed():
    rec = tls.build_client_hello("example.com", groups=[0x11EC, 0x001D])
    assert rec[0] == 0x16 and struct.unpack("!H", rec[3:5])[0] == len(rec) - 5
    assert rec[5] == 1  # ClientHello
    assert struct.pack("!H", 0x11EC) in rec


def test_hrr_parsing():
    ext = struct.pack("!HH", 0x002B, 2) + struct.pack("!H", 0x0304)
    ext += struct.pack("!HH", 0x0033, 2) + struct.pack("!H", 0x11EC)
    body = struct.pack("!H", 0x0303) + tls.HRR_RANDOM + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
    body += struct.pack("!H", len(ext)) + ext
    r = tls.parse_server_hello(body)
    assert r.kind == "hrr" and r.group == 0x11EC and r.version == 0x0304


def _kexinit(kex):
    lists = [",".join(kex), "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
             "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    p = bytes([20]) + b"\x00" * 16
    for s in lists:
        p += struct.pack("!I", len(s)) + s.encode()
    return p + b"\x00" + b"\x00\x00\x00\x00"


def test_ssh_mlkem_negotiation():
    rep = ssh.SSHReport("ssh://h:22", banner="SSH-2.0-OpenSSH_10.2",
                        lists=ssh.parse_kexinit(_kexinit(
                            ["curve25519-sha256", "mlkem768x25519-sha256", "ext-info-s"])))
    neg = [o for o in ssh.observations(rep) if o.role == "negotiated"]
    assert [o.algorithm for o in neg] == ["mlkem768x25519-sha256"]  # client order wins


def test_local_scan_fake_root(tmp_path: Path):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text(
        "# comment\n"
        "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n"
        "HostKeyAlgorithms ssh-ed25519\n")
    (tmp_path / "etc/nginx/conf.d").mkdir(parents=True)
    (tmp_path / "etc/nginx/conf.d/site.conf").write_text(
        "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n")
    (tmp_path / "etc/apache2").mkdir(parents=True)  # Alpine/Debian layout
    (tmp_path / "etc/apache2/httpd.conf").write_text("SSLProtocol all -SSLv3 +TLSv1\n")
    obs = configs.scan_local(str(tmp_path), include_libraries=False)
    algs = {(o.category, o.algorithm) for o in obs}
    assert ("key-exchange", "diffie-hellman-group14-sha1") in algs
    assert ("key-exchange", "X25519MLKEM768") in algs
    assert ("key-exchange", "x25519") in algs
    assert ("protocol-version", "TLS1.0") in algs
    fs = RULES.evaluate(obs)
    assert fs[0].level == "L0"


def test_cbom_shape():
    fs = RULES.evaluate([Observation("tls://h:443", "tls", "key-exchange", "X25519MLKEM768", "negotiated"),
                         Observation("tls://h:443", "tls", "protocol-version", "TLS1.3", "supported")])
    bom = json.loads(to_cbom(fs))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    kex = next(c for c in bom["components"] if c["name"] == "X25519MLKEM768")
    assert kex["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    assert kex["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3


def test_posture_and_fail_on(tmp_path: Path, monkeypatch):
    fs = RULES.evaluate([Observation("tls://h:443", "tls", "key-exchange", "X25519MLKEM768", "negotiated"),
                         Observation("tls://h:443", "tls", "certificate", "ECDSA-secp256r1", "in-use")])
    p = posture(fs)["tls://h:443"]
    assert p["key_exchange"] == "L2" and p["authentication"] == "L1" and p["overall"] == "L1"

    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    assert main(["files", str(cert_dir), "-q", "-f", "json", "-o", str(tmp_path / "o.json")]) == 0


def _self_signed(tmp_path: Path) -> Path:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA384()))
    p = tmp_path / "chain.pem"
    pem = cert.public_bytes(serialization.Encoding.PEM)
    p.write_bytes(pem + pem)  # two certs in one file
    return p


def test_cert_files_and_der_fallback(tmp_path: Path):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    from pqc_compass.probes.certs import _der_spki_oid, scan_cert_files

    p = _self_signed(tmp_path)
    obs = scan_cert_files(tmp_path)
    certs = [o for o in obs if o.category == "certificate"]
    assert len(certs) == 2 and certs[0].algorithm == "ECDSA-secp384r1"
    assert certs[0].detail["not_after"].startswith("2026-01-31")
    assert "-----" not in str(certs[0].detail)  # no PEM material in reports
    der = x509.load_pem_x509_certificate(p.read_bytes()).public_bytes(Encoding.DER)
    assert _der_spki_oid(der) == "1.2.840.10045.2.1"  # id-ecPublicKey


def test_signature_names_are_not_matched_as_keys():
    f = RULES.evaluate([Observation("t", "file", "signature", "ecdsa-with-SHA384", "in-use")],
                       lang="en")[0]
    assert f.level == "L1" and f.note == "classical signature"


def test_chain_certificates_rank_below_the_leaf(tmp_path: Path):
    from pqc_compass.probes.certs import scan_cert_files

    _self_signed(tmp_path)
    obs = [o for o in scan_cert_files(tmp_path) if o.category == "certificate"]
    assert [o.role for o in obs] == ["in-use", "chain"]
    fs = {f.observation.role: f for f in RULES.evaluate(obs)}
    assert fs["chain"].score < fs["in-use"].score


def test_library_defaults():
    assert configs.openssh_default_kex("9.6") == "sntrup761x25519-sha512@openssh.com"
    assert configs.openssh_default_kex("10.2") == "mlkem768x25519-sha256"
    assert configs.openssh_default_kex("8.9") == "curve25519-sha256"
    assert configs.openssl_default_group("3.0.13") == "x25519"
    assert configs.openssl_default_group("3.5.4") == "X25519MLKEM768"
    assert configs.openssl_default_group("4.0.2") == "X25519MLKEM768"


def test_local_scan_infers_defaults(tmp_path: Path, monkeypatch):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text("PermitRootLogin no\n")
    (tmp_path / "etc/nginx/sites-enabled").mkdir(parents=True)
    site = tmp_path / "etc/nginx/sites-enabled/site"
    site.write_text("server {\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n"
                    "server {\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n")
    monkeypatch.setattr(configs, "scan_libraries", lambda: [
        Observation("host://localhost", "host", "library", "OpenSSL-3.0.13", "installed"),
        Observation("host://localhost", "host", "library", "OpenSSH-9.6", "installed")])
    obs = configs.scan_local(str(tmp_path), include_libraries=True)
    defaults = {(o.protocol, o.algorithm) for o in obs if o.role == "default"}
    assert defaults == {("sshd", "sntrup761x25519-sha512@openssh.com"), ("nginx", "x25519")}
    fs = RULES.evaluate(obs)
    p = posture(fs)
    assert p[f"file://{site}"]["key_exchange"] == "L1"
    assert p[f"file://{tmp_path}/etc/ssh/sshd_config"]["key_exchange"] == "L2"
    # the two server blocks repeat the same directive: reported once
    tls12 = [f for f in fs if f.observation.algorithm == "TLS1.2"]
    assert len(tls12) == 1


def test_detect_lang():
    from pqc_compass.cli import detect_lang

    assert detect_lang({"LANG": "ja_JP.UTF-8"}) == "ja"
    assert detect_lang({"LANG": "C.UTF-8"}) == "en"
    assert detect_lang({"LC_ALL": "en_US.UTF-8", "LANG": "ja_JP.UTF-8"}) == "en"
    assert detect_lang({}) == "en"


def test_nginx_http_level_protocols_overridden_by_server_blocks(tmp_path: Path):
    # Ubuntu's stock nginx.conf keeps TLSv1/TLSv1.1 at http level; sites override it.
    (tmp_path / "etc/nginx/sites-enabled").mkdir(parents=True)
    (tmp_path / "etc/nginx/nginx.conf").write_text(
        "http {\n"
        "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE\n"
        "    include /etc/nginx/sites-enabled/*;\n"
        "}\n")
    (tmp_path / "etc/nginx/sites-enabled/site").write_text(
        "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2 TLSv1.3;\n"
        "    location / { try_files $uri $uri/ =404; }\n}\n")
    obs = configs.scan_local(str(tmp_path), include_libraries=False)
    tls10 = [o for o in obs if o.algorithm == "TLS1.0"]
    assert [o.role for o in tls10] == ["overridden"]
    site = [o for o in obs if o.target.endswith("/site") and o.category == "protocol-version"]
    assert {o.role for o in site} == {"configured"}
    fs = RULES.evaluate(obs)
    assert all(not p["weak_options"] for p in posture(fs).values())
    assert max(f.score for f in fs if f.observation.algorithm == "TLS1.0") < 50


def test_nginx_http_level_protocols_without_override_stay_l0(tmp_path: Path):
    (tmp_path / "etc/nginx").mkdir(parents=True)
    (tmp_path / "etc/nginx/nginx.conf").write_text(
        "http {\n    ssl_protocols TLSv1 TLSv1.2;\n    server {\n        listen 443 ssl;\n    }\n}\n")
    obs = configs.scan_local(str(tmp_path), include_libraries=False)
    assert [o.role for o in obs if o.algorithm == "TLS1.0"] == ["configured"]


def test_rule_texts_are_complete():
    # A bare comma inside a YAML flow mapping ({ja: ..., en: a, b}) silently
    # splits the value and truncates the note. Every text must be ja/en/de only.
    from importlib import resources

    import yaml

    data = yaml.safe_load(resources.files("pqc_compass.rules").joinpath("default.yaml").read_text("utf-8"))
    for rule in data["rules"]:
        for key in ("note", "recommendation"):
            text = rule.get(key)
            if text is None:
                continue
            assert set(text) == {"ja", "en", "de"}, (rule["match"], key, text)
            assert all(isinstance(v, str) and v for v in text.values()), (rule["match"], key, text)


def test_action_texts_have_every_language():
    import re
    from importlib import resources

    import yaml

    data = yaml.safe_load(resources.files("pqc_compass.rules").joinpath("actions.yaml").read_text("utf-8"))
    texts = []

    def walk(node, path):
        if isinstance(node, dict):
            if "en" in node and "ja" in node:
                texts.append((path, node))
                return
            for k, v in node.items():
                walk(v, f"{path}/{k}")

    walk(data, "")
    assert len(texts) > 80
    for path, node in texts:
        assert set(node) == {"ja", "en", "de"}, path
        assert all(isinstance(v, str) and v for v in node.values()), path
        holes = {lang: set(re.findall(r"\{\w+\}", v)) for lang, v in node.items()}
        assert holes["de"] == holes["en"], path       # every {placeholder} survives translation


def test_german_reports():
    from pqc_compass.cli import detect_lang
    from pqc_compass.output import to_markdown, to_plan_markdown
    from pqc_compass.plan import build_plan

    assert detect_lang({"LANG": "de_DE.UTF-8"}) == "de"
    assert detect_lang({"LANG": "fr_FR.UTF-8"}) == "en"
    obs = [Observation("tls://example.com:443", "tls", "key-exchange", "x25519", "negotiated"),
           Observation("tls://example.com:443", "tls", "protocol-version", "TLS1.0", "supported")]
    findings = RuleSet.load().evaluate(obs, lang="de")
    notes = {f.note for f in findings}
    assert ("nur klassischer Schlüsselaustausch auf einer Kurve unter 384 Bit"
            " (NIST: veraltet, ab 2028 nicht mehr zulässig)") in notes
    md = to_markdown(findings, posture(findings), [], lang="de")
    assert "Kryptografie-Inventarbericht" in md and "Zusammenfassung" in md
    actions = build_plan(findings, "de")
    plan = to_plan_markdown(actions, findings, posture(findings), None, [], lang="de")
    assert "TLS 1.0 und 1.1 abschalten" in plan and "Schritte" in plan
    assert "{" not in plan                             # no unfilled placeholder


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_nginx_unincluded_snippet_is_unused(tmp_path: Path):
    # Field test: snippets/snakeoil.conf sits in /etc/nginx but no site includes it.
    (tmp_path / "site").mkdir()
    (tmp_path / "snake").mkdir()
    site_cert = _self_signed(tmp_path / "site")
    snake_cert = _self_signed(tmp_path / "snake")
    _write(tmp_path, "/etc/nginx/nginx.conf",
           "http {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}\n")
    _write(tmp_path, "/etc/nginx/sites-enabled/site",
           f"server {{\n    listen 443 ssl;\n    include snippets/tls.conf;\n"
           f"    ssl_certificate {site_cert};\n}}\n")
    _write(tmp_path, "/etc/nginx/snippets/tls.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n")
    _write(tmp_path, "/etc/nginx/snippets/snakeoil.conf", f"ssl_certificate {snake_cert};\n")
    obs = configs.scan_local(str(tmp_path), include_libraries=False)
    roles: dict[tuple[str, str], set[str]] = {}
    for o in obs:
        roles.setdefault((o.target, o.category), set()).add(o.role)
    assert roles[(f"file://{site_cert}", "certificate")] == {"in-use", "chain"}
    assert roles[(f"file://{snake_cert}", "certificate")] == {"unused"}
    # snippets included by a site count as loaded (relative include)
    assert roles[(f"file://{tmp_path}/etc/nginx/snippets/tls.conf", "protocol-version")] == {"configured"}
    p = posture(RULES.evaluate(obs))
    assert p.get(f"file://{snake_cert}", {}).get("authentication") is None


def test_apache_sites_available_is_unused(tmp_path: Path):
    _write(tmp_path, "/etc/apache2/apache2.conf", "IncludeOptional sites-enabled/*.conf\n")
    _write(tmp_path, "/etc/apache2/sites-enabled/a.conf", "SSLProtocol -all +TLSv1.2 +TLSv1.3\n")
    _write(tmp_path, "/etc/apache2/sites-available/old.conf", "SSLProtocol all +TLSv1\n")
    obs = configs.scan_local(str(tmp_path), include_libraries=False)
    tls10 = [o for o in obs if o.algorithm == "TLS1.0"]
    assert [o.role for o in tls10] == ["unused"]
    assert all(not p["weak_options"] for p in posture(RULES.evaluate(obs)).values())


def test_without_main_config_everything_counts(tmp_path: Path):
    # No nginx.conf found: do not guess, treat every file as loaded.
    _write(tmp_path, "/etc/nginx/conf.d/x.conf", "ssl_protocols TLSv1 TLSv1.2;\n")
    obs = configs.scan_local(str(tmp_path), include_libraries=False)
    assert [o.role for o in obs if o.algorithm == "TLS1.0"] == ["configured"]
