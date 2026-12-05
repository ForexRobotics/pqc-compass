# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import datetime
import socket
import struct
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pqc_compass.model import Observation
from pqc_compass.plan import build_plan
from pqc_compass.probes import tls
from pqc_compass.probes.certs import describe_certificate, scan_cert_files
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()


def _cert(cn, curve, issuer=None, issuer_key=None, ca=False):
    key = ec.generate_private_key(curve)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2026, 12, 1)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    cert = b.sign(issuer_key or key, hashes.SHA256())
    return cert, key, name


def chain_p256_ca():
    root, root_key, root_name = _cert("Root P-384", ec.SECP384R1(), ca=True)
    inter, inter_key, inter_name = _cert("Issuing CA P-256", ec.SECP256R1(), root_name, root_key, ca=True)
    leaf, _, _ = _cert("www.example.com", ec.SECP384R1(), inter_name, inter_key)
    return [c.public_bytes(Encoding.DER) for c in (leaf, inter)]


def test_rules_for_p256():
    def level(alg, role):
        return RULES.evaluate([Observation("tls://x:443", "tls", "certificate", alg, role)], lang="en")[0]
    ca = level("ECDSA-secp256r1", "chain")
    assert ca.level == "L0" and ca.score == 100.0 and "2027-03-15" in ca.note
    leaf = level("ECDSA-secp256r1", "in-use")
    assert leaf.level == "L1" and "P-384" in leaf.recommendation
    assert level("ECDSA-secp384r1", "chain").level == "L1"


def test_tls12_certificate_message_is_read():
    ders = chain_p256_ca()
    body = b"".join(len(d).to_bytes(3, "big") + d for d in ders)
    cert_msg = b"\x0b" + (len(body) + 3).to_bytes(3, "big") + len(body).to_bytes(3, "big") + body
    hello = b"\x02" + (38).to_bytes(3, "big") + b"\x03\x03" + bytes(32) + b"\x00" + b"\xc0\x2b" + b"\x00"
    flight = hello + cert_msg
    records = b"".join(b"\x16\x03\x03" + struct.pack("!H", len(flight[i:i + 900])) + flight[i:i + 900]
                       for i in range(0, len(flight), 900))     # split across records
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(records)
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    got = tls.fetch_chain_tls12("127.0.0.1", srv.getsockname()[1], 3)
    t.join(3)
    assert got == ders


def test_plan_switch_ca():
    ders = chain_p256_ca()
    leaf, ca = (describe_certificate(d) for d in ders)
    obs = [Observation("tls://www.example.com:443", "tls", "certificate", leaf["public_key"], "in-use", leaf),
           Observation("tls://www.example.com:443", "tls", "certificate", ca["public_key"], "chain",
                       {**ca, "position": 1})]
    acts = {a.id: a for a in build_plan(RULES.evaluate(obs, lang="en"), "en")}
    a = acts["replace-p256-ca-chain"]
    assert "CN=Issuing CA P-256" in a.why and "2027-03-15" in a.why
    assert "reissue-weak-certificate" not in acts
    ja = {a.id: a for a in build_plan(RULES.evaluate(obs, lang="ja"), "ja")}
    assert "2027年3月15日" in ja["replace-p256-ca-chain"].title


def test_local_fullchain(tmp_path):
    ders = chain_p256_ca()
    pem = b"".join(x509.load_der_x509_certificate(d).public_bytes(Encoding.PEM) for d in ders)
    (tmp_path / "fullchain.pem").write_bytes(pem)
    found = RULES.evaluate([o for o in scan_cert_files(tmp_path) if o.category == "certificate"], lang="en")
    assert [(f.observation.role, f.level) for f in found] == [("chain", "L0"), ("in-use", "L1")]
