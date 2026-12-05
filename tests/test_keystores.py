# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import datetime
import hashlib
import struct
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pqc_compass.probes import keystores as K
from pqc_compass.probes.certs import scan_cert_files

FIX = Path(__file__).parent / "fixtures" / "keystores"
FIXTURE_FP = "0b0b7175c51a727b917584fb3d13a6cd401cb3ce44ab3ba5367fdc22b34886ce"


def _fp(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def test_rc2_40_pkcs12(monkeypatch):
    data = (FIX / "rc2-40-certs-only.p12").read_bytes()
    monkeypatch.delenv(K.PASSWORD_ENV, raising=False)
    with pytest.raises(K.KeystoreError, match=K.PASSWORD_ENV):
        K.keystore_certificates(data)
    monkeypatch.setenv(K.PASSWORD_ENV, "wrong")
    with pytest.raises(K.KeystoreError, match="wrong password"):
        K.keystore_certificates(data)
    monkeypatch.setenv(K.PASSWORD_ENV, "test")
    assert [_fp(c) for c in K.keystore_certificates(data)] == [FIXTURE_FP]


def test_jks_needs_no_password(monkeypatch):
    monkeypatch.delenv(K.PASSWORD_ENV, raising=False)
    assert [_fp(c) for c in K.keystore_certificates((FIX / "truststore.jks").read_bytes())] == [FIXTURE_FP]


def _cert_and_key(cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert, key


def _jks_with_key_entry(cert_der: bytes, key_blob: bytes) -> bytes:
    def utf(s: bytes) -> bytes:
        return struct.pack(">H", len(s)) + s
    entry = struct.pack(">I", 1) + utf(b"server") + struct.pack(">Q", 0)
    entry += struct.pack(">I", len(key_blob)) + key_blob
    entry += struct.pack(">I", 1) + utf(b"X.509") + struct.pack(">I", len(cert_der)) + cert_der
    return struct.pack(">III", 0xFEEDFEED, 2, 1) + entry + b"\x00" * 20


def test_jks_key_entry_is_skipped():
    cert, _ = _cert_and_key("jks")
    der = cert.public_bytes(Encoding.DER)
    assert K.jks_certificates(_jks_with_key_entry(der, b"\xAA" * 77)) == [der]


@pytest.fixture
def pkcs12_mod():
    from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12
    if not hasattr(getattr(PrivateFormat, "PKCS12", None), "encryption_builder"):
        pytest.skip("python-cryptography too old to write PKCS#12 test files")
    return pkcs12


@pytest.mark.parametrize("pbe", ["PBESv2SHA256AndAES256CBC", "PBESv1SHA1And3KeyTripleDESCBC"])
def test_pkcs12_never_decrypts_the_key(pkcs12_mod, monkeypatch, pbe):
    from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12
    cert, key = _cert_and_key("leaf")
    ca, _ = _cert_and_key("ca")
    enc = (PrivateFormat.PKCS12.encryption_builder().kdf_rounds(2048)
           .key_cert_algorithm(getattr(pkcs12.PBES, pbe)).build(b"pw"))
    data = pkcs12.serialize_key_and_certificates(b"server", key, cert, [ca], enc)

    calls = []
    real = K._decrypt
    monkeypatch.setattr(K, "_decrypt", lambda *a: calls.append(a) or real(*a))
    monkeypatch.setenv(K.PASSWORD_ENV, "pw")
    got = K.keystore_certificates(data)
    assert {x509.load_der_x509_certificate(d).subject.rfc4514_string() for d in got} == {"CN=leaf", "CN=ca"}
    # only the certificate part was decrypted; the shrouded key bag was skipped unread
    assert len(calls) == 1


def test_files_reports_locked_keystores(tmp_path, monkeypatch):
    monkeypatch.delenv(K.PASSWORD_ENV, raising=False)
    (tmp_path / "app.p12").write_bytes((FIX / "rc2-40-certs-only.p12").read_bytes())
    (tmp_path / "trust.jks").write_bytes((FIX / "truststore.jks").read_bytes())
    errors: list[str] = []
    obs = scan_cert_files(tmp_path, errors=errors)
    names = {o.detail.get("path", "").rsplit("/", 1)[-1] for o in obs if o.category == "certificate"}
    assert names == {"trust.jks"}
    assert len(errors) == 1 and "app.p12" in errors[0] and K.PASSWORD_ENV in errors[0]


def test_rc2_matches_rfc2268_vector():
    # RFC 2268 section 5, test vector 1: key 00*8, effective 63 bits, plaintext 00*8
    k = K._rc2_key(bytes(8), 63)
    ct = bytes.fromhex("ebb773f993278eff")
    assert K._rc2_decrypt_block(k, ct) == bytes(8)
