# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pqc_compass.model import Observation
from pqc_compass.output import to_cbom
from pqc_compass.plan import build_plan
from pqc_compass.probes.certs import describe_certificate, scan_cert_files, validity_observation
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()
UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 6, tzinfo=UTC)


def _cert(cn: str, not_after: datetime.datetime) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(not_after - datetime.timedelta(days=90))
            .not_valid_after(not_after).sign(key, hashes.SHA256()))


def _desc(cn, days):
    return describe_certificate(_cert(cn, NOW + datetime.timedelta(days=days)).public_bytes(Encoding.DER))


def test_thresholds():
    assert validity_observation("t", "tls", _desc("ok", 31), "in-use", NOW) is None
    soon = validity_observation("t", "tls", _desc("soon", 12), "in-use", NOW)
    assert soon.algorithm == "expires 2026-12-18" and soon.detail["days_left"] == 12
    gone = validity_observation("t", "tls", _desc("gone", -3), "chain", NOW)
    assert gone.algorithm == "expired 2026-12-03" and gone.role == "chain"


def test_levels_and_plan():
    obs = [validity_observation("tls://www.example.com:443", "tls", _desc("CN=www", -3), "in-use", NOW),
           validity_observation("tls://mail.example.com:25", "tls", _desc("CN=mail", 12), "in-use", NOW)]
    found = {f.observation.algorithm.split()[0]: f for f in RULES.evaluate(obs, lang="en")}
    assert found["expired"].level == "L0" and found["expired"].score == 100.0
    assert found["expires"].level == "INFO"
    acts = {a.id: a for a in build_plan(list(found.values()), "en")}
    why = acts["renew-certificate"].why
    assert "expired 2026-12-03" in why and "expires 2026-12-18" in why
    assert to_cbom(list(found.values())).count("validity") == 0      # not a cryptographic asset


def test_files_and_letsencrypt_archive(tmp_path):
    past = datetime.datetime.now(UTC) - datetime.timedelta(days=5)
    pem = _cert("old", past).public_bytes(Encoding.PEM)
    (tmp_path / "server.pem").write_bytes(pem)
    archive = tmp_path / "letsencrypt" / "archive" / "example.com"
    archive.mkdir(parents=True)
    (archive / "cert1.pem").write_bytes(pem)
    got = [(o.detail.get("path", "").rsplit("/", 1)[-1], o.algorithm.split()[0])
           for o in scan_cert_files(tmp_path) if o.category == "validity"]
    assert got == [("server.pem", "expired")]


def test_valid_certificate_adds_nothing(tmp_path):
    future = datetime.datetime.now(UTC) + datetime.timedelta(days=200)
    (tmp_path / "ok.pem").write_bytes(_cert("ok", future).public_bytes(Encoding.PEM))
    assert not [o for o in scan_cert_files(tmp_path) if o.category == "validity"]


def test_observation_category():
    o = Observation("t", "tls", "validity", "expired 2026-12-03", "in-use")
    assert RULES.match(o).family == "validity"


def _desc_life(cn, days_left, lifetime):
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    end = NOW + datetime.timedelta(days=days_left)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(end - datetime.timedelta(days=lifetime))
            .not_valid_after(end).sign(key, hashes.SHA256()))
    return describe_certificate(cert.public_bytes(Encoding.DER))


def test_threshold_follows_lifetime():
    # (lifetime, warns at days_left <=): 90 -> 30, 64 -> 21, 45 -> 15, 6 -> 2, 398 -> 30
    for lifetime, edge in ((90, 30), (64, 21), (45, 15), (6, 2), (398, 30)):
        quiet = validity_observation("t", "tls", _desc_life("a", edge + 0.5, lifetime), "in-use", NOW)
        assert quiet is None, lifetime
        hit = validity_observation("t", "tls", _desc_life("b", edge - 0.5, lifetime), "in-use", NOW)
        assert hit is not None and hit.algorithm.startswith("expires"), lifetime
        assert hit.detail["lifetime_days"] == lifetime


def test_freshly_renewed_short_certificate_is_quiet():
    # a 64-day certificate renewed two days ago must not be "expiring soon"
    assert validity_observation("t", "tls", _desc_life("new", 62, 64), "in-use", NOW) is None


def test_without_not_before_falls_back_to_30_days():
    d = _desc("old", 25)
    d.pop("not_before")
    assert validity_observation("t", "tls", d, "in-use", NOW) is not None
    d = _desc("old", 31)
    d.pop("not_before")
    assert validity_observation("t", "tls", d, "in-use", NOW) is None
