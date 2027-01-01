# SPDX-License-Identifier: AGPL-3.0-or-later
"""NIST transition timelines revised 2026-12-30: curves under 384 bits vs the rest."""

import pytest

from pqc_compass.model import Observation
from pqc_compass.rules import RuleSet

DEADLINE = "NIST: deprecated, disallowed after 2027"


def _note(protocol, category, algorithm, role="negotiated"):
    obs = [Observation("t", protocol, category, algorithm, role)]
    (f,) = RuleSet.load().evaluate(obs, lang="en")
    return f


@pytest.mark.parametrize("protocol,category,alg", [
    ("tls", "key-exchange", "x25519"),
    ("tls", "key-exchange", "secp256r1"),
    ("ssh", "key-exchange", "curve25519-sha256"),
    ("ssh", "key-exchange", "ecdh-sha2-nistp256"),
    ("ssh", "host-key", "ssh-ed25519"),
    ("ssh", "host-key", "ecdsa-sha2-nistp256"),
    ("strongswan", "key-exchange", "x25519"),
    ("opcua", "security-policy", "ECC_nistP256"),
    ("files", "certificate", "Ed25519"),
    ("files", "certificate", "ECDSA-brainpoolP256r1"),
])
def test_sub_384_curves_carry_the_deadline(protocol, category, alg):
    f = _note(protocol, category, alg)
    assert f.level == "L1" and DEADLINE in f.note, (alg, f.note)


@pytest.mark.parametrize("protocol,category,alg", [
    ("tls", "key-exchange", "secp384r1"),
    ("ssh", "key-exchange", "ecdh-sha2-nistp384"),
    ("ssh", "host-key", "rsa-sha2-512"),
    ("ssh", "host-key", "ecdsa-sha2-nistp384"),
    ("opcua", "security-policy", "ECC_nistP384"),
    ("files", "certificate", "RSA-3072"),
    ("files", "certificate", "ECDSA-secp384r1"),
    ("files", "certificate", "Ed448"),
])
def test_larger_keys_keep_the_later_schedule(protocol, category, alg):
    f = _note(protocol, category, alg)
    assert f.level == "L1" and DEADLINE not in f.note, (alg, f.note)


def test_hybrids_are_not_caught_by_the_curve_rules():
    # an approved hybrid may keep a sub-384-bit curve as one input
    assert _note("tls", "key-exchange", "X25519MLKEM768").level == "L2"
    assert _note("ssh", "key-exchange", "mlkem768x25519-sha256").level == "L2"


def test_ike_groups_22_to_24_stay_l0():
    assert _note("strongswan", "key-exchange", "modp2048s256").level == "L0"
