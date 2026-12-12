# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Certificate and key description (never outputs key material)."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from ..model import CERTIFICATE, Observation
from .keystores import KEYSTORE_SUFFIXES, KeystoreError, keystore_certificates

# Signature / key OIDs not (yet) named by every cryptography build.
OID_NAMES = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "1.2.840.113549.1.9.16.3.17": "HSS-LMS",
    # SLH-DSA: 2.16.840.1.101.3.4.3.20 .. 31
    **{f"2.16.840.1.101.3.4.3.{n}": f"SLH-DSA-{name}" for n, name in zip(
        range(20, 32),
        ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"], strict=False)},
}

SIG_OID_NAMES = {
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}


# Distro-packaged `cryptography` can be old (Ubuntu 22.04: 3.4, Debian 12: 38),
# so avoid APIs newer than 3.4 or fall back when they are missing.
_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _spki_oid(cert: x509.Certificate) -> str:
    oid = getattr(cert, "public_key_algorithm_oid", None)
    if oid is not None:
        return oid.dotted_string
    # Older cryptography: read the SubjectPublicKeyInfo algorithm OID from the DER.
    return _der_spki_oid(cert.public_bytes(Encoding.DER)) or "unknown"


EXPIRY_WARN_DAYS = 30
EXPIRY_WARN_SHARE = 1 / 3
VALIDITY = "validity"


def warn_days(lifetime_days: float | None) -> float:
    """How many days before notAfter a certificate counts as expiring soon:
    a third of its lifetime, at most EXPIRY_WARN_DAYS and at least one day.
    A 90-day certificate warns at 30 days, 64-day at 21, 45-day at 15, 6-day at 2.
    Without notBefore, EXPIRY_WARN_DAYS."""
    if not lifetime_days or lifetime_days <= 0:
        return EXPIRY_WARN_DAYS
    return max(1.0, min(EXPIRY_WARN_DAYS, lifetime_days * EXPIRY_WARN_SHARE))


def validity_observation(target: str, protocol: str, desc: dict, role: str,
                         now: datetime | None = None) -> Observation | None:
    """An expired certificate, or one that expires within warn_days() of its lifetime.
    The date is part of the name ("expired 2026-11-30", "expires 2026-12-20") so
    that reports show it; nothing is reported for a certificate that stays valid."""
    try:
        not_after = datetime.fromisoformat(desc["not_after"])
    except (KeyError, TypeError, ValueError):
        return None
    now = now or datetime.now(timezone.utc)
    days = (not_after - now).total_seconds() / 86400
    lifetime = None
    try:
        lifetime = (not_after - datetime.fromisoformat(desc["not_before"])).total_seconds() / 86400
    except (KeyError, TypeError, ValueError):
        pass
    if days > warn_days(lifetime):
        return None
    word = "expired" if days < 0 else "expires"
    detail = {"subject": desc.get("subject"), "not_after": desc["not_after"],
              "days_left": int(days // 1), "sha256_fingerprint": desc.get("sha256_fingerprint")}
    if lifetime:
        detail["lifetime_days"] = round(lifetime)
    if "path" in desc:
        detail["path"] = desc["path"]
    return Observation(target, protocol, VALIDITY, f"{word} {not_after.date().isoformat()}", role, detail)


def _not_before(cert: x509.Certificate) -> str:
    dt = getattr(cert, "not_valid_before_utc", None)
    if dt is None:
        dt = cert.not_valid_before.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _not_after(cert: x509.Certificate) -> str:
    dt = getattr(cert, "not_valid_after_utc", None)
    if dt is None:
        dt = cert.not_valid_after.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _der_read(buf: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) of the DER element at pos."""
    tag = buf[pos]
    length = buf[pos + 1]
    start = pos + 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[start:start + n], "big")
        start += n
    return tag, start, start + length


def _der_spki_oid(der: bytes) -> str | None:
    try:
        _, cs, _ = _der_read(der, 0)            # Certificate
        _, ts, te = _der_read(der, cs)          # TBSCertificate
        pos = ts
        fields = []
        while pos < te:
            tag, s, e = _der_read(der, pos)
            fields.append((tag, s, e))
            pos = e
        if fields and fields[0][0] == 0xA0:     # explicit [0] version present
            fields = fields[1:]
        _, ss, _ = fields[5]                    # subjectPublicKeyInfo
        _, as_, _ = _der_read(der, ss)          # AlgorithmIdentifier
        tag, os_, oe = _der_read(der, as_)      # OID
        if tag != 0x06:
            return None
        return _decode_oid(der[os_:oe])
    except (IndexError, ValueError):
        return None


def _decode_oid(b: bytes) -> str:
    first = b[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _key_name(cert: x509.Certificate) -> tuple[str, int | None]:
    try:
        pk = cert.public_key()
    except Exception:  # unknown key type (e.g. PQ on an older build)
        oid = _spki_oid(cert)
        return OID_NAMES.get(oid, f"oid:{oid}"), None
    if isinstance(pk, rsa.RSAPublicKey):
        return f"RSA-{pk.key_size}", pk.key_size
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pk.curve.name}", pk.curve.key_size
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pk, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pk, dsa.DSAPublicKey):
        return f"DSA-{pk.key_size}", pk.key_size
    oid = _spki_oid(cert)
    return OID_NAMES.get(oid, type(pk).__name__), None


def describe_certificate(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    key, bits = _key_name(cert)
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig = SIG_OID_NAMES.get(sig_oid) or OID_NAMES.get(sig_oid) or sig_oid
    return {
        "public_key": key,
        "key_bits": bits,
        "signature_algorithm": sig,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": _not_before(cert),
        "not_after": _not_after(cert),
        "sha256_fingerprint": hashlib.sha256(der).hexdigest(),
    }


def _load_certs(data: bytes) -> list[bytes]:
    if b"-----BEGIN CERTIFICATE-----" in data:
        return [x509.load_pem_x509_certificate(block).public_bytes(Encoding.DER)
                for block in _PEM_CERT.findall(data)]
    try:
        x509.load_der_x509_certificate(data)
        return [data]
    except ValueError:
        return []


CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der"}


def scan_cert_files(root: Path, max_bytes: int = 1_000_000,
                    errors: list[str] | None = None) -> list[Observation]:
    """Certificates in PEM/DER files and in keystores (JKS, JCEKS, PKCS#12).
    Keystores that cannot be read (encrypted, wrong password) go to `errors`."""
    obs: list[Observation] = []
    wanted = CERT_SUFFIXES | KEYSTORE_SUFFIXES
    paths = [root] if root.is_file() else [p for p in root.rglob("*") if p.suffix.lower() in wanted]
    for p in sorted(paths):
        try:
            if not p.is_file() or p.stat().st_size > max_bytes:
                continue
            data = p.read_bytes()
            ders = _load_certs(data)
            if not ders and (p.suffix.lower() in KEYSTORE_SUFFIXES or root.is_file()):
                ders = keystore_certificates(data)
        except KeystoreError as e:
            if errors is not None:
                errors.append(f"file://{p}: {e}")
            continue
        except (OSError, ValueError):
            continue
        for i, der in enumerate(ders):
            d = describe_certificate(der)
            d["path"] = str(p)
            d["index_in_file"] = i
            t = f"file://{p}"
            # In a chain file (fullchain.pem) only the first certificate is the
            # server's own; the rest belong to the CA and are not ours to replace.
            role = "in-use" if i == 0 else "chain"
            obs.append(Observation(t, "file", CERTIFICATE, d["public_key"], role, d))
            # certbot keeps every past certificate under archive/; the live ones are
            # the symlinks in live/, so old copies there are history, not a problem
            if "archive" not in p.parts or "letsencrypt" not in p.parts:
                v = validity_observation(t, "file", d, role)
                if v:
                    obs.append(v)
            obs.append(Observation(t, "file", "signature", d["signature_algorithm"], role,
                                   {"subject": d["subject"], "path": str(p)}))
    return obs
