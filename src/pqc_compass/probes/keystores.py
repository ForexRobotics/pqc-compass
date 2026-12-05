# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Public certificates from Java keystores (JKS, JCEKS) and PKCS#12 (.p12/.pfx).

AGENTS.md hard rule 3: never read private key material. So this module does not
hand keystores to a library that would decrypt every entry. It walks the
structure itself and takes only certificates:

- JKS / JCEKS keep certificates in the clear (the password only protects
  integrity). Key entries are skipped by their length, never decoded.
- PKCS#12 keeps certificates in SafeBags. Unencrypted `data` parts are read
  directly; `encryptedData` parts (where OpenSSL and Java put the certificates)
  are decrypted to find CertBags. Key bags (`keyBag`, `pkcs8ShroudedKeyBag`) are
  never decrypted or decoded; their bytes are skipped.

The password for an encrypted PKCS#12 comes from the environment variable
PQC_COMPASS_KEYSTORE_PASSWORD (never the command line, where other users could
see it in the process list). Without it, the empty password is tried.
"""
from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PASSWORD_ENV = "PQC_COMPASS_KEYSTORE_PASSWORD"
KEYSTORE_SUFFIXES = {".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore", ".ks", ".bcfks"}


class KeystoreError(Exception):
    """A keystore that could not be read; the message is safe to print."""


# --- a minimal DER reader -------------------------------------------------------------

def _tlv(buf: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """(tag, value, next position). Definite lengths only; DER is definite."""
    if pos + 2 > len(buf):
        raise KeystoreError("truncated ASN.1")
    tag = buf[pos]
    n = buf[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or pos + k > len(buf):
            raise KeystoreError("unsupported ASN.1 length")
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if pos + n > len(buf):
        raise KeystoreError("truncated ASN.1")
    return tag, buf[pos:pos + n], pos + n


def _items(buf: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(buf):
        tag, val, pos = _tlv(buf, pos)
        out.append((tag, val))
    return out


def _oid(val: bytes) -> str:
    first = val[0]
    parts = [first // 40, first % 40] if first < 80 else [2, first - 80]
    n = 0
    for b in val[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def _octets(tag: int, val: bytes) -> bytes:
    """An OCTET STRING, primitive (0x04 or [0] 0x80) or constructed (BER-style)."""
    if tag in (0x04, 0x80):
        return val
    if tag in (0x24, 0xA0):
        return b"".join(_octets(t, v) for t, v in _items(val))
    raise KeystoreError("expected OCTET STRING")


SEQ, INT, OID, OCTET = 0x30, 0x02, 0x06, 0x04

P7_DATA = "1.2.840.113549.1.7.1"
P7_ENCRYPTED = "1.2.840.113549.1.7.6"
BAG_KEY = "1.2.840.113549.1.12.10.1.1"
BAG_SHROUDED_KEY = "1.2.840.113549.1.12.10.1.2"
BAG_CERT = "1.2.840.113549.1.12.10.1.3"
BAG_SAFE_CONTENTS = "1.2.840.113549.1.12.10.1.6"
CERT_X509 = "1.2.840.113549.1.9.22.1"

PBES2 = "1.2.840.113549.1.5.13"
PBKDF2 = "1.2.840.113549.1.5.12"
PBE_SHA1_3DES = "1.2.840.113549.1.12.1.3"
PBE_SHA1_RC2_128 = "1.2.840.113549.1.12.1.5"
PBE_SHA1_RC2_40 = "1.2.840.113549.1.12.1.6"
_PRF = {"1.2.840.113549.2.7": hashes.SHA1, "1.2.840.113549.2.8": hashes.SHA224,
        "1.2.840.113549.2.9": hashes.SHA256, "1.2.840.113549.2.10": hashes.SHA384,
        "1.2.840.113549.2.11": hashes.SHA512}
_AES = {"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}
DES_EDE3_CBC = "1.2.840.113549.3.7"


# --- ciphers that moved between cryptography versions ------------------------------------

def _legacy(name: str):
    try:
        from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit  # cryptography >= 43
        if hasattr(decrepit, name):
            return getattr(decrepit, name)
    except ImportError:
        pass
    return getattr(algorithms, name, None)


def _cbc_decrypt(algo, iv: bytes, data: bytes) -> bytes:
    dec = Cipher(algo, modes.CBC(iv)).decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = padding.PKCS7(algo.block_size).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise KeystoreError("wrong password") from None


# --- RC2 (RFC 2268), decrypt only --------------------------------------------------------
# OpenSSL before 3.0 (and `openssl pkcs12 -legacy`) encrypts the certificates of a
# PKCS#12 file with 40-bit RC2. python-cryptography only offers 128-bit RC2, so
# this small decryptor handles the certificate part of such files.

_PITABLE = bytes.fromhex(
    "d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2"
    "179a59f587b34f1361456d8d09817d32bd8f40eb86b77b0bf09521225c6b4e82"
    "54d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb626"
    "6fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed7"
    "08e8eade8052eef784aa72ac354d6a2a961ad2715a1549744b9fd05e0418a4ec"
    "c2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731"
    "2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a9"
    "0d38341bab33ffb0bb480c5fb9b1cd2ec5f3db47e5a59c770aa62068fe7fc1ad")


def _rc2_key(key: bytes, bits: int) -> list[int]:
    t = len(key)
    b = bytearray(key) + bytearray(128 - t)
    t8 = (bits + 7) // 8
    tm = (1 << (8 - (t8 * 8 - bits))) - 1
    for i in range(t, 128):
        b[i] = _PITABLE[(b[i - 1] + b[i - t]) % 256]
    b[128 - t8] = _PITABLE[b[128 - t8] & tm]
    for i in range(127 - t8, -1, -1):
        b[i] = _PITABLE[b[i + 1] ^ b[i + t8]]
    return [b[2 * i] | b[2 * i + 1] << 8 for i in range(64)]


def _rc2_decrypt_block(k: list[int], block: bytes) -> bytes:
    r = [block[2 * i] | block[2 * i + 1] << 8 for i in range(4)]
    m = 0xFFFF
    j = 63

    def ror(x: int, n: int) -> int:
        return ((x >> n) | (x << (16 - n))) & m

    def inv_mix() -> None:
        nonlocal j
        for i, s in ((3, 5), (2, 3), (1, 2), (0, 1)):
            r[i] = ror(r[i], s)
            r[i] = (r[i] - k[j] - (r[i - 1] & r[i - 2]) - (~r[i - 1] & r[i - 3])) & m
            j -= 1

    def inv_mash() -> None:
        for i in (3, 2, 1, 0):
            r[i] = (r[i] - k[r[i - 1] & 63]) & m

    for rounds in (5, None, 6, None, 5):
        if rounds is None:
            inv_mash()
        else:
            for _ in range(rounds):
                inv_mix()
    return b"".join(x.to_bytes(2, "little") for x in r)


def _rc2_cbc_decrypt(key: bytes, bits: int, iv: bytes, data: bytes) -> bytes:
    if len(data) % 8:
        raise KeystoreError("wrong password")
    k = _rc2_key(key, bits)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 8):
        block = data[i:i + 8]
        out += bytes(a ^ b for a, b in zip(_rc2_decrypt_block(k, block), prev, strict=True))
        prev = block
    pad = out[-1] if out else 0
    if not 1 <= pad <= 8 or out[-pad:] != bytes([pad]) * pad:
        raise KeystoreError("wrong password")
    return bytes(out[:-pad])


# --- password-based decryption ------------------------------------------------------------

def _pkcs12_kdf(password: bytes, salt: bytes, iterations: int, purpose: int, size: int) -> bytes:
    """RFC 7292 appendix B.2 with SHA-1 (u = 20, v = 64)."""
    u, v = 20, 64

    def stretch(data: bytes) -> bytes:       # repeat to a multiple of v bytes
        if not data:
            return b""
        n = v * ((len(data) + v - 1) // v)
        return (data * (n // len(data) + 1))[:n]

    d = bytes([purpose]) * v
    i = stretch(salt) + stretch(password)
    out = b""
    while len(out) < size:
        a = d + i
        for _ in range(iterations):
            a = hashlib.sha1(a).digest()
        out += a
        b = int.from_bytes((a * (v // u + 1))[:v], "big")
        i = b"".join((int.from_bytes(i[k:k + v], "big") + b + 1 & (1 << v * 8) - 1).to_bytes(v, "big")
                     for k in range(0, len(i), v))
    return out[:size]


def _bmp(password: str) -> bytes:
    return password.encode("utf-16-be") + b"\x00\x00"


def _decrypt(alg: bytes, data: bytes, password: str, empty_as_nothing: bool) -> bytes:
    items = _items(alg)
    oid = _oid(items[0][1])
    params = items[1][1] if len(items) > 1 else b""
    if oid == PBES2:
        kdf, enc = (v for _, v in _items(params))
        kdf_items = _items(kdf)
        if _oid(kdf_items[0][1]) != PBKDF2:
            raise KeystoreError("unsupported key derivation")
        p = _items(kdf_items[1][1])
        salt, iterations = p[0][1], int.from_bytes(p[1][1], "big")
        prf = hashes.SHA1
        for tag, val in p[2:]:
            if tag == SEQ:
                prf = _PRF.get(_oid(_items(val)[0][1]))
                if prf is None:
                    raise KeystoreError("unsupported PBKDF2 hash")
        enc_items = _items(enc)
        enc_oid, iv = _oid(enc_items[0][1]), enc_items[1][1]
        if enc_oid in _AES:
            size, make = _AES[enc_oid], algorithms.AES
        elif enc_oid == DES_EDE3_CBC:
            size, make = 24, _legacy("TripleDES")
        else:
            raise KeystoreError(f"unsupported cipher {enc_oid}")
        key = PBKDF2HMAC(prf(), size, salt, iterations).derive(password.encode("utf-8"))
        return _cbc_decrypt(make(key), iv, data)
    if oid in (PBE_SHA1_3DES, PBE_SHA1_RC2_128, PBE_SHA1_RC2_40):
        p = _items(params)
        salt, iterations = p[0][1], int.from_bytes(p[1][1], "big")
        pw = b"" if (password == "" and empty_as_nothing) else _bmp(password)
        if oid == PBE_SHA1_3DES:
            make = _legacy("TripleDES")
            if make is None:
                raise KeystoreError("3DES encryption needs a newer python cryptography")
            key = _pkcs12_kdf(pw, salt, iterations, 1, 24)
            iv = _pkcs12_kdf(pw, salt, iterations, 2, 8)
            return _cbc_decrypt(make(key), iv, data)
        size = 16 if oid == PBE_SHA1_RC2_128 else 5
        key = _pkcs12_kdf(pw, salt, iterations, 1, size)
        iv = _pkcs12_kdf(pw, salt, iterations, 2, 8)
        return _rc2_cbc_decrypt(key, size * 8, iv, data)
    raise KeystoreError(f"unsupported encryption {oid}")


# --- PKCS#12 -------------------------------------------------------------------------------

def _safe_contents(buf: bytes, out: list[bytes]) -> None:
    tag, val, _ = _tlv(buf)
    if tag != SEQ:
        raise KeystoreError("not SafeContents")
    for _, bag in _items(val):
        parts = _items(bag)
        bag_id = _oid(parts[0][1])
        if bag_id in (BAG_KEY, BAG_SHROUDED_KEY):
            continue                       # private key: never decoded
        if len(parts) < 2 or parts[1][0] != 0xA0:
            continue
        value = parts[1][1]
        if bag_id == BAG_CERT:
            cert_bag = _items(_tlv(value)[1])
            if _oid(cert_bag[0][1]) == CERT_X509:
                t, v, _ = _tlv(cert_bag[1][1])
                out.append(_octets(t, v))
        elif bag_id == BAG_SAFE_CONTENTS:
            _safe_contents(value, out)


def pkcs12_certificates(data: bytes, password: str | None = None) -> list[bytes]:
    """DER certificates in a PKCS#12 file, in file order."""
    tag, pfx, _ = _tlv(data)
    if tag != SEQ:
        raise KeystoreError("not PKCS#12")
    parts = _items(pfx)
    if len(parts) < 2 or parts[0][0] != INT:
        raise KeystoreError("not PKCS#12")
    auth = _items(parts[1][1])
    if _oid(auth[0][1]) != P7_DATA:
        raise KeystoreError("public-key integrity mode is not supported")
    t, v, _ = _tlv(auth[1][1])
    t, v, _ = _tlv(_octets(t, v))                   # AuthenticatedSafe ::= SEQUENCE OF ContentInfo
    if password is None:
        password = os.environ.get(PASSWORD_ENV, "")
    out: list[bytes] = []
    for _, ci in _items(v):
        c = _items(ci)
        ctype = _oid(c[0][1])
        if ctype == P7_DATA:
            t2, v2, _ = _tlv(c[1][1])
            _safe_contents(_octets(t2, v2), out)
        elif ctype == P7_ENCRYPTED:
            enc_data = _items(_tlv(c[1][1])[1])      # EncryptedData: version, EncryptedContentInfo
            eci = _items(enc_data[1][1])
            alg, (t3, v3) = eci[1][1], eci[2]
            ciphertext = _octets(t3, v3)
            last: KeystoreError | None = None
            for empty_as_nothing in ((False, True) if password == "" else (False,)):
                try:
                    plain = _decrypt(alg, ciphertext, password, empty_as_nothing)
                except KeystoreError as e:
                    last = e
                    continue
                found: list[bytes] = []
                try:
                    _safe_contents(plain, found)
                except (KeystoreError, IndexError, ValueError):
                    last = KeystoreError("wrong password")   # padding matched by chance
                    continue
                out += found
                last = None
                break
            if last is not None:
                if str(last) == "wrong password":
                    raise KeystoreError(f"certificates are encrypted; set {PASSWORD_ENV}"
                                        if password == "" else "wrong password") from None
                raise last
    return out


# --- JKS / JCEKS ---------------------------------------------------------------------------

JKS_MAGIC, JCEKS_MAGIC = 0xFEEDFEED, 0xCECECECE


def jks_certificates(data: bytes) -> list[bytes]:
    """DER certificates in a JKS or JCEKS keystore. No password is needed:
    certificates are stored in the clear; key entries are skipped unread."""
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise KeystoreError("truncated keystore")
        chunk = data[pos:pos + n]
        pos += n
        return chunk

    def u32() -> int:
        return int.from_bytes(take(4), "big")

    def utf() -> bytes:
        return take(int.from_bytes(take(2), "big"))

    magic, version, count = u32(), u32(), u32()
    if magic not in (JKS_MAGIC, JCEKS_MAGIC) or version not in (1, 2):
        raise KeystoreError("not a JKS keystore")
    out: list[bytes] = []

    def cert() -> None:
        if version == 2:
            kind = utf()
            if kind != b"X.509":
                take(u32())
                return
        out.append(take(u32()))

    for _ in range(count):
        tag = u32()
        utf()                     # alias
        take(8)                   # creation time
        if tag == 1:              # private key entry
            take(u32())           # encrypted key: skipped, never decoded
            for _ in range(u32()):
                cert()
        elif tag == 2:            # trusted certificate
            cert()
        else:                     # JCEKS secret key: a serialized Java object we cannot skip safely
            raise KeystoreError("JCEKS secret-key entries are not supported")
    return out


def keystore_certificates(data: bytes) -> list[bytes]:
    """Certificates from a JKS, JCEKS or PKCS#12 file; [] if it is none of these."""
    if len(data) >= 4 and int.from_bytes(data[:4], "big") in (JKS_MAGIC, JCEKS_MAGIC):
        return jks_certificates(data)
    if data[:1] == b"\x30":
        try:
            return pkcs12_certificates(data)
        except (KeystoreError, IndexError, ValueError) as e:
            if isinstance(e, KeystoreError) and str(e) not in ("not PKCS#12", "not SafeContents"):
                raise
            return []
    return []
