# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Postfix SMTP server (smtpd): protocols, ECDHE curves, FFDHE groups, certificate, TLS on/off.

Postfix has its own defaults: Postfix 3.8 (Ubuntu 24.04) allows `>=TLSv1` and
pins `tls_eecdh_auto_curves = X25519 X448 prime256v1 secp521r1 secp384r1`, so it
does not simply follow OpenSSL's default groups. On this host the plugin asks
`postconf` for the effective values (defaults included, marked role "default");
under --root it reads main.cf. Parameter names: postconf(5).
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import KEX, PROTOCOL, Observation
from .base import ParseResult, Plugin, canon_group, is_file, read, run_tool, split_list

_KEYS = ["smtpd_tls_security_level", "smtpd_use_tls", "smtpd_tls_protocols",
         "tls_eecdh_auto_curves", "tls_ffdhe_auto_groups", "smtpd_tls_cert_file"]
_ORDER = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_NAMES = {"TLSv1": "TLS1.0", "TLSv1.1": "TLS1.1", "TLSv1.2": "TLS1.2", "TLSv1.3": "TLS1.3"}


def protocols(value: str) -> list[str]:
    """Postfix protocol syntax -> enabled versions.

    Accepts ">=TLSv1.2", "<=TLSv1.2", exclusions ("!SSLv2, !SSLv3, !TLSv1") and
    plain inclusion lists ("TLSv1.2 TLSv1.3"), combined as Postfix does.
    """
    enabled = list(_ORDER)
    included: list[str] = []
    for tok in split_list(value, ",:"):
        if tok.startswith(">=") and tok[2:] in _ORDER:
            enabled = [v for v in enabled if _ORDER.index(v) >= _ORDER.index(tok[2:])]
        elif tok.startswith("<=") and tok[2:] in _ORDER:
            enabled = [v for v in enabled if _ORDER.index(v) <= _ORDER.index(tok[2:])]
        elif tok.startswith("!"):
            enabled = [v for v in enabled if v != tok[1:]]
        elif tok in _ORDER:
            included.append(tok)
    if included:
        enabled = [v for v in enabled if v in included]
    return [_NAMES[v] for v in enabled]


def _main_cf(path: Path) -> dict[str, str]:
    """main.cf: "name = value", continued on lines that start with whitespace."""
    values: dict[str, str] = {}
    key = None
    for raw in read(path).splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] in " \t" and key:
            values[key] += " " + raw.strip()
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.*)$", raw)
        if m:
            key = m.group(1)
            values[key] = m.group(2).strip()
    return values


def _postconf(path: Path) -> tuple[dict[str, str], set[str]] | None:
    """Effective values from postconf, and which of them main.cf sets itself."""
    effective = run_tool(["postconf", "-c", str(path.parent), *_KEYS])
    explicit = run_tool(["postconf", "-c", str(path.parent), "-n"])
    if effective is None or explicit is None:
        return None
    parse = lambda text: dict(  # noqa: E731
        (k.strip(), v.strip()) for k, _, v in (ln.partition("=") for ln in text.splitlines()) if _)
    return parse(effective), set(parse(explicit))


def parse(paths: list[Path]) -> ParseResult:
    result = ParseResult()
    main = next((p for p in paths if p.name == "main.cf"), None)
    if main is None:
        return result
    queried = _postconf(main) if str(main) == "/etc/postfix/main.cf" else None
    if queried:
        values, explicit = queried
    else:
        values, explicit = _main_cf(main), set(_main_cf(main))
    role = lambda key: "configured" if key in explicit else "default"  # noqa: E731
    target = f"file://{main}"
    add = lambda cat, alg, key: result.observations.append(  # noqa: E731
        Observation(target, "postfix", cat, alg, role(key), {"parameter": key}))

    level = values.get("smtpd_tls_security_level", "")
    use_tls = values.get("smtpd_use_tls", "no").lower() == "yes"
    if level == "none" or (not level and not use_tls):
        add(PROTOCOL, "plaintext", "smtpd_tls_security_level")
        return result
    if "smtpd_tls_protocols" in values:
        for version in protocols(values["smtpd_tls_protocols"]):
            add(PROTOCOL, version, "smtpd_tls_protocols")
    for key in ("tls_eecdh_auto_curves", "tls_ffdhe_auto_groups"):
        for group in split_list(values.get(key, ""), ",:"):
            add(KEX, canon_group(group), key)
    cert = values.get("smtpd_tls_cert_file", "")
    # smtpd_tls_chain_files is not read: those files usually hold the private key too.
    if cert and is_file(cert):
        result.add_cert(cert, main)
    return result


PLUGIN = Plugin(
    name="postfix",
    paths=["/etc/postfix/main.cf"],
    parse=parse,
    one_config=True,
)
