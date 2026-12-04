# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import socket
import threading
from pathlib import Path

import pytest

from pqc_compass.cli import parse_target
from pqc_compass.model import Observation
from pqc_compass.plan import build_plan
from pqc_compass.plugins import dovecot, postfix
from pqc_compass.probes import configs, starttls, tls
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()


def serve_once(script: list[bytes | None]) -> tuple[int, list[bytes]]:
    """A one-connection fake server: send each bytes item, or read a line for None."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    received: list[bytes] = []

    def run():
        conn, _ = srv.accept()
        with conn:
            for item in script:
                if item is None:
                    buf = b""
                    while not buf.endswith(b"\n"):
                        ch = conn.recv(1)
                        if not ch:
                            return
                        buf += ch
                    received.append(buf)
                else:
                    conn.sendall(item)
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], received


def talk(port: int, dialect) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        dialect(s)


def test_smtp_starttls_exchange():
    port, got = serve_once([b"220 mx ESMTP\r\n", None,
                            b"250-mx\r\n250-PIPELINING\r\n250 STARTTLS\r\n", None, b"220 go ahead\r\n"])
    talk(port, starttls.smtp)
    assert got == [b"EHLO pqc-compass.invalid\r\n", b"STARTTLS\r\n"]


def test_smtp_without_starttls_is_reported():
    port, _ = serve_once([b"220 mx\r\n", None, b"250-mx\r\n250 8BITMIME\r\n"])
    with pytest.raises(starttls.StartTLSError, match="does not offer STARTTLS"):
        talk(port, starttls.smtp)


def test_imap_and_pop3_starttls():
    port, got = serve_once([b"* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", None,
                            b"a1 OK Begin TLS negotiation now\r\n"])
    talk(port, starttls.imap)
    assert got == [b"a1 STARTTLS\r\n"]
    port, got = serve_once([b"+OK Dovecot ready.\r\n", None, b"+OK Begin TLS negotiation\r\n"])
    talk(port, starttls.pop3)
    assert got == [b"STLS\r\n"]


def test_close_without_alert_means_unsupported():
    port, _ = serve_once([None])  # reads the ClientHello "line", then closes
    rec = tls.build_client_hello("h", groups=[tls.GROUPS["X25519MLKEM768"]]) + b"\n"
    r = tls.send_hello("127.0.0.1", port, rec, 3)
    assert r.kind == "alert" and r.alert == "closed_without_alert"


@pytest.mark.parametrize("spec,expected", [
    ("smtp://mx.example", ("smtp", "mx.example", 25)),
    ("mx.example:587", ("submission", "mx.example", 587)),
    ("mx.example:143", ("imap", "mx.example", 143)),
    ("mx.example:110", ("pop3", "mx.example", 110)),
    ("mx.example:993", ("imaps", "mx.example", 993)),
    ("pop3s://mx.example", ("pop3s", "mx.example", 995)),
    ("example.org", ("tls", "example.org", 443)),
])
def test_mail_schemes(spec, expected):
    assert parse_target(spec) == expected


@pytest.mark.parametrize("value,expected", [
    (">=TLSv1", ["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]),
    (">=TLSv1.2", ["TLS1.2", "TLS1.3"]),
    ("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1", ["TLS1.2", "TLS1.3"]),
    ("TLSv1.2 TLSv1.3", ["TLS1.2", "TLS1.3"]),
    ("<=TLSv1.2", ["TLS1.0", "TLS1.1", "TLS1.2"]),
])
def test_postfix_protocol_syntax(value, expected):
    assert postfix.protocols(value) == expected


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_postfix_plugin_reads_main_cf(tmp_path: Path):
    main = _write(tmp_path, "/etc/postfix/main.cf",
                  "smtpd_tls_security_level = may\n"
                  "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\n"
                  "tls_eecdh_auto_curves = X25519\n"
                  "    prime256v1\n")
    obs = postfix.parse([main]).observations
    assert {o.algorithm for o in obs if o.category == "protocol-version"} == {"TLS1.2", "TLS1.3"}
    assert [o.algorithm for o in obs if o.category == "key-exchange"] == ["x25519", "secp256r1"]
    assert all(o.role == "configured" for o in obs)


def test_postfix_without_tls_is_plaintext(tmp_path: Path):
    main = _write(tmp_path, "/etc/postfix/main.cf", "myhostname = mx.example\n")
    obs = postfix.parse([main]).observations
    assert [o.algorithm for o in obs] == ["plaintext"]
    assert RULES.evaluate(obs)[0].level == "L0"


def test_dovecot_plugin_reads_files(tmp_path: Path):
    main = _write(tmp_path, "/etc/dovecot/dovecot.conf", "!include conf.d/*.conf\n")
    ssl = _write(tmp_path, "/etc/dovecot/conf.d/10-ssl.conf",
                 "ssl = yes\nssl_min_protocol = TLSv1\nssl_curve_list = X25519:prime256v1\n")
    obs = dovecot.parse([main, ssl]).observations
    assert [o.algorithm for o in obs if o.category == "protocol-version"] == \
        ["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
    assert [o.algorithm for o in obs if o.category == "key-exchange"] == ["x25519", "secp256r1"]
    off = _write(tmp_path, "/etc/dovecot/conf.d/10-ssl.conf", "ssl = no\n")
    assert [o.algorithm for o in dovecot.parse([main, off]).observations] == ["plaintext"]


def test_local_scan_finds_mail_plugins(tmp_path: Path):
    _write(tmp_path, "/etc/postfix/main.cf",
           "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.2\n")
    _write(tmp_path, "/etc/dovecot/dovecot.conf", "ssl = required\nssl_min_protocol = TLSv1.2\n")
    services = {o.protocol for o in configs.scan_local(str(tmp_path), include_libraries=False)}
    assert {"postfix", "dovecot"} <= services


# --- plan -----------------------------------------------------------------------------

def obs(target, protocol, category, algorithm, role, **detail):
    return Observation(target, protocol, category, algorithm, role, detail)


def host(version, openssl):
    return [obs("host://localhost", "host", "os", f"ubuntu-{version}", "installed",
                id="ubuntu", version_id=version, pretty_name=f"Ubuntu {version}"),
            obs("host://localhost", "host", "library", f"OpenSSL-{openssl}", "installed")]


POSTFIX_DEFAULTS = [
    obs("file:///etc/postfix/main.cf", "postfix", "key-exchange", "x25519", "default"),
    obs("file:///etc/postfix/main.cf", "postfix", "protocol-version", "TLS1.0", "default"),
    obs("smtp://mx:25", "tls", "key-exchange", "x25519", "negotiated"),
    obs("smtp://mx:25", "tls", "protocol-version", "TLS1.0", "supported"),
    obs("smtp://mx:25", "tls", "key-exchange", "ffdhe2048", "supported"),
]


def plan(o, lang="en"):
    return build_plan(RULES.evaluate(o, lang=lang), lang)


def test_postfix_on_openssl_35_needs_its_own_curve_list():
    actions = plan(host("26.04", "3.5.5") + POSTFIX_DEFAULTS)
    ids = [a.id for a in actions]
    assert "postfix-pq-curves" in ids and "os-upgrade-for-pq" not in ids
    a = next(a for a in actions if a.id == "postfix-pq-curves")
    assert "tls_eecdh_auto_curves = X25519MLKEM768 X25519" in a.steps and a.order_after is None
    assert "smtp://mx:25" in " ".join(a.verify)


def test_postfix_on_openssl_30_follows_the_upgrade():
    actions = plan(host("24.04", "3.0.13") + POSTFIX_DEFAULTS)
    ids = [a.id for a in actions]
    assert ids.index("os-upgrade-for-pq") < ids.index("postfix-pq-curves")
    a = next(a for a in actions if a.id == "postfix-pq-curves")
    assert a.order_after == "os-upgrade-for-pq" and "OpenSSL is 3.5" in a.steps


def test_mail_findings_merge_and_ffdhe_stays_with_https():
    actions = plan(host("24.04", "3.0.13") + POSTFIX_DEFAULTS)
    legacy = [a for a in actions if a.id == "disable-legacy-tls"]
    assert len(legacy) == 1 and "smtpd_tls_protocols" in legacy[0].steps
    assert "restrict-tls-groups" not in [a.id for a in actions]


def test_postfix_already_pq_gets_no_action():
    o = host("26.04", "3.5.5") + [
        obs("file:///etc/postfix/main.cf", "postfix", "key-exchange", "X25519MLKEM768", "configured"),
        obs("file:///etc/postfix/main.cf", "postfix", "key-exchange", "x25519", "configured")]
    assert "postfix-pq-curves" not in [a.id for a in plan(o)]
