# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import socket
import struct
import threading
from pathlib import Path

import pytest

from pqc_compass.cli import parse_target
from pqc_compass.model import Observation
from pqc_compass.plan import build_plan
from pqc_compass.plugins import mysql, postgresql, redis
from pqc_compass.probes import starttls
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()


def serve_once(replies: list[bytes], reads: list[int]) -> tuple[int, list[bytes], threading.Thread]:
    """Fake server: for each step send replies[i] (if any), then read reads[i] bytes."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got: list[bytes] = []

    def run():
        conn, _ = srv.accept()
        with conn:
            for reply, n in zip(replies, reads, strict=True):
                if reply:
                    conn.sendall(reply)
                buf = b""
                while len(buf) < n:
                    chunk = conn.recv(n - len(buf))
                    if not chunk:
                        break
                    buf += chunk
                if n:
                    got.append(buf)
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], got, t


def talk(port, dialect, server):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            dialect(s)
    finally:
        server.join(3)          # let the fake server finish recording what it read


# --- probes --------------------------------------------------------------------------

def test_postgres_sslrequest():
    port, got, srv = serve_once([b"", b"S"], [8, 0])
    talk(port, starttls.postgres, srv)
    assert got == [struct.pack("!II", 8, 80877103)]


def test_postgres_without_tls():
    port, _, srv = serve_once([b"", b"N"], [8, 0])
    with pytest.raises(starttls.StartTLSError, match="does not accept TLS"):
        talk(port, starttls.postgres, srv)


def _mysql_greeting(caps: int) -> bytes:
    body = b"\x0a" + b"8.4.13\x00" + struct.pack("<I", 7) + b"12345678" + b"\x00"
    body += struct.pack("<H", caps & 0xFFFF) + b"\xff" + struct.pack("<H", 2) + struct.pack("<H", caps >> 16)
    return len(body).to_bytes(3, "little") + b"\x00" + body


def test_mysql_ssl_request():
    port, got, srv = serve_once([_mysql_greeting(0x0000_8a0d)], [36])
    talk(port, starttls.mysql, srv)
    packet = got[0]
    assert int.from_bytes(packet[:3], "little") == 32 and packet[3] == 1   # length, sequence id
    flags = struct.unpack("<I", packet[4:8])[0]
    assert flags & 0x800 and flags & 0x200                                  # CLIENT_SSL, PROTOCOL_41
    assert packet[13:] == b"\x00" * 23                                      # no user name, no password


def test_mysql_without_tls():
    port, _, srv = serve_once([_mysql_greeting(0x0000_820d)], [0])
    with pytest.raises(starttls.StartTLSError, match="no CLIENT_SSL"):
        talk(port, starttls.mysql, srv)


@pytest.mark.parametrize("spec,expected", [
    ("postgres://db", ("postgres", "db", 5432)),
    ("db:5432", ("postgres", "db", 5432)),
    ("db:3306", ("mysql", "db", 3306)),
    ("mariadb://db", ("mariadb", "db", 3306)),
    ("rediss://cache", ("rediss", "cache", 6379)),
])
def test_database_schemes(spec, expected):
    assert parse_target(spec) == expected


# --- plugins -------------------------------------------------------------------------

def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _algs(obs, category):
    return [o.algorithm for o in obs if o.category == category]


def test_postgresql_16_defaults_and_include_dir(tmp_path: Path):
    main = _write(tmp_path, "/etc/postgresql/16/main/postgresql.conf",
                  "ssl = on\nlisten_addresses = '*'\ninclude_dir = 'conf.d'\n")
    _write(tmp_path, "/etc/postgresql/16/main/conf.d/tls.conf", "ssl_min_protocol_version = 'TLSv1.3'\n")
    obs = postgresql.parse([main]).observations
    assert _algs(obs, "protocol-version") == ["TLS1.3"]
    kex = [o for o in obs if o.category == "key-exchange"]
    assert [(o.algorithm, o.role) for o in kex] == [("secp256r1", "default")]   # prime256v1 pinned
    assert kex[0].detail["version"] == 16


def test_postgresql_14_uses_the_13_to_17_defaults(tmp_path: Path):
    main = _write(tmp_path, "/etc/postgresql/14/main/postgresql.conf", "ssl = on\n")
    obs = postgresql.parse([main]).observations
    assert _algs(obs, "key-exchange") == ["secp256r1"]
    assert {o.role for o in obs} == {"local-only"}


def test_postgresql_18_groups_and_loopback(tmp_path: Path):
    main = _write(tmp_path, "/etc/postgresql/18/main/postgresql.conf", "ssl = on\n")
    obs = postgresql.parse([main]).observations
    assert _algs(obs, "key-exchange") == ["x25519", "secp256r1"]
    assert {o.role for o in obs} == {"local-only"}             # listen_addresses defaults to localhost


def test_postgresql_ssl_off_is_plaintext(tmp_path: Path):
    main = _write(tmp_path, "/etc/postgresql/17/main/postgresql.conf", "listen_addresses = '*'\n")
    obs = postgresql.parse([main]).observations
    assert [(o.algorithm, o.role) for o in obs] == [("plaintext", "default")]


def test_mysql_and_mariadb_option_files(tmp_path: Path):
    cnf = _write(tmp_path, "/etc/mysql/my.cnf",
                 "[client]\ntls_version = TLSv1\n[mysqld]\nbind-address = 0.0.0.0\ntls_version = TLSv1.2\n")
    obs = mysql.parse([cnf]).observations
    assert _algs(obs, "protocol-version") == ["TLS1.2"]       # [client] is not the server
    assert obs[0].protocol in ("mysql", "mariadb")
    maria = _write(tmp_path, "/etc/mysql/mariadb.cnf", "[mariadbd]\nbind-address = 127.0.0.1\n")
    obs = mysql.parse([maria]).observations
    assert [(o.protocol, o.algorithm, o.role) for o in obs] == [("mariadb", "plaintext", "local-only")]


def test_redis_tls_and_plaintext(tmp_path: Path):
    on = _write(tmp_path, "/etc/redis/redis.conf", "bind 0.0.0.0\nport 0\ntls-port 6379\n")
    assert _algs(redis.parse([on]).observations, "protocol-version") == ["TLS1.2", "TLS1.3"]
    off = _write(tmp_path, "/etc/valkey/valkey.conf", "bind 127.0.0.1 -::1\nport 6379\n")
    obs = redis.parse([off]).observations
    assert [(o.protocol, o.algorithm, o.role) for o in obs] == [("valkey", "plaintext", "local-only")]


# --- plan ----------------------------------------------------------------------------

def obs(target, protocol, category, algorithm, role, **detail):
    return Observation(target, protocol, category, algorithm, role, detail)


def host(openssl):
    return [obs("host://localhost", "host", "os", "ubuntu-26.04", "installed",
                id="ubuntu", version_id="26.04", pretty_name="Ubuntu 26.04"),
            obs("host://localhost", "host", "library", f"OpenSSL-{openssl}", "installed")]


def plan(o):
    return build_plan(RULES.evaluate(o, lang="en"), "en")


def ids(o):
    return [a.id for a in plan(o)]


PG = "file:///etc/postgresql/{v}/main/postgresql.conf"


def test_postgresql_17_needs_an_upgrade():
    o = host("3.5.9") + [
        obs(PG.format(v=17), "postgresql", "key-exchange", "secp256r1", "default", version=17)]
    assert "postgresql-upgrade-18" in ids(o) and "postgresql-pq-groups" not in ids(o)


def test_postgresql_18_needs_ssl_groups():
    o = host("3.5.5") + [obs(PG.format(v=18), "postgresql", "key-exchange", "x25519", "default", version=18)]
    a = next(a for a in plan(o) if a.id == "postgresql-pq-groups")
    assert "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'" in a.steps


@pytest.mark.parametrize("offered,expected", [
    (["secp256r1"], "postgresql-upgrade-18"),             # one curve: 17 or older
    (["x25519", "secp256r1"], "postgresql-pq-groups"),    # a list: 18
])
def test_postgresql_version_from_the_network(offered, expected):
    o = [obs("postgres://db:5432", "tls", "key-exchange", offered[0], "negotiated")]
    o += [obs("postgres://db:5432", "tls", "key-exchange", g, "supported") for g in offered]
    assert expected in ids(o)


def test_mysql_exposed_gets_options_mariadb_does_not():
    o = host("3.5.5") + [obs("file:///etc/mysql/my.cnf", "mysql", "key-exchange", "secp256r1", "default")]
    a = next(a for a in plan(o) if a.id == "mysql-classical-groups")
    assert "MariaDB" in a.steps and "bind_address" in a.steps
    o = host("3.5.5") + [
        obs("file:///etc/mysql/mariadb.cnf", "mariadb", "protocol-version", "TLS1.2", "default"),
        obs("mysql://db:3306", "tls", "key-exchange", "secp256r1", "negotiated")]
    assert "mysql-classical-groups" not in ids(o)


def test_loopback_databases_scanned_on_loopback_need_nothing():
    o = host("3.5.5") + [
        obs(PG.format(v=16), "postgresql", "key-exchange", "secp256r1", "local-only", version=16),
        obs("postgres://127.0.0.1:5432", "tls", "key-exchange", "secp256r1", "negotiated"),
        obs("file:///etc/mysql/my.cnf", "mysql", "key-exchange", "secp256r1", "local-only"),
        obs("mysql://127.0.0.1:3306", "tls", "key-exchange", "secp256r1", "negotiated")]
    assert not {"postgresql-upgrade-18", "postgresql-pq-groups", "mysql-classical-groups"} & set(ids(o))


def test_exposed_plaintext_database():
    o = [obs(PG.format(v=17), "postgresql", "protocol-version", "plaintext", "default", version=17)]
    a = next(a for a in plan(o) if a.id == "enable-tls")
    assert "hostssl" in a.steps


def test_mysql_tls_kex_and_version(tmp_path: Path, monkeypatch):
    cnf = _write(tmp_path, "/etc/mysql/my.cnf",
                 "[mysqld]\nbind-address = 0.0.0.0\ntls_kex = X25519MLKEM768:secp256r1\n")
    obs = mysql.parse([cnf]).observations
    kex = [(o.algorithm, o.role) for o in obs if o.category == "key-exchange"]
    assert kex == [("X25519MLKEM768", "configured"), ("secp256r1", "configured")]
    monkeypatch.setattr(mysql, "run_tool", lambda cmd, timeout=5.0: "/usr/sbin/mysqld  Ver 26.7.0 for Linux")
    assert mysql.server_version("/usr/sbin/mysqld") == (26, 7) >= mysql.PQ_FROM
    monkeypatch.setattr(mysql, "run_tool", lambda cmd, timeout=5.0: "mysqld  Ver 8.4.13 for Linux on x86_64")
    assert mysql.server_version("mysqld") < mysql.PQ_FROM
