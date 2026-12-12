# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""OPC UA discovery probe, against responses recorded from an asyncua server
(tests/servers/opcua/server.py) and replayed by a local fake server."""

import socket
import struct
import threading
from pathlib import Path

import pytest

from pqc_compass.cli import parse_target, target_path
from pqc_compass.plan import build_plan
from pqc_compass.probes import opcua
from pqc_compass.rules import RuleSet, posture

FIX = Path(__file__).parent / "fixtures" / "opcua"
ACK, OPN, GETEP = ((FIX / f"asyncua-{n}.bin").read_bytes() for n in ("ack", "opn", "getendpoints"))
RULES = RuleSet.load()


def _serve(replies: list[bytes], received: list[bytes]):
    """A one-connection server: reads one client message per reply and answers it."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        with conn:
            conn.settimeout(5)
            for reply in [*replies, None]:
                try:
                    head = conn.recv(8, socket.MSG_WAITALL)
                    if len(head) < 8:
                        return
                    size = struct.unpack("<I", head[4:8])[0]
                    received.append(head + conn.recv(size - 8, socket.MSG_WAITALL))
                except OSError:
                    return
                if reply is None:
                    return
                conn.sendall(reply)
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], t


def test_parse_recorded_responses():
    channel, token = opcua.parse_open_response(OPN)
    assert channel > 0
    eps = opcua.parse_get_endpoints_response(GETEP)
    assert [(e.security_policy, e.security_mode, e.security_level) for e in eps] == [
        ("None", "None", 0),
        ("Basic256Sha256", "Sign", 50),
        ("Basic256Sha256", "SignAndEncrypt", 70),
        ("Aes256_Sha256_RsaPss", "SignAndEncrypt", 80),
        ("Basic256", "SignAndEncrypt", 21),
    ]
    assert all(e.user_tokens == ["Anonymous", "Certificate", "UserName"] for e in eps)
    assert eps[0].application_uri == "urn:forexrobotics:pqc-compass:test-server"
    assert eps[0].certificate and eps[0].certificate[0] == 0x30          # DER
    assert opcua.chosen(eps).security_policy == "Aes256_Sha256_RsaPss"


def test_probe_sends_only_discovery_messages():
    received: list[bytes] = []
    port, t = _serve([ACK, OPN, GETEP], received)
    rep = opcua.probe_opcua("127.0.0.1", port, "/srv", timeout=5)
    t.join(5)
    assert rep.errors == []
    assert len(rep.endpoints) == 5
    kinds = [m[:4] for m in received]
    assert kinds == [b"HELF", b"OPNF", b"MSGF", b"CLOF"]
    assert b"opc.tcp://127.0.0.1:%d/srv" % port in received[0]
    assert b"SecurityPolicy#None" in received[1]
    # the service NodeIds: OpenSecureChannel, GetEndpoints, CloseSecureChannel; never
    # CreateSession (461) or ActivateSession (467)
    services = [struct.unpack("<H", m[i + 2:i + 4])[0] for m, i in
                ((received[1], received[1].index(b"\x01\x00\xbe\x01")), (received[2], 24), (received[3], 24))]
    assert services == [446, 428, 452]


def test_observations_and_levels():
    rep = opcua.OpcuaReport("opc.tcp://plc:4840", "opc.tcp://plc:4840",
                            endpoints=opcua.parse_get_endpoints_response(GETEP))
    obs = opcua.observations(rep)
    findings = RULES.evaluate(obs, lang="en")
    got = sorted({(f.observation.category, f.observation.algorithm, f.observation.role, f.level)
                  for f in findings if f.observation.category in ("security-policy", "security-mode",
                                                                   "certificate")})
    assert got == sorted([
        ("security-policy", "None", "supported", "L0"),
        ("security-policy", "Basic256", "supported", "L0"),
        ("security-mode", "mode-Sign", "supported", "L0"),
        ("security-policy", "Basic256Sha256", "supported", "L1"),
        ("security-policy", "Aes256_Sha256_RsaPss", "negotiated", "L1"),
        ("certificate", "RSA-2048", "in-use", "L1"),
    ])
    p = posture(findings)["opc.tcp://plc:4840"]
    assert p["key_exchange"] == "L1" and p["overall"] == "L0"
    assert p["weak_options"] == ["Basic256", "None", "mode-Sign"]
    ids = [a.id for a in build_plan(findings, "en")]
    assert "opcua-weak-endpoints" in ids and "watch-opcua-pq" in ids


def test_server_error_and_closed_connection():
    err = b"ERRF" + struct.pack("<I", 8 + 4 + 4 + 9) + struct.pack("<I", 0x80AC0000) + \
        struct.pack("<i", 9) + b"Bad stuff"
    port, t = _serve([err], [])
    rep = opcua.probe_opcua("127.0.0.1", port, timeout=5)
    t.join(5)
    assert rep.endpoints == [] and "0x80AC0000" in rep.errors[0] and "Bad stuff" in rep.errors[0]
    port, t = _serve([ACK], [])                      # answers Hello, then hangs up
    rep = opcua.probe_opcua("127.0.0.1", port, timeout=5)
    t.join(5)
    assert rep.endpoints == [] and rep.errors


@pytest.mark.parametrize("cut", [30, 200, 3000, len(GETEP) - 1])
def test_truncated_response_is_an_error_not_a_crash(cut):
    with pytest.raises(ValueError):
        opcua.parse_get_endpoints_response(GETEP[:cut])


def test_targets():
    assert parse_target("opc.tcp://plc1:4840/server") == ("opc.tcp", "plc1", 4840)
    assert target_path("opc.tcp://plc1:4840/server") == "/server"
    assert parse_target("opcua://10.0.0.5") == ("opc.tcp", "10.0.0.5", 4840)
    assert parse_target("plc1:4840") == ("opc.tcp", "plc1", 4840)
    assert target_path("plc1:4840") == ""
