# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
from pathlib import Path

from pqc_compass.cli import parse_target
from pqc_compass.model import Observation
from pqc_compass.plan import build_plan
from pqc_compass.plugins import mosquitto
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _seen(obs):
    return [(o.target.rsplit("#", 1)[1], o.algorithm, o.role) for o in obs]


def test_listeners(tmp_path):
    main = _write(tmp_path, "/etc/mosquitto/mosquitto.conf",
                  "persistence true\ninclude_dir /etc/mosquitto/conf.d\n")
    conf = _write(tmp_path, "/etc/mosquitto/conf.d/site.conf", """listener 1883
listener 8883
certfile /etc/mosquitto/certs/server.crt
keyfile /etc/mosquitto/certs/server.key
listener 8884 127.0.0.1
certfile /etc/mosquitto/certs/server.crt
tls_version tlsv1.3
listener 8885
psk_hint factory
tls_version tlsv1.1
""")
    assert _seen(mosquitto.parse([main, conf]).observations) == [
        ("listener-1883", "plaintext", "configured"),
        ("listener-8883", "TLS1.2", "default"), ("listener-8883", "TLS1.3", "default"),
        ("listener-8884", "TLS1.3", "local-only"),
        ("listener-8885", "TLS1.1", "configured"), ("listener-8885", "TLS1.2", "configured"),
        ("listener-8885", "TLS1.3", "configured")]


def test_no_listener_is_local_only(tmp_path):
    main = _write(tmp_path, "/etc/mosquitto/mosquitto.conf", "persistence true\n")
    assert _seen(mosquitto.parse([main]).observations) == [("listener-1883", "plaintext", "local-only")]


def test_mqtts_scheme():
    assert parse_target("mqtts://broker") == ("mqtts", "broker", 8883)
    assert parse_target("broker:8883") == ("mqtts", "broker", 8883)


def test_plan_for_mosquitto():
    t = "file:///etc/mosquitto/conf.d/site.conf#listener-"
    o = [Observation(t + "1883", "mosquitto", "protocol-version", "plaintext", "configured", {"line": 1}),
         Observation(t + "8885", "mosquitto", "protocol-version", "TLS1.1", "configured", {"line": 9})]
    acts = {a.id: a for a in build_plan(RULES.evaluate(o, lang="en"), "en")}
    assert "listener 8883" in acts["enable-tls"].steps
    assert "tls_version tlsv1.2" in acts["disable-legacy-tls"].steps
