# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import json
from pathlib import Path

from pqc_compass.model import Observation
from pqc_compass.plan import build_plan
from pqc_compass.plugins import openvpn, strongswan, wireguard
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()
SECRET_PRIV = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
SECRET_PSK = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_wireguard_peers_and_no_secret_leaks(tmp_path):
    conf = _write(tmp_path, "/etc/wireguard/wg0.conf", f"""[Interface]
PrivateKey = {SECRET_PRIV}
ListenPort = 51820

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = {SECRET_PSK}
AllowedIPs = 10.0.0.2/32

[Peer]
PublicKey = TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=
AllowedIPs = 10.0.0.3/32
""")
    obs = wireguard.parse([conf]).observations
    assert [(o.algorithm, o.detail["line"]) for o in obs] == [("x25519+psk", 5), ("x25519", 10)]
    dumped = json.dumps([o.__dict__ for o in obs])
    assert SECRET_PRIV not in dumped and SECRET_PSK not in dumped        # hard rule 3
    levels = [RULES.match(o).level for o in obs]
    assert levels == ["L3", "L1"]


def test_strongswan_proposals(tmp_path):
    conf = _write(tmp_path, "/etc/swanctl/conf.d/site.conf", f"""connections {{
  hq {{
    proposals = aes256-sha256-x25519-ke1_mlkem768, aes256-sha256-modp1024
    children {{
      net {{
        esp_proposals = aes256gcm16-ecp256
      }}
    }}
  }}
  pq {{
    proposals = aes256-sha384-ecp384-ke1_mlkem1024-ke2_mlkem768
    ppk_required = yes
  }}
}}
secrets {{
  ike-hq {{
    secret = "{SECRET_PSK}"
  }}
}}
""")
    obs = strongswan.parse([conf]).observations
    got = [(o.detail["connection"], o.algorithm) for o in obs]
    assert got == [("hq", "x25519+mlkem768"), ("hq", "modp1024"), ("hq", "secp256r1"),
                   ("pq", "secp384r1+mlkem1024+mlkem768+ppk")]
    assert SECRET_PSK not in json.dumps([o.__dict__ for o in obs])
    assert [RULES.match(o).level for o in obs] == ["L2", "L0", "L1", "L3"]


def test_strongswan_ipsec_conf(tmp_path):
    conf = _write(tmp_path, "/etc/ipsec.conf",
                  "conn office\n  ike=aes256-sha256-modp2048!\n  esp=aes128-sha1\n")
    obs = strongswan.parse([conf]).observations
    assert [(o.detail["connection"], o.algorithm) for o in obs] == [("office", "modp2048")]


def test_openvpn(tmp_path):
    conf = _write(tmp_path, "/etc/openvpn/server/server.conf",
                  "tls-version-min 1.0\ntls-groups X25519:secp384r1\n")
    obs = openvpn.parse([conf]).observations
    assert sorted((o.category, o.algorithm) for o in obs) == [
        ("key-exchange", "secp384r1"), ("key-exchange", "x25519"), ("protocol-version", "TLS1.0")]


def obs(target, protocol, algorithm, category="key-exchange"):
    return Observation(target, protocol, category, algorithm, "configured", {"line": 3})


def host(openssl):
    return [Observation("host://localhost", "host", "os", "ubuntu-26.04", "installed",
                        {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu 26.04"}),
            Observation("host://localhost", "host", "library", f"OpenSSL-{openssl}", "installed")]


def ids(o, lang="en"):
    return {a.id: a for a in build_plan(RULES.evaluate(o, lang=lang), lang)}


def test_plan_vpn_actions():
    o = host("3.5.5") + [
        obs("file:///etc/wireguard/wg0.conf", "wireguard", "x25519"),
        obs("file:///etc/wireguard/wg0.conf", "wireguard", "x25519+psk"),
        obs("file:///etc/swanctl/swanctl.conf", "strongswan", "modp1024"),
        obs("file:///etc/swanctl/swanctl.conf", "strongswan", "x25519+mlkem768"),
        obs("file:///etc/openvpn/server/server.conf", "openvpn", "x25519"),
        obs("file:///etc/openvpn/server/server.conf", "openvpn", "TLS1.0", "protocol-version")]
    acts = ids(o)
    assert len(acts["wireguard-add-psk"].findings) == 1
    assert [f.observation.algorithm for f in acts["strongswan-pq-ke"].findings] == ["modp1024"]
    assert "tls-groups X25519MLKEM768" in acts["enable-pq-groups"].steps
    assert "tls-version-min 1.2" in acts["disable-legacy-tls"].steps
    de = ids(o, "de")
    assert de["wireguard-add-psk"].title == "WireGuard-Peers einen PresharedKey geben"


def test_plan_nothing_for_pq_vpn():
    o = host("3.5.5") + [obs("file:///etc/wireguard/wg0.conf", "wireguard", "x25519+psk"),
                         obs("file:///etc/swanctl/swanctl.conf", "strongswan", "x25519+mlkem768")]
    acts = ids(o)
    assert "wireguard-add-psk" not in acts and "strongswan-pq-ke" not in acts
