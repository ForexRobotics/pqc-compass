# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
import json
from importlib import resources
from pathlib import Path

import yaml

from pqc_compass.cli import main
from pqc_compass.model import Observation
from pqc_compass.plan import build_plan, progress
from pqc_compass.rules import RuleSet

RULES = RuleSet.load()


def obs(target, protocol, category, algorithm, role, **detail):
    return Observation(target, protocol, category, algorithm, role, detail)


def host(os_id, version, openssl, openssh="9.6", pretty=None):
    return [obs("host://localhost", "host", "os", f"{os_id}-{version}", "installed",
                id=os_id, version_id=version, pretty_name=pretty or f"{os_id} {version}"),
            obs("host://localhost", "host", "library", f"OpenSSL-{openssl}", "installed"),
            obs("host://localhost", "host", "library", f"OpenSSH-{openssh}", "installed")]


def plan(observations, lang="en"):
    return build_plan(RULES.evaluate(observations, lang=lang), lang)


FIELD_TEST = host("ubuntu", "24.04", "3.0.13", pretty="Ubuntu 24.04.5 LTS") + [
    obs("file:///etc/nginx/nginx.conf", "nginx", "protocol-version", "TLS1.0", "overridden", line=33),
    obs("file:///etc/nginx/sites-enabled/site", "nginx", "key-exchange", "x25519", "default"),
    obs("tls://example.org:443", "tls", "key-exchange", "x25519", "negotiated"),
    obs("tls://example.org:443", "tls", "key-exchange", "ffdhe2048", "supported"),
    obs("tls://example.org:443", "tls", "certificate", "ECDSA-secp256r1", "in-use"),
    obs("file:///etc/ssh/sshd_config", "sshd", "key-exchange",
        "sntrup761x25519-sha512@openssh.com", "default"),
]


def test_field_test_plan_order_and_upgrade_target():
    actions = plan(FIELD_TEST)
    ids = [a.id for a in actions]
    # what can be done now first; the step that must wait for the upgrade after it
    assert ids[:3] == ["os-upgrade-for-pq", "disable-legacy-tls", "restrict-tls-groups"]
    assert ids[-2:] == ["watch-pq-certificates", "watch-lattice-only"]
    up = actions[0]
    assert "Ubuntu 26.04" in up.title and "do-release-upgrade" in up.steps
    assert "3.5.5" in up.why and "10.2" in up.why
    assert "example.org" in " ".join(up.verify)


def test_groups_are_pinned_only_with_mlkem_when_an_upgrade_is_planned():
    restrict = next(a for a in plan(FIELD_TEST) if a.id == "restrict-tls-groups")
    assert restrict.order_after == "os-upgrade-for-pq"
    assert "X25519MLKEM768:X25519" in restrict.steps
    assert "/etc/nginx/nginx.conf" in restrict.steps


def test_overridden_legacy_tls_explains_why_it_still_matters():
    legacy = next(a for a in plan(FIELD_TEST) if a.id == "disable-legacy-tls")
    assert "inherit" in legacy.why and "line 33" in legacy.steps


def test_openssl_35_with_classical_groups_configured():
    actions = plan(host("ubuntu", "26.04", "3.5.5", "10.2") + [
        obs("file:///etc/nginx/sites-enabled/a", "nginx", "key-exchange", "x25519", "configured", line=7)])
    assert [a.id for a in actions][0] == "enable-pq-groups"
    assert "ssl_ecdh_curve X25519MLKEM768" in actions[0].steps


def test_remote_only_plan_is_generic():
    actions = plan([obs("tls://example.org:443", "tls", "key-exchange", "x25519", "negotiated")])
    assert [a.id for a in actions] == ["remote-tls-pq"]
    assert "pqc-compass local" in actions[0].steps


def test_debian_12_and_unknown_alpine():
    deb = plan(host("debian", "12", "3.0.17") + [
        obs("tls://h:443", "tls", "key-exchange", "x25519", "negotiated")])[0]
    assert "Debian 13" in deb.title and "Debian 13 release notes" in deb.steps
    assert "Debian Debian" not in deb.steps + deb.title
    a321 = plan(host("alpine", "3.21.3", "3.3.3") + [
        obs("tls://h:443", "tls", "key-exchange", "x25519", "negotiated")])[0]
    assert "Alpine 3.22" in a321.title and "`v3.22`" in a321.steps
    unknown = plan(host("rocky", "9.4", "3.2.2") + [
        obs("tls://h:443", "tls", "key-exchange", "x25519", "negotiated")])[0]
    assert unknown.id == "os-upgrade-for-pq" and "OpenSSL 3.5" in unknown.title


def test_weak_ssh_lines():
    a = plan(host("ubuntu", "24.04", "3.0.13") + [
        obs("ssh://h:22", "ssh", "key-exchange", "diffie-hellman-group1-sha1", "supported"),
        obs("ssh://h:22", "ssh", "host-key", "ssh-rsa", "supported")])
    weak = next(x for x in a if x.id == "disable-weak-ssh")
    assert "`KexAlgorithms -diffie-hellman-group1-sha1`" in weak.steps
    assert "`HostKeyAlgorithms -ssh-rsa`" in weak.steps


def test_every_action_text_is_complete_and_filled():
    data = yaml.safe_load(resources.files("pqc_compass.rules").joinpath("actions.yaml").read_text("utf-8"))

    def texts(node, path=""):
        if isinstance(node, dict) and set(node) == {"ja", "en"}:
            yield path, node
        elif isinstance(node, dict):
            for k, v in node.items():
                yield from texts(v, f"{path}.{k}")

    for path, text in texts(data["actions"]):
        assert all(isinstance(v, str) and v.strip() for v in text.values()), path
    for lang in ("ja", "en"):
        for a in plan(FIELD_TEST, lang) + plan(host("ubuntu", "26.04", "3.5.5", "10.2") + [
                obs("file:///etc/nginx/x", "nginx", "key-exchange", "x25519", "configured")], lang):
            for text in (a.title, a.why, a.steps, *a.verify):
                assert "{" not in text, (lang, a.id, text)


def test_progress_counts_and_resolved():
    before = RULES.evaluate(FIELD_TEST)
    old = {"generated": "2026-12-01T00:00:00+00:00", "findings": [f.to_dict() for f in before]}
    after = RULES.evaluate([o for o in FIELD_TEST if o.algorithm != "TLS1.0"])
    p = progress(old, after)
    assert p["before"]["L0"] == 1 and p["after"]["L0"] == 0
    assert [d["algorithm"] for d in p["resolved"]] == ["TLS1.0"]


def test_cli_plan_from_report(tmp_path: Path):
    report = tmp_path / "r.json"
    report.write_text(json.dumps({"findings": [f.to_dict() for f in RULES.evaluate(FIELD_TEST)]}))
    out = tmp_path / "plan.json"
    assert main(["plan", "--from", str(report), "-f", "json", "-o", str(out), "-q", "--lang", "en"]) == 0
    data = json.loads(out.read_text())
    assert data["kind"] == "plan" and data["actions"][0]["id"] == "os-upgrade-for-pq"
    assert data["findings"]  # a plan JSON can be the next --previous
    md = tmp_path / "plan.md"
    assert main(["plan", "--from", str(report), "-o", str(md), "-q", "--lang", "ja",
                 "--previous", str(out)]) == 0
    assert "対応計画" in md.read_text()
