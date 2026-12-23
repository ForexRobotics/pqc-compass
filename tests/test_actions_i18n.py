# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Action texts follow --lang, and the ids integrations act on stay put.

FR Security Centre shows `actions[]` and, through kevward, will offer to apply
some of them. It matches on `id` + `variant` (docs/json-schema.md), and reads
`title`, `why`, `steps`, `verify` in the report language or from `i18n`.
"""
import re

from pqc_compass.model import KEX, PROTOCOL, Observation
from pqc_compass.plan import build_plan
from pqc_compass.rules import RuleSet

LANGS = ("en", "ja", "de")
# (id, variant) pairs kevward's remediation is tied to.
REMEDIATION = {("disable-legacy-tls", "postfix"), ("postfix-pq-curves", "generic"),
               ("enable-pq-groups", "nginx")}


def _www_like() -> list:
    """A mail + web host like the one in the console: Postfix and nginx allow
    TLS 1.0 and use classical groups, OpenSSL 3.5 is installed."""
    mf, ng = "file:///etc/postfix/main.cf", "file:///etc/nginx/nginx.conf"
    obs = [
        Observation("local", "os", "os", "ubuntu-26.04", "installed",
                    {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu 26.04 LTS"}),
        Observation("local", "openssl", "library", "OpenSSL-3.5.5", "installed", {}),
        Observation(mf, "postfix", PROTOCOL, "TLS1.0", "configured", {"line": 3}),
        Observation(mf, "postfix", KEX, "x25519", "default", {"inferred_from": "Postfix"}),
        Observation(ng, "nginx", PROTOCOL, "TLS1.0", "configured", {"line": 4}),
        Observation(ng, "nginx", KEX, "x25519", "configured", {"line": 5}),
    ]
    return RuleSet.load().evaluate(obs, lang="ja")


def _plan(lang="ja"):
    return {(a.id, a.variant): a for a in build_plan(_www_like(), lang, all_langs=LANGS)}


def test_remediation_actions_exist_with_stable_ids():
    assert REMEDIATION <= set(_plan())


def test_texts_follow_lang():
    for lang in LANGS:
        plan = _plan(lang)
        for key in REMEDIATION:
            a = plan[key]
            assert a.i18n[lang] == a.texts(), (lang, key)
    ja, en = _plan("ja"), _plan("en")
    for key in REMEDIATION:
        assert ja[key].title != en[key].title and ja[key].steps != en[key].steps
        assert re.search(r"[\u3040-\u30ff\u4e00-\u9fff]", ja[key].title + ja[key].steps)


def test_every_language_is_returned_and_commands_are_not_translated():
    for key, a in _plan().items():
        assert set(a.i18n) == set(LANGS), key
        # commands, settings and paths are in backticks: identical in every language,
        # except a <placeholder> the reader fills in (<your-domain>, <自分のドメイン>)
        spans = {lang: sorted(re.sub(r"<[^>]+>", "<>", c)
                              for c in re.findall(r"`[^`]+`", t["steps"] + "\n".join(t["verify"])))
                 for lang, t in a.i18n.items()}
        assert spans["ja"] == spans["en"] == spans["de"], (key, spans)


def test_codes_stay_english():
    for a in _plan("ja").values():
        assert a.effort in ("low", "medium", "high") and a.risk in ("low", "medium", "high")
        d = a.to_dict()
        assert set(d) >= {"id", "variant", "kind", "title", "why", "steps", "verify",
                          "effort", "risk", "score", "targets", "i18n"}


def test_commands_identical_in_every_language_across_the_catalogue():
    """Every text in rules/actions.yaml: the `code` spans match across ja/en/de."""
    from importlib import resources

    import yaml
    cat = yaml.safe_load(resources.files("pqc_compass.rules").joinpath("actions.yaml").read_text("utf-8"))
    bad = []

    def walk(node, path):
        if isinstance(node, dict) and set(LANGS) <= set(node):
            spans = {lang: sorted(re.sub(r"<[^>]+>", "<>", c) for c in re.findall(r"`[^`]+`", node[lang]))
                     for lang in LANGS}
            if not spans["ja"] == spans["en"] == spans["de"]:
                bad.append((path, spans))
        elif isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}")

    walk(cat.get("actions", {}), "actions")
    assert not bad, bad[:3]
