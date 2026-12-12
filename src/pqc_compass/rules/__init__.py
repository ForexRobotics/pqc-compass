# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""YAML-driven classification of observed algorithms into L0-L3."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

from ..model import Finding, Observation, worst_level

CONTEXT_WEIGHTS = {
    "exposure": {"internet": 1.2, "internal": 1.0},
    "data_lifetime": {"long": 1.3, "short": 1.0},
    "replaceability": {"hard": 1.3, "normal": 1.0},
}


@dataclass
class Rule:
    pattern: re.Pattern
    level: str
    family: str
    category: str | None = None
    note: dict = field(default_factory=dict)
    recommendation: dict = field(default_factory=dict)
    protocol: str | None = None
    role: str | None = None
    min_weight: float | None = None     # keeps a finding from being weighted down by its role


class RuleSet:
    def __init__(self, data: dict):
        self.version = data.get("version", 1)
        sc = data.get("scoring", {})
        self.base = sc.get("base", {"L0": 100, "L1": 70, "L2": 30, "L3": 5, "INFO": 0})
        self.role_weight = sc.get("role_weight", {})
        self.supported_l0_weight = sc.get("supported_L0_weight", 0.8)
        self.category_weight = sc.get("category_weight", {})
        self.rules = [
            Rule(re.compile(r["match"], re.IGNORECASE), r["level"], r.get("family", "unknown"),
                 r.get("category"), r.get("note") or {}, r.get("recommendation") or {},
                 r.get("protocol"), r.get("role"), r.get("min_weight"))
            for r in data.get("rules", [])
        ]

    @classmethod
    def load(cls, path: str | Path | None = None) -> RuleSet:
        if path:
            text = Path(path).read_text(encoding="utf-8")
        else:
            text = resources.files(__package__).joinpath("default.yaml").read_text(encoding="utf-8")
        return cls(yaml.safe_load(text))

    def match(self, obs: Observation) -> Rule | None:
        for r in self.rules:
            if r.category and r.category != obs.category:
                continue
            if r.protocol and r.protocol != obs.protocol:
                continue
            if r.role and r.role != obs.role:
                continue
            if r.pattern.fullmatch(obs.algorithm):
                return r
        return None

    def evaluate(self, observations: list[Observation], *, lang: str = "ja",
                 context: dict[str, str] | None = None) -> list[Finding]:
        ctx_mult = 1.0
        for key, value in (context or {}).items():
            ctx_mult *= CONTEXT_WEIGHTS.get(key, {}).get(value, 1.0)
        out: list[Finding] = []
        seen: set[tuple[str, str, str, str]] = set()
        for o in observations:
            key = (o.target, o.category, o.algorithm, o.role)
            if key in seen:  # e.g. the same directive in two server blocks of one file
                continue
            seen.add(key)
            r = self.match(o)
            if r is None:
                note = _UNKNOWN.get(lang, _UNKNOWN["en"])
                out.append(Finding(o, "INFO", "unknown", 0.0, note))
                continue
            weight = self.role_weight.get(o.role, 1.0)
            if r.level == "L0" and o.role in ("supported", "offered"):
                weight = max(weight, self.supported_l0_weight)
            if r.min_weight is not None:
                weight = max(weight, r.min_weight)
            cat_w = self.category_weight.get(o.category, 1.0)
            if r.level == "L0":
                cat_w = 1.0  # classically weak is urgent whatever the category
            score = round(self.base.get(r.level, 0) * weight * cat_w * ctx_mult, 1)
            out.append(Finding(o, r.level, r.family, score,
                               r.note.get(lang, r.note.get("en", "")),
                               r.recommendation.get(lang, r.recommendation.get("en", ""))))
        out.sort(key=lambda f: (-f.score, f.observation.target, f.observation.algorithm))
        return out


_UNKNOWN = {"ja": "未知の方式（ルール未定義）", "en": "unknown algorithm (no rule)",
            "de": "unbekannter Algorithmus (keine Regel)"}

# Roles that are recorded but not offered to anyone on the network.
_NOT_EXPOSED = ("overridden", "unused", "local-only")


def posture(findings: list[Finding]) -> dict[str, dict]:
    """Per-target summary: the level a modern client actually gets."""
    by_target: dict[str, list[Finding]] = {}
    for f in findings:
        by_target.setdefault(f.observation.target, []).append(f)
    summary = {}
    for target, fs in by_target.items():
        # OPC UA: the SecurityPolicy of the endpoint a client picks plays the key exchange's part
        kex = [f.level for f in fs if f.observation.category in ("key-exchange", "security-policy")
               and f.observation.role == "negotiated"]
        for fallback in ("configured", "default"):
            # config files: the first configured group is what clients get; with
            # none configured, the library default decides
            if kex:
                break
            conf = [f for f in fs if f.observation.category == "key-exchange"
                    and f.observation.role == fallback]
            if conf:
                first = min(conf, key=lambda f: f.observation.detail.get("line", 0))
                kex = [first.level]
        libs = [f.level for f in fs if f.observation.category == "library"]
        auth = [f.level for f in fs if f.observation.category in ("certificate", "host-key")
                and f.observation.role in ("in-use", "negotiated")]
        if not auth:  # SSH: host keys are only "supported"; take the best one offered
            hk = [f.level for f in fs if f.observation.category == "host-key"]
            auth = [max(hk)] if hk else []
        weak = [f for f in fs if f.level == "L0" and f.observation.role not in _NOT_EXPOSED]
        summary[target] = {
            "key_exchange": worst_level(kex),
            "authentication": worst_level(auth),
            "overall": worst_level(kex + auth + libs + [f.level for f in weak]),
            "weak_options": sorted({f.observation.algorithm for f in weak}),
        }
    return summary
