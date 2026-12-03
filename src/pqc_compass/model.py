# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Common data model: every collector emits Observations, the rules engine turns them into Findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Asset categories
KEX = "key-exchange"
SIGNATURE = "signature"
HOSTKEY = "host-key"
CERTIFICATE = "certificate"
PROTOCOL = "protocol-version"
CIPHER = "cipher"


@dataclass
class Observation:
    """A single piece of crypto observed on a target, before judgement."""

    target: str            # e.g. "tls://example.com:443"
    protocol: str          # "tls", "ssh", "file"
    category: str          # one of the category constants above
    algorithm: str         # canonical name, e.g. "X25519MLKEM768", "ecdsa-sha2-nistp256"
    role: str = "supported"  # "negotiated" (what a modern client gets), "supported", "offered", "in-use"
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    observation: Observation
    level: str             # "L0" .. "L3", or "INFO" for non-public-key items
    family: str            # classic / lattice / hash / code / hybrid-lattice / symmetric / unknown
    score: float           # priority score, higher = fix first
    note: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.update(d.pop("observation"))
        return d


LEVEL_ORDER = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "INFO": 4}


def worst_level(levels: list[str]) -> str | None:
    real = [lv for lv in levels if lv in ("L0", "L1", "L2", "L3")]
    if not real:
        return None
    return min(real, key=lambda lv: LEVEL_ORDER[lv])
