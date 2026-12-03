# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Output writers: JSON, CycloneDX 1.6 CBOM, Markdown report (ja/en)."""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone

from .. import __version__
from ..model import CERTIFICATE, KEX, PROTOCOL, Finding

LEVELS = ["L0", "L1", "L2", "L3", "INFO"]

# Bump only on a breaking change to the JSON output (see docs/json-schema.md).
JSON_SCHEMA_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --- JSON ---------------------------------------------------------------------

def to_json(findings: list[Finding], posture: dict, errors: list[str]) -> str:
    return json.dumps({
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": {"name": "pqc-compass", "version": __version__},
        "generated": _now(),
        "summary": dict(Counter(f.level for f in findings)),
        "posture": posture,
        "findings": [f.to_dict() for f in findings],
        "errors": errors,
    }, ensure_ascii=False, indent=2)


# --- CycloneDX CBOM -------------------------------------------------------------

_NIST_LEVEL = {
    "MLKEM512": 1, "ML-KEM-512": 1, "MLKEM768": 3, "ML-KEM-768": 3, "MLKEM1024": 5, "ML-KEM-1024": 5,
    "X25519MLKEM768": 3, "SecP256r1MLKEM768": 3, "SecP384r1MLKEM1024": 5, "mlkem768x25519-sha256": 3,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
}


def _primitive(f: Finding) -> str:
    cat, fam = f.observation.category, f.family
    if cat == KEX:
        return "kem" if "lattice" in fam or fam in ("code", "hybrid-code") else "key-agree"
    if cat in ("signature", "host-key", CERTIFICATE):
        return "signature"
    if cat == "cipher":
        return "ae" if "gcm" in f.observation.algorithm.lower() or "poly1305" in f.observation.algorithm else "block-cipher"
    return "other"


def _quantum_level(f: Finding) -> int:
    alg = f.observation.algorithm
    if alg in _NIST_LEVEL:
        return _NIST_LEVEL[alg]
    if alg.startswith("SLH-DSA"):
        return {"128": 1, "192": 3, "256": 5}.get(alg.split("-")[-1][:3], 1)
    return 0 if f.family == "classic" else 1 if f.level in ("L2", "L3") else 0


def to_cbom(findings: list[Finding]) -> str:
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        if f.observation.category in ("note",):
            continue
        groups.setdefault((f.observation.category, f.observation.algorithm), []).append(f)

    components = []
    for (cat, alg), fs in sorted(groups.items()):
        top = max(fs, key=lambda x: x.score)
        ref = f"crypto/{cat}/{alg}"
        comp: dict = {"type": "cryptographic-asset", "bom-ref": ref, "name": alg}
        if cat == PROTOCOL:
            proto, _, ver = alg.partition("TLS")
            comp["cryptoProperties"] = {"assetType": "protocol",
                                        "protocolProperties": {"type": "tls", "version": ver or alg}}
        elif cat == CERTIFICATE:
            d = top.observation.detail
            comp["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": {
                "subjectName": d.get("subject", ""), "issuerName": d.get("issuer", ""),
                "notValidAfter": d.get("not_after", ""), "certificateFormat": "X.509"}}
        elif cat == "library":
            comp["type"] = "library"
            name, _, ver = alg.partition("-")
            comp["name"], comp["version"] = name, ver
        else:
            comp["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": {
                "primitive": _primitive(top),
                "nistQuantumSecurityLevel": _quantum_level(top)}}
        comp["evidence"] = {"occurrences": [
            {"location": f.observation.target,
             "additionalContext": f.observation.role}
            for f in fs]}
        comp["properties"] = [
            {"name": "pqc-compass:level", "value": top.level},
            {"name": "pqc-compass:family", "value": top.family},
            {"name": "pqc-compass:score", "value": str(top.score)},
            {"name": "pqc-compass:category", "value": cat},
        ]
        components.append(comp)

    return json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _now(),
            "tools": {"components": [{"type": "application", "name": "pqc-compass",
                                      "version": __version__}]},
        },
        "components": components,
    }, ensure_ascii=False, indent=2)


# --- Markdown report -------------------------------------------------------------

_T = {
    "ja": {
        "title": "PQC Compass 暗号棚卸しレポート",
        "generated": "作成日時", "summary": "サマリー", "level": "レベル", "count": "件数",
        "posture": "対象ごとの状態（最新クライアントで接続した場合）",
        "target": "対象", "kex": "鍵交換", "auth": "認証", "overall": "総合", "weak": "弱い設定",
        "top": "優先して対応すべき項目", "alg": "方式", "cat": "分類", "role": "状態",
        "score": "優先度", "note": "説明", "rec": "推奨", "all": "全検出結果", "errors": "エラー",
        "legend": "L0：古典暗号としても弱い／L1：古典暗号のみ（量子に弱い）／"
                  "L2：PQ対応だがPQ側は格子のみ／L3：格子以外のPQを含む",
        "none": "なし",
    },
    "en": {
        "title": "PQC Compass crypto inventory report",
        "generated": "Generated", "summary": "Summary", "level": "Level", "count": "Count",
        "posture": "Posture per target (as seen by a modern client)",
        "target": "Target", "kex": "Key exchange", "auth": "Authentication", "overall": "Overall",
        "weak": "Weak options", "top": "Fix first", "alg": "Algorithm", "cat": "Category",
        "role": "Role", "score": "Score", "note": "Note", "rec": "Recommendation",
        "all": "All findings", "errors": "Errors",
        "legend": "L0: weak even classically / L1: classical only (quantum-vulnerable) / "
                  "L2: PQ, lattice-only / L3: includes non-lattice PQ",
        "none": "none",
    },
}


def _esc(s: str) -> str:
    return str(s).replace("|", "\\|")


def to_markdown(findings: list[Finding], posture: dict, errors: list[str], lang: str = "ja") -> str:
    t = _T.get(lang, _T["en"])
    c = Counter(f.level for f in findings)
    out = [f"# {t['title']}", "", f"{t['generated']}: {_now()}", "", f"> {t['legend']}", "",
           f"## {t['summary']}", "", f"| {t['level']} | {t['count']} |", "| --- | --- |"]
    out += [f"| {lv} | {c.get(lv, 0)} |" for lv in LEVELS]
    out += ["", f"## {t['posture']}", "",
            f"| {t['target']} | {t['kex']} | {t['auth']} | {t['overall']} | {t['weak']} |",
            "| --- | --- | --- | --- | --- |"]
    for target, p in sorted(posture.items(), key=lambda kv: (kv[1]["overall"] or "Z", kv[0])):
        out.append(f"| {_esc(target)} | {p['key_exchange'] or '-'} | {p['authentication'] or '-'} | "
                   f"**{p['overall'] or '-'}** | {_esc(', '.join(p['weak_options'])) or '-'} |")
    top = [f for f in findings if f.score > 0][:10]
    out += ["", f"## {t['top']}", ""]
    if top:
        out += [f"| # | {t['score']} | {t['level']} | {t['target']} | {t['alg']} | {t['rec']} |",
                "| --- | --- | --- | --- | --- | --- |"]
        for i, f in enumerate(top, 1):
            o = f.observation
            out.append(f"| {i} | {f.score} | {f.level} | {_esc(o.target)} | {_esc(o.algorithm)} "
                       f"({o.category}, {o.role}) | {_esc(f.recommendation or f.note)} |")
    else:
        out.append(t["none"])
    out += ["", f"## {t['all']}", "",
            f"| {t['level']} | {t['score']} | {t['target']} | {t['cat']} | {t['alg']} | {t['role']} | {t['note']} |",
            "| --- | --- | --- | --- | --- | --- | --- |"]
    for f in findings:
        o = f.observation
        out.append(f"| {f.level} | {f.score} | {_esc(o.target)} | {o.category} | {_esc(o.algorithm)} | "
                   f"{o.role} | {_esc(f.note)} |")
    if errors:
        out += ["", f"## {t['errors']}", ""] + [f"- {_esc(e)}" for e in errors]
    return "\n".join(out) + "\n"
