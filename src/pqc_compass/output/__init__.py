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
        if f.observation.category in ("note", "validity", "security-mode"):  # not a cryptographic asset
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
        elif cat == "security-policy":                  # OPC UA SecurityPolicy (a protocol profile)
            comp["name"] = f"OPC UA SecurityPolicy {alg}"
            comp["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": {
                "type": "other", "version": alg}}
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
    "de": {
        "title": "PQC Compass Kryptografie-Inventarbericht",
        "generated": "Erstellt", "summary": "Zusammenfassung", "level": "Stufe", "count": "Anzahl",
        "posture": "Stand je Ziel (aus Sicht eines aktuellen Clients)",
        "target": "Ziel", "kex": "Schlüsselaustausch", "auth": "Authentifizierung", "overall": "Gesamt",
        "weak": "Schwache Optionen", "top": "Zuerst beheben", "alg": "Algorithmus", "cat": "Kategorie",
        "role": "Rolle", "score": "Priorität", "note": "Hinweis", "rec": "Empfehlung",
        "all": "Alle Funde", "errors": "Fehler",
        "legend": "L0: schon klassisch schwach / L1: nur klassisch (durch Quantencomputer angreifbar) / "
                  "L2: PQ, nur Gitter / L3: enthält PQ ohne Gitter",
        "none": "keine",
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


# --- action plan (pqc-compass plan) ------------------------------------------------

_P = {
    "ja": {
        "title": "PQC Compass 対応計画", "generated": "作成日時", "host": "対象ホスト",
        "stand": "現在の状態", "progress": "前回からの変化", "since": "前回",
        "before": "前回", "after": "今回", "resolved": "解消した項目", "new": "新しく見つかった項目",
        "todo": "対応すること", "watch": "継続して見ておくこと", "effort": "手間", "risk": "リスク",
        "fixes": "対象の検出", "where": "対象", "steps": "手順", "check": "確認",
        "after_n": "#{n} のあとに行ってください。", "none": "対応が必要な項目はありません。",
        "target": "対象", "kex": "鍵交換", "auth": "認証", "overall": "総合",
        "lead": "{n} 件の対応（今やること {fix} 件、継続して見ておくこと {watch} 件）。上から順に進めると効果が大きい順になります。",
        "errors": "エラー",
    },
    "en": {
        "title": "PQC Compass action plan", "generated": "Generated", "host": "Host",
        "stand": "Where you stand", "progress": "Progress", "since": "since",
        "before": "Before", "after": "Now", "resolved": "Resolved", "new": "New",
        "todo": "Do these", "watch": "Keep an eye on", "effort": "Effort", "risk": "Risk",
        "fixes": "Addresses", "where": "Where", "steps": "Steps", "check": "Check",
        "after_n": "Do this after #{n}.", "none": "Nothing needs doing.",
        "target": "Target", "kex": "Key exchange", "auth": "Authentication", "overall": "Overall",
        "lead": "{n} actions ({fix} to do, {watch} to keep an eye on), most valuable first.",
        "errors": "Errors",
    },
    "de": {
        "title": "PQC Compass Maßnahmenplan", "generated": "Erstellt", "host": "Host",
        "stand": "Aktueller Stand", "progress": "Fortschritt", "since": "seit",
        "before": "Vorher", "after": "Jetzt", "resolved": "Behoben", "new": "Neu",
        "todo": "Zu erledigen", "watch": "Im Blick behalten", "effort": "Aufwand", "risk": "Risiko",
        "fixes": "Betrifft", "where": "Wo", "steps": "Schritte", "check": "Prüfen",
        "after_n": "Erst nach #{n} erledigen.", "none": "Es ist nichts zu tun.",
        "target": "Ziel", "kex": "Schlüsselaustausch", "auth": "Authentifizierung", "overall": "Gesamt",
        "lead": "{n} Maßnahmen ({fix} zu erledigen, {watch} im Blick zu behalten), die wirksamsten zuerst.",
        "errors": "Fehler",
    },
}


def _paragraphs(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if any(ln.lstrip()[:3].rstrip(". ").isdigit() for ln in lines):
        return "\n".join(lines)          # a numbered list keeps its single line breaks
    return "\n\n".join(lines)


def _fix_counts(action) -> str:
    c = Counter(f.level for f in action.findings if f.level in ("L0", "L1", "L2"))
    return ", ".join(f"{lv}×{c[lv]}" for lv in ("L0", "L1", "L2") if c[lv])


def _host_line(findings) -> str | None:
    os_name = next((f.observation.detail.get("pretty_name") or f.observation.algorithm
                    for f in findings if f.observation.category == "os"), None)
    libs = [f.observation.algorithm.replace("-", " ") for f in findings
            if f.observation.category == "library"]
    parts = ([os_name] if os_name else []) + sorted(libs)
    return " · ".join(parts) if parts else None


def to_plan_markdown(actions, findings, posture_map, prog, errors, lang: str = "ja") -> str:
    t = _P.get(lang, _P["en"])
    fixes = [a for a in actions if a.kind == "fix"]
    watches = [a for a in actions if a.kind == "watch"]
    out = [f"# {t['title']}", "", f"{t['generated']}: {_now()}"]
    host = _host_line(findings)
    if host:
        out[-1] += "  "                  # Markdown line break
        out.append(f"{t['host']}: {host}")
    out += ["", t["lead"].format(n=len(actions), fix=len(fixes), watch=len(watches)), ""]

    rows = [(k, p) for k, p in sorted(posture_map.items()) if p["overall"]]
    if rows:
        out += [f"## {t['stand']}", "", f"| {t['target']} | {t['kex']} | {t['auth']} | {t['overall']} |",
                "| --- | --- | --- | --- |"]
        out += [f"| {_esc(k)} | {p['key_exchange'] or '-'} | {p['authentication'] or '-'} | **{p['overall']}** |"
                for k, p in rows]
        out.append("")

    if prog:
        out += [f"## {t['progress']}" + (f" ({t['since']} {prog['previous_generated']})"
                                         if prog.get("previous_generated") else ""), "",
                "| | L0 | L1 | L2 |", "| --- | --- | --- | --- |",
                f"| {t['before']} | " + " | ".join(str(prog["before"][lv]) for lv in ("L0", "L1", "L2")) + " |",
                f"| {t['after']} | " + " | ".join(str(prog["after"][lv]) for lv in ("L0", "L1", "L2")) + " |", ""]
        for key in ("resolved", "new"):
            if prog[key]:
                out.append(f"**{t[key]}**: " + ", ".join(
                    f"{d['algorithm']} ({d['level']}, {d['target']})" for d in prog[key][:10])
                    + (" …" if len(prog[key]) > 10 else ""))
                out.append("")

    def render(section_title, items, start):
        if not items:
            return []
        lines = [f"## {section_title}", ""]
        for i, a in enumerate(items, start):
            lines += [f"### {i}. {a.title}", ""]
            meta = f"**{t['effort']}**: {a.effort_label} · **{t['risk']}**: {a.risk_label}"
            counts = _fix_counts(a)
            if counts:
                meta += f" · **{t['fixes']}**: {counts}"
            lines += [meta, "", _paragraphs(a.why), ""]
            if a.order_after:
                n = next((j for j, b in enumerate(actions, 1) if b.id == a.order_after), None)
                if n:
                    lines += [f"> {t['after_n'].format(n=n)}", ""]
            lines += [f"**{t['steps']}**", "", _paragraphs(a.steps), ""]
            if a.verify:
                lines += [f"**{t['check']}**", ""] + [f"- {v}" for v in a.verify] + [""]
        return lines

    if not actions:
        out += [t["none"], ""]
    out += render(t["todo"], fixes, 1)
    out += render(t["watch"], watches, len(fixes) + 1)
    if errors:
        out += [f"## {t['errors']}", ""] + [f"- {_esc(e)}" for e in errors] + [""]
    return "\n".join(out).rstrip() + "\n"


def to_plan_json(actions, findings, posture_map, prog, errors, lang: str | None = None) -> str:
    """Plan JSON. It also carries the findings, so it can be used as --previous."""
    return json.dumps({
        "schema_version": JSON_SCHEMA_VERSION,
        "kind": "plan",
        "tool": {"name": "pqc-compass", "version": __version__},
        "generated": _now(),
        "lang": lang,
        "summary": dict(Counter(f.level for f in findings)),
        "posture": posture_map,
        "actions": [a.to_dict() for a in actions],
        "progress": prog,
        "findings": [f.to_dict() for f in findings],
        "errors": errors,
    }, ensure_ascii=False, indent=2)
