# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Turn findings into an ordered action plan (`pqc-compass plan`).

This module decides WHICH action applies to WHICH findings. What the plan says
(titles, reasons, steps, effort, risk) lives in rules/actions.yaml, and the
levels it reacts to come from rules/default.yaml.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

from .model import LEVEL_ORDER, Finding

# Local services whose key exchange follows the system OpenSSL's choices (so an
# OpenSSL 3.5 upgrade is the fix), plus Postfix which the OS upgrade also covers.
TLS_SERVERS = {"nginx", "apache", "haproxy", "postfix", "dovecot", "mariadb", "redis", "valkey", "openvpn",
               "mosquitto"}
# Network schemes whose servers choose their own groups (handled by their own actions)
_OWN_GROUPS = {"postgres", "postgresql", "mysql", "mariadb"}
ACTIVE = {"negotiated", "in-use", "configured", "default"}
EFFORT_WEIGHT = {"low": 1.3, "medium": 1.0, "high": 0.8}
# network scheme -> the local service that answers on it
_SCHEME_OWNER = {"smtp": "postfix", "submission": "postfix", "smtps": "postfix",
                 "imap": "dovecot", "imaps": "dovecot", "pop3": "dovecot", "pop3s": "dovecot",
                 "postgres": "postgresql", "postgresql": "postgresql", "mysql": "mysql",
                 "mariadb": "mariadb", "rediss": "redis", "mqtts": "mosquitto"}
_SERVICE_NAMES = {"nginx": "nginx", "apache": "Apache", "openssl": "openssl.cnf",
                  "postfix": "Postfix", "dovecot": "Dovecot", "mosquitto": "Mosquitto"}


class _Keep(dict):
    """format_map helper: leave unknown {placeholders} untouched."""

    def __missing__(self, key):
        return "{" + key + "}"


def _fill(text: str, values: dict) -> str:
    return text.format_map(_Keep(values)).strip()


def _version(v: str | None) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


@dataclass
class Action:
    id: str
    kind: str                 # "fix" or "watch"
    title: str
    why: str
    steps: str
    verify: list[str]
    effort: str
    risk: str
    effort_label: str
    risk_label: str
    findings: list[Finding] = field(default_factory=list)
    score: float = 0.0
    order_after: str | None = None   # id of an action that must come first
    variant: str = "generic"         # which service the steps are written for
    i18n: dict[str, dict] = field(default_factory=dict)

    def key(self) -> tuple:
        """What identifies this action across languages."""
        return (self.id, self.variant, tuple(sorted({f.observation.target for f in self.findings})))

    def texts(self) -> dict:
        return {"title": self.title, "why": self.why, "steps": self.steps, "verify": self.verify}

    def to_dict(self) -> dict:
        d = {
            "id": self.id, "variant": self.variant, "kind": self.kind,
            "title": self.title, "why": self.why,
            "steps": self.steps, "verify": self.verify, "effort": self.effort, "risk": self.risk,
            "score": self.score, "after": self.order_after,
            "targets": sorted({f.observation.target for f in self.findings}),
            "findings": [{"target": f.observation.target, "category": f.observation.category,
                          "algorithm": f.observation.algorithm, "role": f.observation.role,
                          "level": f.level} for f in self.findings],
        }
        if self.i18n:
            d["i18n"] = self.i18n
        return d


class Catalogue:
    def __init__(self, data: dict, lang: str):
        self.data, self.lang = data, lang
        self.actions = data["actions"]

    @classmethod
    def load(cls, lang: str, path: str | None = None) -> Catalogue:
        text = (Path(path).read_text(encoding="utf-8") if path else
                resources.files("pqc_compass.rules").joinpath("actions.yaml").read_text(encoding="utf-8"))
        return cls(yaml.safe_load(text), lang)

    def t(self, node) -> str:
        if isinstance(node, dict):
            return node.get(self.lang) or node.get("en", "")
        return node or ""

    def label(self, effort: str) -> str:
        return self.t(self.data.get("effort_labels", {}).get(effort, {})) or effort


# --- facts about the scanned host ---------------------------------------------------

@dataclass
class Host:
    os_id: str | None = None
    os_version: str | None = None
    os_pretty: str | None = None
    openssl: str | None = None
    openssh: str | None = None

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> Host:
        h = cls()
        for f in findings:
            o = f.observation
            if o.category == "os":
                h.os_id = o.detail.get("id") or o.algorithm.split("-", 1)[0]
                h.os_version = o.detail.get("version_id") or (o.algorithm.split("-", 1) + [""])[1]
                h.os_pretty = o.detail.get("pretty_name") or o.algorithm
            elif o.category == "library" and o.algorithm.startswith("OpenSSL-"):
                h.openssl = o.algorithm.split("-", 1)[1]
            elif o.category == "library" and o.algorithm.startswith("OpenSSH-"):
                h.openssh = o.algorithm.split("-", 1)[1]
        return h


# --- presentation helpers --------------------------------------------------------------

# Words the code itself puts into action texts, by report language.
_WORDS = {
    "ja": {"line": "（{n}行目）", "sep": "、", "your_domain": "<自分のドメイン>",
           "this_os": "このサーバーのOS", "a_release": "OpenSSL 3.5 以上を含むリリース",
           "hops": ("一度に上げられるのは次のリリースまでなので、{path} の順に {n} 回上げます。"
                    "1回ごとに再起動してサービスを確認し、次に進みます。"),
           "arrow": " → "},
    "en": {"line": " (line {n})", "sep": ", ", "your_domain": "<your-domain>",
           "this_os": "this host's OS", "a_release": "a release with OpenSSL 3.5+",
           "hops": (" Each upgrade only goes to the next release, so this takes {n} upgrades: {path}."
                    " Reboot and check your services after each one before going on."),
           "arrow": " → "},
    "de": {"line": " (Zeile {n})", "sep": ", ", "your_domain": "<ihre-domain>",
           "this_os": "das Betriebssystem dieses Hosts", "a_release": "eine Version mit OpenSSL 3.5+",
           "hops": (" Jedes Upgrade führt nur zur nächsten Version, es sind also {n} Upgrades: {path}."
                    " Nach jedem neu starten und die Dienste prüfen, bevor es weitergeht."),
           "arrow": " → "},
}


def _w(lang: str, key: str) -> str:
    return _WORDS.get(lang, _WORDS["en"])[key]


def _where(findings: list[Finding], lang: str) -> str:
    by_target: dict[str, set[int]] = {}
    for f in findings:
        lines = by_target.setdefault(f.observation.target, set())
        if isinstance(f.observation.detail.get("line"), int):
            lines.add(f.observation.detail["line"])
    parts = []
    for target, lines in sorted(by_target.items()):
        name = target[len("file://"):] if target.startswith("file://") else target
        text = f"`{name}`"
        if lines:
            nums = ", ".join(str(n) for n in sorted(lines))
            text += _w(lang, "line").format(n=nums)
        parts.append(text)
    return _w(lang, "sep").join(parts)


def _algs(findings: list[Finding]) -> str:
    return ", ".join(sorted({f.observation.algorithm for f in findings}))


def _scan_targets(findings: list[Finding], lang: str) -> str:
    nets = sorted({f.observation.target for f in findings
                   if "://" in f.observation.target
                   and not f.observation.target.startswith(("file://", "host://"))})
    if not nets:
        return _w(lang, "your_domain")
    return " ".join(t.replace("tls://", "").replace(":443", "") if t.startswith("tls://") else t
                    for t in nets)


# --- the planner ---------------------------------------------------------------------

class Planner:
    def __init__(self, findings: list[Finding], catalogue: Catalogue):
        self.findings = findings
        self.cat = catalogue
        self.lang = catalogue.lang
        self.host = Host.from_findings(findings)
        self.scan_targets = _scan_targets(findings, self.lang)

    # building blocks ------------------------------------------------------------
    def _make(self, action_id: str, variant: str, fs: list[Finding], values: dict,
              why_key: str = "why") -> Action:
        spec = self.cat.actions[action_id]
        variants = spec.get("variants", {})
        body = variants.get(variant) or variants.get("generic") or {}
        used = variant if variants.get(variant) else "generic"
        values = {"where": _where(fs, self.lang), "algs": _algs(fs),
                  "scan_targets": self.scan_targets, "prefix": "", **values}
        verify_text = _fill(self.cat.t(spec.get("verify", {})), values)
        score = max((f.score for f in fs), default=0.0) + 0.1 * sum(f.score for f in fs)
        kind = "watch" if action_id.startswith("watch-") else "fix"
        effort, risk = spec.get("effort", "medium"), spec.get("risk", "medium")
        return Action(
            id=action_id, kind=kind,
            title=_fill(self.cat.t(spec.get("title", {})), values),
            why=_fill(self.cat.t(spec.get(why_key) or spec.get("why", {})), values),
            steps=_fill(self.cat.t(body), values),
            verify=[ln for ln in verify_text.splitlines() if ln.strip()],
            effort=effort, risk=risk,
            effort_label=self.cat.label(effort), risk_label=self.cat.label(risk),
            findings=fs, score=round(score * EFFORT_WEIGHT.get(effort, 1.0), 1),
            variant=used,
        )

    def _select(self, *, levels=None, categories=None, roles=None, protocols=None,
                algorithm=None) -> list[Finding]:
        out = []
        for f in self.findings:
            o = f.observation
            if levels and f.level not in levels:
                continue
            if categories and o.category not in categories:
                continue
            if roles and o.role not in roles:
                continue
            if protocols and o.protocol not in protocols:
                continue
            if algorithm and not re.fullmatch(algorithm, o.algorithm, re.I):
                continue
            out.append(f)
        return out

    # actions --------------------------------------------------------------------
    def build(self) -> list[Action]:
        actions: list[Action] = []
        actions += self._plaintext()
        actions += self._legacy_tls()
        actions += self._weak_ssh()
        actions += self._expiry()
        actions += self._p256_ca()
        actions += self._weak_certs()
        upgrade = self._tls_pq(actions)
        actions += self._postfix_pq(upgrade)
        actions += self._databases_pq(upgrade)
        actions += self._ssh_pq(upgrade)
        actions += self._vpn_pq()
        actions += self._opcua()
        actions += self._restrict_groups(upgrade)
        actions += self._watch()
        fixes = sorted((a for a in actions if a.kind == "fix"), key=lambda a: -a.score)
        # Actions that must wait for another come after everything that can be done
        # now (field test: "pin groups after the upgrade" sat above "disable TLS 1.0",
        # which can be done today).
        now = [a for a in fixes if not a.order_after or not any(b.id == a.order_after for b in fixes)]
        later = [a for a in fixes if a not in now]
        fixes = now + later
        watches = sorted((a for a in actions if a.kind == "watch"), key=lambda a: -a.score)
        return fixes + watches

    def _plaintext(self) -> list[Action]:
        fs = self._select(categories={"protocol-version"}, algorithm="plaintext", roles=ACTIVE)
        out = []
        variants = ("postfix", "dovecot", "postgresql", "mariadb", "redis", "mosquitto")
        for product in sorted({f.observation.protocol for f in fs}):
            group = [f for f in fs if f.observation.protocol == product]
            variant = "redis" if product == "valkey" else product
            out.append(self._make("enable-tls", variant if variant in variants else "generic", group, {}))
        return out

    def _legacy_tls(self) -> list[Action]:
        fs = [f for f in self._select(levels={"L0"}, categories={"protocol-version"},
                                      roles=ACTIVE | {"supported", "overridden"})
              if f.observation.algorithm != "plaintext"]
        out = []
        by_variant: dict[str, list[Finding]] = {}
        variants = ("nginx", "apache", "openssl", "postfix", "dovecot", "openvpn", "mosquitto")
        for f in fs:
            p = f.observation.protocol
            by_variant.setdefault(p if p in variants else "generic", []).append(f)
        # A network finding on a mail port belongs to the local mail server's action,
        # when this host's configuration was scanned too.
        for f in list(by_variant.get("generic", [])):
            scheme = f.observation.target.split("://", 1)[0]
            owner = _SCHEME_OWNER.get(scheme)
            if owner in by_variant:
                by_variant["generic"].remove(f)
                by_variant[owner].append(f)
        if not by_variant.get("generic"):
            by_variant.pop("generic", None)
        for variant, group in by_variant.items():
            all_overridden = all(f.observation.role == "overridden" for f in group)
            action = self._make("disable-legacy-tls", variant, group, {},
                                why_key="why_overridden" if all_overridden else "why")
            if len(by_variant) > 1 and variant in _SERVICE_NAMES:
                action.title += f" ({_SERVICE_NAMES[variant]})"
            out.append(action)
        return out

    def _weak_ssh(self) -> list[Action]:
        fs = self._select(levels={"L0"}, categories={"key-exchange", "host-key", "cipher"},
                          protocols={"ssh", "sshd"})
        if not fs:
            return []
        directive = {"key-exchange": "KexAlgorithms", "host-key": "HostKeyAlgorithms", "cipher": "Ciphers"}
        lines = []
        for cat, name in directive.items():
            algs = sorted({f.observation.algorithm for f in fs if f.observation.category == cat})
            if algs:
                lines.append(f"`{name} -{','.join(algs)}`")
        local = self.host.openssh is not None
        return [self._make("disable-weak-ssh", "local" if local else "generic", fs,
                           {"ssh_lines": "\n".join(lines)})]

    def _expiry(self) -> list[Action]:
        fs = self._select(categories={"validity"}, roles={"in-use", "chain"})
        if not fs:
            return []
        fs.sort(key=lambda f: str(f.observation.detail.get("not_after", "")))
        lines = sorted({f"{f.observation.detail.get('subject', '?')} ({f.observation.algorithm})"
                        for f in fs})
        return [self._make("renew-certificate", "generic", fs, {"certs": "; ".join(lines)})]

    def _p256_ca(self) -> list[Action]:
        fs = [f for f in self._select(levels={"L0"}, categories={"certificate"}, roles={"chain"})
              if f.observation.algorithm == "ECDSA-secp256r1"]
        if not fs:
            return []
        cas = sorted({str(f.observation.detail.get("subject", "?")) for f in fs})
        return [self._make("replace-p256-ca-chain", "generic", fs, {"cas": ", ".join(cas)})]

    def _weak_certs(self) -> list[Action]:
        fs = self._select(levels={"L0"}, categories={"certificate", "signature"}, roles={"in-use"})
        return [self._make("reissue-weak-certificate", "generic", fs, {})] if fs else []

    def _tls_kex(self) -> list[Finding]:
        fs = self._select(levels={"L1"}, categories={"key-exchange"},
                          roles={"negotiated", "default", "configured"},
                          protocols={"tls"} | TLS_SERVERS)
        return [f for f in fs if not (f.observation.protocol == "tls"
                                      and f.observation.target.split("://", 1)[0] in _OWN_GROUPS)]

    def _tls_pq(self, actions: list[Action]) -> Action | None:
        fs = self._tls_kex()
        if not fs:
            return None
        local = [f for f in fs if f.observation.protocol in TLS_SERVERS]
        remote = [f for f in fs if f.observation.protocol == "tls"
                  and f.observation.target.split("://", 1)[0] not in _OWN_GROUPS]
        kex = _algs(fs)
        h = self.host
        if h.openssl and _version(h.openssl) < (3, 5) and (local or remote):
            action = self._os_upgrade(local + remote, kex)
            actions.append(action)
            return action
        if h.openssl and local:
            configured = [f for f in local if f.observation.role == "configured"]
            if configured:
                product = configured[0].observation.protocol
                variant = product if product in ("nginx", "apache", "openvpn") else "generic"
                actions.append(self._make("enable-pq-groups", variant, configured,
                                          {"openssl_from": h.openssl, "kex": kex}))
        if remote and not h.openssl:
            actions.append(self._make("remote-tls-pq", "generic", remote, {"kex": _algs(remote)}))
        return None

    def _os_upgrade(self, fs: list[Finding], kex: str) -> Action:
        h, data = self.host, self.cat.data
        releases = data.get("os_releases", {}).get(h.os_id or "", {})
        to_key = data.get("upgrade_to", {}).get(h.os_id or "")
        target = releases.get(to_key, {}) if to_key else {}
        # Distro-specific steps whenever the verified target release is newer than this one.
        older = bool(h.os_version) and _version(h.os_version) < _version(to_key or "")
        variant = h.os_id if (target and older) else "generic"
        name = {"ubuntu": "Ubuntu", "debian": "Debian", "alpine": "Alpine"}.get(h.os_id or "", h.os_id or "")
        known = variant != "generic"
        # Ubuntu LTS and Debian go one release at a time (do-release-upgrade offers
        # the next LTS only; Debian supports upgrades from the previous release only).
        hops = []
        if known and h.os_id in ("ubuntu", "debian"):
            hops = sorted((v for v in releases if _version(h.os_version) < _version(v) <= _version(to_key)),
                          key=_version)
        hops_note = ""
        if len(hops) > 1:
            path = _w(self.lang, "arrow").join(f"{name} {v}" for v in hops)
            hops_note = _w(self.lang, "hops").format(n=len(hops), path=path)
        values = {
            "os_from": h.os_pretty or _w(self.lang, "this_os"),
            "os_to": f"{name} {to_key}" if known else _w(self.lang, "a_release"),
            "os_to_version": to_key if known else "",
            "openssl_from": h.openssl or "?",
            "openssl_to": target.get("openssl", "3.5+") if known else "3.5+",
            "openssh_to": target.get("openssh", "10+") if known else "10+",
            "kex": kex,
            "hops_note": hops_note,
        }
        return self._make("os-upgrade-for-pq", variant, fs, values)

    def _postfix_pq(self, upgrade: Action | None) -> list[Action]:
        """Postfix pins its own classical curve list, so OpenSSL 3.5 alone is not enough."""
        local = self._select(levels={"L1"}, categories={"key-exchange"},
                             roles={"default", "configured"}, protocols={"postfix"})
        if not local or any(f.level in ("L2", "L3") for f in self._select(
                categories={"key-exchange"}, protocols={"postfix"})):
            return []
        smtp = [f for f in self._select(levels={"L1"}, categories={"key-exchange"}, roles={"negotiated"},
                                        protocols={"tls"})
                if f.observation.target.startswith(("smtp://", "submission://", "smtps://"))]
        values = {}
        if upgrade is not None:
            values["prefix"] = self.cat.t(self.cat.actions["postfix-pq-curves"]["after_upgrade"]) + "\n"
        action = self._make("postfix-pq-curves", "generic", local + smtp, values)
        if upgrade is not None:
            action.order_after = upgrade.id
        return [action]

    def _db_network(self, schemes: set[str], service: set[str]) -> list[Finding]:
        """Network findings for a database, unless it is this host's own service
        listening on loopback only and was scanned on a loopback address."""
        local = self._select(protocols=service)
        loopback_only = bool(local) and all(f.observation.role == "local-only" for f in local)
        out = []
        for f in self._select(levels={"L1"}, categories={"key-exchange"}, roles={"negotiated"},
                              protocols={"tls"}):
            scheme, _, rest = f.observation.target.partition("://")
            if scheme not in schemes:
                continue
            host = rest.rsplit(":", 1)[0].strip("[]")
            if loopback_only and (host in ("localhost", "::1") or host.startswith("127.")):
                continue
            out.append(f)
        return out

    def _databases_pq(self, upgrade: Action | None) -> list[Action]:
        """PostgreSQL and MySQL choose their own groups: OpenSSL 3.5 alone does not help."""
        out: list[Action] = []
        pg_local = self._select(levels={"L1"}, categories={"key-exchange"},
                                roles={"default", "configured"}, protocols={"postgresql"})
        pg_net = self._db_network({"postgres", "postgresql"}, {"postgresql"})
        if pg_local or pg_net:
            # Version from the local configuration (any role, loopback-only included);
            # without one, from what the server offered: up to 17 PostgreSQL offers a
            # single curve, 18 offers its ssl_groups list (X25519:prime256v1 by default).
            versions = {f.observation.detail.get("version") for f in self._select(protocols={"postgresql"})}
            versions.discard(None)
            if not versions and pg_net:
                offered = {f.observation.algorithm for f in self._select(
                    categories={"key-exchange"}, protocols={"tls"}, roles={"supported", "negotiated"})
                    if f.observation.target in {g.observation.target for g in pg_net}}
                versions = {18} if len(offered) > 1 else {17}
            old = any(v < 18 for v in versions)
            if not old and versions:
                values = {}
                if self.host.openssl and _version(self.host.openssl) < (3, 5):
                    values["prefix"] = self.cat.t(
                        self.cat.actions["postgresql-pq-groups"]["after_upgrade"]) + "\n"
                action = self._make("postgresql-pq-groups", "generic", pg_local + pg_net, values)
                if upgrade is not None:
                    action.order_after = upgrade.id
                out.append(action)
            else:
                out.append(self._make("postgresql-upgrade-18", "generic", pg_local + pg_net, {}))
        my_local = self._select(levels={"L1"}, categories={"key-exchange"},
                                roles={"default", "configured"}, protocols={"mysql"})
        my_net = self._db_network({"mysql", "mariadb"}, {"mysql", "mariadb"})
        mariadb_here = bool(self._select(protocols={"mariadb"}))
        if my_local or (my_net and not mariadb_here):
            out.append(self._make("mysql-classical-groups", "generic", my_local + my_net, {}))
        return out

    def _ssh_pq(self, upgrade: Action | None) -> list[Action]:
        fs = self._select(levels={"L1"}, categories={"key-exchange"},
                          roles={"negotiated", "default", "configured"}, protocols={"ssh", "sshd"})
        if not fs:
            return []
        v = _version(self.host.openssh) if self.host.openssh else None
        if v is not None and v < (9, 0) and upgrade:
            upgrade.findings.extend(fs)   # the OS upgrade brings OpenSSH 10
            return []
        if v is not None and v >= (9, 0) and any(f.observation.protocol == "sshd" for f in fs):
            pq = ("mlkem768x25519-sha256,sntrup761x25519-sha512" if v >= (9, 9)
                  else "sntrup761x25519-sha512@openssh.com")
            return [self._make("ssh-pq-kex", "local", fs, {"kex": _algs(fs), "ssh_pq_kex": pq})]
        return [self._make("ssh-pq-kex", "generic", fs, {"kex": _algs(fs)})]

    def _vpn_pq(self) -> list[Action]:
        out = []
        wg = self._select(levels={"L1"}, categories={"key-exchange"}, roles={"configured"},
                          protocols={"wireguard"})
        if wg:
            out.append(self._make("wireguard-add-psk", "generic", wg, {}))
        ike = self._select(levels={"L0", "L1"}, categories={"key-exchange"}, roles={"configured"},
                           protocols={"strongswan"})
        if ike:
            out.append(self._make("strongswan-pq-ke", "generic", ike, {}))
        return out

    def _opcua(self) -> list[Action]:
        out = []
        weak = self._select(levels={"L0"}, categories={"security-policy", "security-mode"},
                            protocols={"opcua"})
        if weak:
            out.append(self._make("opcua-weak-endpoints", "generic", weak, {}))
        used = self._select(levels={"L1"}, categories={"security-policy"}, roles={"negotiated"},
                            protocols={"opcua"})
        if used:
            out.append(self._make("watch-opcua-pq", "generic", used, {}))
        return out

    def _restrict_groups(self, upgrade: Action | None) -> list[Action]:
        # HTTPS endpoints only: on mail ports the groups come from Postfix/Dovecot settings.
        fs = [f for f in self._select(categories={"key-exchange"}, protocols={"tls"},
                                      algorithm=r"ffdhe\d+", roles={"supported", "negotiated"})
              if f.observation.target.startswith("tls://")]
        if not fs:
            return []
        nginx = sorted({f.observation.target for f in self.findings
                        if f.observation.protocol == "nginx" and f.observation.target.endswith("nginx.conf")})
        pq_ok = upgrade is not None or (self.host.openssl and _version(self.host.openssl) >= (3, 5))
        groups = ("X25519MLKEM768:X25519:prime256v1:secp384r1" if pq_ok
                  else "X25519:prime256v1:secp384r1")
        values = {"groups": groups}
        if nginx:
            values["where"] = f"`{nginx[0][len('file://'):]}`"
        if upgrade is not None:
            values["prefix"] = self.cat.t(self.cat.actions["restrict-tls-groups"].get("after_upgrade")) + "\n"
        action = self._make("restrict-tls-groups", "nginx" if nginx else "generic", fs, values)
        if nginx:
            action.steps = _fill(self.cat.t(self.cat.actions["restrict-tls-groups"]["variants"]["nginx"]),
                                 {**values, "scan_targets": self.scan_targets})
        if upgrade is not None:
            action.order_after = upgrade.id
            action.score = min(action.score, upgrade.score - 0.1)
        return [action]

    def _watch(self) -> list[Action]:
        out = []
        certs = self._select(levels={"L1"}, categories={"certificate"}, roles={"in-use"})
        if certs:
            out.append(self._make("watch-pq-certificates", "generic", certs, {}))
        lattice = self._select(levels={"L2"}, categories={"key-exchange", "certificate", "signature",
                                                          "host-key"})
        if lattice and not any(f.level == "L3" for f in self.findings):
            out.append(self._make("watch-lattice-only", "generic", lattice, {}))
        return out


def build_plan(findings: list[Finding], lang: str, actions_path: str | None = None,
               all_langs: tuple[str, ...] = ()) -> list[Action]:
    """The plan in `lang`. With `all_langs`, each action also carries its texts
    (title, why, steps, verify) in every one of those languages under `i18n`."""
    actions = Planner(findings, Catalogue.load(lang, actions_path)).build()
    if all_langs:
        by_lang = {other: {a.key(): a for a in Planner(findings, Catalogue.load(other, actions_path)).build()}
                   for other in all_langs if other != lang}
        for a in actions:
            a.i18n = {lang: a.texts()}
            for other, found in by_lang.items():
                twin = found.get(a.key())
                if twin is not None:
                    a.i18n[other] = twin.texts()
            a.i18n = {k: a.i18n[k] for k in all_langs if k in a.i18n}
    return actions


# --- progress against a previous report ----------------------------------------------

def _key(d: dict) -> tuple:
    return (d["target"], d["category"], d["algorithm"], d["role"])


def progress(previous: dict, findings: list[Finding]) -> dict:
    """Compare with a previous JSON report (from `-f json` of scan/local/plan)."""
    real = ("L0", "L1", "L2")
    before = {_key(d): d["level"] for d in previous.get("findings", []) if d.get("level") in real}
    now = {_key(f.to_dict()): f.level for f in findings if f.level in real}
    count = lambda m: {lv: sum(1 for v in m.values() if v == lv) for lv in real}  # noqa: E731
    resolved = sorted(k for k in before if k not in now)
    new = sorted(k for k in now if k not in before)
    improved = sorted(k for k in before if k in now and LEVEL_ORDER[now[k]] > LEVEL_ORDER[before[k]])
    as_dict = lambda keys, src: [{"target": k[0], "category": k[1], "algorithm": k[2],  # noqa: E731
                                  "role": k[3], "level": src[k]} for k in keys]
    return {
        "previous_generated": previous.get("generated"),
        "before": count(before), "after": count(now),
        "resolved": as_dict(resolved, before), "new": as_dict(new, now),
        "improved": as_dict(improved, now),
    }
