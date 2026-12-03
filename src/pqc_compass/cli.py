# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Command line interface.

    pqc-compass scan example.com tls://mail.example.com:465 ssh://10.0.0.5:22
    pqc-compass local                    # this host's sshd / nginx / apache / openssl config
    pqc-compass files /etc/letsencrypt   # certificate files
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from . import __version__
from .model import LEVEL_ORDER, Observation
from .output import to_cbom, to_json, to_markdown
from .probes import configs, ssh, tls
from .probes.certs import scan_cert_files
from .rules import RuleSet, posture

SSH_PORTS = {22, 2222, 22222}


def parse_target(spec: str) -> tuple[str, str, int]:
    """Return (scheme, host, port).  Accepts tls://h:p, ssh://h:p, h:p, h, [v6]:p."""
    scheme = None
    if "://" in spec:
        scheme, spec = spec.split("://", 1)
        scheme = scheme.lower()
        if scheme in ("https",):
            scheme = "tls"
    spec = spec.rstrip("/")
    if spec.startswith("["):
        host, _, rest = spec[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else None
    elif spec.count(":") == 1:
        host, p = spec.split(":")
        port = int(p)
    else:
        host, port = spec, None
    if scheme is None:
        scheme = "ssh" if port in SSH_PORTS else "tls"
    if port is None:
        port = 22 if scheme == "ssh" else 443
    if scheme not in ("tls", "ssh"):
        raise ValueError(f"unsupported scheme: {scheme}")
    return scheme, host, port


def _collect_network(targets: list[str], args) -> tuple[list[Observation], list[str]]:
    obs: list[Observation] = []
    errors: list[str] = []
    for i, spec in enumerate(targets):
        if i:
            time.sleep(args.delay)
        try:
            scheme, host, port = parse_target(spec)
        except ValueError as e:
            errors.append(f"{spec}: {e}")
            continue
        if not args.quiet:
            print(f"[*] {scheme}://{host}:{port}", file=sys.stderr)
        if scheme == "tls":
            rep = tls.probe_tls(host, port, timeout=args.timeout, delay=args.delay)
            obs += tls.observations(rep)
            errors += [f"{rep.target}: {e}" for e in rep.errors]
        else:
            rep = ssh.probe_ssh(host, port, timeout=args.timeout)
            obs += ssh.observations(rep)
            errors += [f"{rep.target}: {e}" for e in rep.errors]
    return obs, errors


def detect_lang(environ=None) -> str:
    """Japanese when the locale says so, English otherwise (POSIX precedence)."""
    env = os.environ if environ is None else environ
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = env.get(var)
        if value:
            return "ja" if value.lower().startswith("ja") else "en"
    return "en"


def _threshold_hit(findings, post, threshold: str) -> bool:
    limit = LEVEL_ORDER[threshold]
    levels = [p["overall"] for p in post.values() if p["overall"]]
    levels += [f.level for f in findings
               if f.observation.role in ("negotiated", "in-use", "configured", "installed")
               or f.level == "L0"]
    return any(lv in LEVEL_ORDER and LEVEL_ORDER[lv] <= limit for lv in levels if lv != "INFO")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqc-compass",
                                 description="Post-quantum crypto inventory scanner (PQC Compass)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--format", choices=["md", "json", "cbom"], default="md")
    common.add_argument("-o", "--output", help="write to file instead of stdout")
    common.add_argument("--lang", choices=["auto", "ja", "en"], default="auto",
                        help="report language (default: from LC_ALL / LC_MESSAGES / LANG, else English)")
    common.add_argument("--rules", help="custom rules YAML (default: bundled rules)")
    common.add_argument("--fail-on", choices=["L0", "L1", "L2"],
                        help="exit with status 2 if anything at or below this level is in use")
    common.add_argument("--exposure", choices=["internet", "internal"])
    common.add_argument("--data-lifetime", choices=["long", "short"])
    common.add_argument("--replaceability", choices=["hard", "normal"])
    common.add_argument("-q", "--quiet", action="store_true")

    s = sub.add_parser("scan", parents=[common], help="probe TLS/SSH endpoints over the network")
    s.add_argument("targets", nargs="*", help="host, host:port, tls://host:port, ssh://host:port")
    s.add_argument("-T", "--targets-file", help="file with one target per line")
    s.add_argument("--timeout", type=float, default=5.0)
    s.add_argument("--delay", type=float, default=0.2, help="seconds between probes (rate limit)")

    lo = sub.add_parser("local", parents=[common], help="scan this host's crypto configuration")
    lo.add_argument("--root", default="", help="treat this directory as / (for images or mounts)")
    lo.add_argument("--no-libraries", action="store_true", help="skip openssl/ssh version checks")

    fi = sub.add_parser("files", parents=[common], help="scan certificate files or directories")
    fi.add_argument("paths", nargs="+")

    args = ap.parse_args(argv)
    if args.lang == "auto":
        args.lang = detect_lang()

    errors: list[str] = []
    if args.cmd == "scan":
        targets = list(args.targets)
        if args.targets_file:
            targets += [ln.strip() for ln in Path(args.targets_file).read_text().splitlines()
                        if ln.strip() and not ln.lstrip().startswith("#")]
        if not targets:
            ap.error("no targets given")
        obs, errors = _collect_network(targets, args)
    elif args.cmd == "local":
        obs = configs.scan_local(args.root, include_libraries=not args.no_libraries and not args.root)
    else:
        obs = []
        for p in args.paths:
            obs += scan_cert_files(Path(p))

    context = {k: v for k, v in (("exposure", args.exposure), ("data_lifetime", args.data_lifetime),
                                 ("replaceability", args.replaceability)) if v}
    rules = RuleSet.load(args.rules)
    findings = rules.evaluate(obs, lang=args.lang, context=context)
    post = posture(findings)

    if args.format == "json":
        text = to_json(findings, post, errors)
    elif args.format == "cbom":
        text = to_cbom(findings)
    else:
        text = to_markdown(findings, post, errors, lang=args.lang)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        if not args.quiet:
            print(f"[+] wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)

    if args.fail_on and _threshold_hit(findings, post, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
