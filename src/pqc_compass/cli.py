# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""Command line interface.

    pqc-compass scan example.com tls://mail.example.com:465 ssh://10.0.0.5:22
    pqc-compass local                    # this host's sshd / nginx / apache / openssl config
    pqc-compass files /etc/letsencrypt   # certificate files
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .model import LEVEL_ORDER, Observation
from .output import to_cbom, to_json, to_markdown, to_plan_json, to_plan_markdown
from .plan import build_plan, progress
from .probes import configs, opcua, ssh, tls
from .probes.certs import scan_cert_files
from .rules import RuleSet, posture

SSH_PORTS = {22, 2222, 22222}
OPCUA_PORT = 4840

# scheme -> (default port, STARTTLS dialect or None for TLS from the first byte)
SCHEMES: dict[str, tuple[int, str | None]] = {
    "tls": (443, None),
    "smtp": (25, "smtp"), "submission": (587, "smtp"), "smtps": (465, None),
    "imap": (143, "imap"), "imaps": (993, None),
    "pop3": (110, "pop3"), "pop3s": (995, None),
    "postgres": (5432, "postgres"), "postgresql": (5432, "postgres"),
    "mysql": (3306, "mysql"), "mariadb": (3306, "mysql"),
    "rediss": (6379, None),
    "mqtts": (8883, None),
}
_SCHEME_BY_PORT = {25: "smtp", 587: "submission", 465: "smtps", 143: "imap", 993: "imaps",
                   110: "pop3", 995: "pop3s", 5432: "postgres", 3306: "mysql",
                   8883: "mqtts", OPCUA_PORT: "opc.tcp"}
_OWN_PROBE = ("ssh", "opc.tcp")


def parse_target(spec: str) -> tuple[str, str, int]:
    """Return (scheme, host, port).

    Accepts host, host:port, [v6]:port and scheme://host[:port] with scheme
    tls (https), ssh, smtp, submission, smtps, imap, imaps, pop3, pop3s.
    Without a scheme, the port decides: 22 SSH, 25/587/143/110 STARTTLS,
    465/993/995 mail over TLS, 5432 PostgreSQL, 3306 MySQL/MariaDB, 4840 OPC UA,
    anything else TLS. rediss:// is Redis/Valkey over TLS; opc.tcp:// is OPC UA
    (a path after the port, as in opc.tcp://plc:4840/server, is kept by
    target_path()).
    """
    scheme = None
    if "://" in spec:
        scheme, spec = spec.split("://", 1)
        scheme = scheme.lower()
        if scheme in ("https",):
            scheme = "tls"
        elif scheme == "opcua":
            scheme = "opc.tcp"
        spec = spec.split("/", 1)[0]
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
        scheme = "ssh" if port in SSH_PORTS else _SCHEME_BY_PORT.get(port or 443, "tls")
    if scheme not in _OWN_PROBE and scheme not in SCHEMES:
        raise ValueError(f"unsupported scheme: {scheme}")
    if port is None:
        port = {"ssh": 22, "opc.tcp": OPCUA_PORT}.get(scheme) or SCHEMES[scheme][0]
    return scheme, host, port


def target_path(spec: str) -> str:
    """The path of a scheme://host:port/path target ("" when there is none)."""
    if "://" not in spec:
        return ""
    rest = spec.split("://", 1)[1]
    return "/" + rest.split("/", 1)[1] if "/" in rest else ""


def _probe_one(scheme: str, host: str, port: int, args,
               path: str = "") -> tuple[list[Observation], list[str]]:
    if not args.quiet:
        print(f"[*] {scheme}://{host}:{port}{path}", file=sys.stderr)
    if scheme == "opc.tcp":
        orep = opcua.probe_opcua(host, port, path, timeout=args.timeout)
        return opcua.observations(orep), [f"{orep.target}: {e}" for e in orep.errors]
    if scheme in SCHEMES:
        rep = tls.probe_tls(host, port, timeout=args.timeout, delay=args.delay,
                            scheme=scheme, starttls=SCHEMES[scheme][1])
        return tls.observations(rep), [f"{rep.target}: {e}" for e in rep.errors]
    rep = ssh.probe_ssh(host, port, timeout=args.timeout)
    return ssh.observations(rep), [f"{rep.target}: {e}" for e in rep.errors]


def _collect_network(targets: list[str], args) -> tuple[list[Observation], list[str]]:
    """Probe every target. Different hosts run in parallel (--workers); the
    targets of one host run one after another with --delay between them, so no
    host sees more than one probe at a time. Output keeps the input order."""
    results: list[tuple[list[Observation], list[str]]] = [([], []) for _ in targets]
    by_host: dict[str, list[tuple[int, str, str, int, str]]] = {}
    for i, spec in enumerate(targets):
        try:
            scheme, host, port = parse_target(spec)
        except ValueError as e:
            results[i] = ([], [f"{spec}: {e}"])
            continue
        by_host.setdefault(host.lower().rstrip("."), []).append((i, scheme, host, port, target_path(spec)))

    def run_host(jobs: list[tuple[int, str, str, int, str]]) -> None:
        for n, (i, scheme, host, port, path) in enumerate(jobs):
            if n:
                time.sleep(args.delay)
            results[i] = _probe_one(scheme, host, port, args, path)

    workers = max(1, getattr(args, "workers", 1))
    if workers == 1 or len(by_host) <= 1:
        for n, jobs in enumerate(by_host.values()):
            if n:
                time.sleep(args.delay)
            run_host(jobs)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for fut in [pool.submit(run_host, jobs) for jobs in by_host.values()]:
                fut.result()
    obs: list[Observation] = []
    errors: list[str] = []
    for o, e in results:
        obs += o
        errors += e
    return obs, errors



MAX_WORKERS = 16


def _workers(value: str) -> int:
    n = int(value)
    if not 1 <= n <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_WORKERS}")
    return n

LANGS = ("en", "ja", "de")


def detect_lang(environ=None) -> str:
    """Japanese or German when the locale says so, English otherwise (POSIX precedence)."""
    env = os.environ if environ is None else environ
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = env.get(var)
        if value:
            code = value.lower()[:2]
            return code if code in LANGS else "en"
    return "en"


def _targets(args) -> list[str]:
    targets = list(args.targets)
    if args.targets_file:
        targets += [ln.strip() for ln in Path(args.targets_file).read_text().splitlines()
                    if ln.strip() and not ln.lstrip().startswith("#")]
    return targets


def observations_from_report(report: dict) -> list[Observation]:
    """Rebuild observations from a saved JSON report so current rules re-judge them."""
    keys = ("target", "protocol", "category", "algorithm", "role")
    return [Observation(*(d[k] for k in keys), detail=d.get("detail") or {})
            for d in report.get("findings", []) if all(k in d for k in keys)]


def _collect_for_plan(args) -> tuple[list[Observation], list[str]]:
    obs: list[Observation] = []
    errors: list[str] = []
    if args.from_json:
        report = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        obs += observations_from_report(report)
        errors += report.get("errors", [])
    targets = _targets(args)
    if targets:
        o, e = _collect_network(targets, args)
        obs += o
        errors += e
    if args.local or not (targets or args.from_json):
        obs += configs.scan_local(args.root, include_libraries=not args.root)
    return obs, errors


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
    common.add_argument("--lang", choices=["auto", *LANGS], default="auto",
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
    s.add_argument("-j", "--workers", type=_workers, default=4,
                   help="hosts to probe at the same time (one probe at a time per host)")

    lo = sub.add_parser("local", parents=[common], help="scan this host's crypto configuration")
    lo.add_argument("--root", default="", help="treat this directory as / (for images or mounts)")
    lo.add_argument("--no-libraries", action="store_true", help="skip openssl/ssh version checks")

    fi = sub.add_parser("files", parents=[common], help="scan certificate files or directories")
    fi.add_argument("paths", nargs="+")

    pl = sub.add_parser("plan", parents=[common],
                        help="turn findings into an ordered action plan (default: this host)")
    pl.add_argument("targets", nargs="*", help="also probe these endpoints (as in `scan`)")
    pl.add_argument("-T", "--targets-file", help="file with one target per line")
    pl.add_argument("--local", action="store_true",
                    help="include this host's configuration (default when no targets or --from)")
    pl.add_argument("--root", default="", help="with --local: treat this directory as /")
    pl.add_argument("--from", dest="from_json", metavar="REPORT.json",
                    help="plan from a saved JSON report instead of scanning")
    pl.add_argument("--previous", metavar="OLD.json",
                    help="show progress against an earlier JSON report (scan/local/plan -f json)")
    pl.add_argument("--actions", help="custom action catalogue YAML (default: bundled)")
    pl.add_argument("--timeout", type=float, default=5.0)
    pl.add_argument("--delay", type=float, default=0.2)
    pl.add_argument("-j", "--workers", type=_workers, default=4,
                    help="hosts to probe at the same time (one probe at a time per host)")

    args = ap.parse_args(argv)
    if args.lang == "auto":
        args.lang = detect_lang()

    errors: list[str] = []
    if args.cmd == "plan":
        if args.format == "cbom":
            ap.error("plan supports -f md or -f json")
        obs, errors = _collect_for_plan(args)
    elif args.cmd == "scan":
        targets = _targets(args)
        if not targets:
            ap.error("no targets given")
        obs, errors = _collect_network(targets, args)
    elif args.cmd == "local":
        obs = configs.scan_local(args.root, include_libraries=not args.no_libraries and not args.root)
    else:
        obs = []
        for p in args.paths:
            obs += scan_cert_files(Path(p), errors=errors)

    context = {k: v for k, v in (("exposure", args.exposure), ("data_lifetime", args.data_lifetime),
                                 ("replaceability", args.replaceability)) if v}
    rules = RuleSet.load(args.rules)
    findings = rules.evaluate(obs, lang=args.lang, context=context)
    post = posture(findings)

    if args.cmd == "plan":
        actions = build_plan(findings, args.lang, args.actions,
                             all_langs=LANGS if args.format == "json" else ())
        prog = None
        if args.previous:
            # A missing or broken previous report must not stop today's plan:
            # report it and carry on without progress.
            try:
                prog = progress(json.loads(Path(args.previous).read_text(encoding="utf-8")), findings)
            except (OSError, ValueError, TypeError, AttributeError, KeyError) as e:
                errors.append(f"--previous {args.previous}: unreadable ({type(e).__name__}); "
                              "no progress shown")
        text = (to_plan_json(actions, findings, post, prog, errors, lang=args.lang)
                if args.format == "json"
                else to_plan_markdown(actions, findings, post, prog, errors, lang=args.lang))
    elif args.format == "json":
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
