# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
"""The contract other tools rely on (kevward, FR Security Centre).

Runs `plan --local -f json` the way kevward does: a separate process, a minimal
environment, exit status 0 meaning "report written". If this test has to change,
docs/json-schema.md and the integrations have to change too.
"""
import datetime
import json
import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

# Ids with a deadline that integrations read (docs/json-schema.md).
DEADLINE_IDS = {"renew-certificate", "replace-p256-ca-chain"}


def _cert(cn, curve, now, days, issuer=None, issuer_key=None, ca=False):
    key = ec.generate_private_key(curve)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=90))
         .not_valid_after(now + datetime.timedelta(days=days)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return b.sign(issuer_key or key, hashes.SHA256()), key, name


def _host(root: Path) -> None:
    """nginx with TLS 1.0 and an expired certificate issued by a P-256 CA."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca, ca_key, ca_name = _cert("Test CA P-256", ec.SECP256R1(), now, 400, ca=True)
    leaf, _, _ = _cert("www.example.test", ec.SECP384R1(), now, -2, ca_name, ca_key)
    (root / "etc/ssl").mkdir(parents=True)
    pem = leaf.public_bytes(Encoding.PEM) + ca.public_bytes(Encoding.PEM)
    (root / "etc/ssl/fullchain.pem").write_bytes(pem)
    (root / "etc/nginx").mkdir(parents=True)
    (root / "etc/nginx/nginx.conf").write_text(
        "http {\n server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n"
        "  ssl_certificate /etc/ssl/fullchain.pem;\n }\n}\n")


def _run(args: list[str], home: Path, cwd: Path) -> subprocess.CompletedProcess:
    exe = shutil.which("pqc-compass")
    launcher = "import sys; from pqc_compass.cli import main; sys.exit(main(sys.argv[1:]))"
    cmd = [exe] if exe else [sys.executable, "-c", launcher]
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "HOME": str(home)}
    if not exe:          # running from a source tree without the console script
        env["PYTHONPATH"] = os.pathsep.join(sys.path)
    return subprocess.run(cmd + args, env=env, cwd=cwd, capture_output=True, text=True, timeout=120)


def test_plan_json_as_kevward_runs_it(tmp_path):
    root, home, work = tmp_path / "root", tmp_path / "home", tmp_path / "work"
    for d in (root, home, work):
        d.mkdir()
    _host(root)
    out1, out2 = work / "day1.json", work / "day2.json"

    base = ["plan", "--local", "--root", str(root), "-f", "json", "-q"]
    r = _run([*base, "--lang", "ja", "-o", str(out1)], home, work)
    assert r.returncode == 0, r.stderr                       # findings do not change the exit status
    d = json.loads(out1.read_text(encoding="utf-8"))

    # the fields kevward reads
    assert d["schema_version"] == 1 and d["kind"] == "plan"
    assert d["tool"]["name"] == "pqc-compass" and isinstance(d["generated"], str)
    assert set(d["summary"]) <= {"L0", "L1", "L2", "L3", "INFO"}
    assert all({"id", "kind", "title", "findings"} <= set(a) and a["kind"] in ("fix", "watch")
               for a in d["actions"])
    assert DEADLINE_IDS <= {a["id"] for a in d["actions"]}
    validity = [f for f in d["findings"] if f["category"] == "validity"]
    assert validity and all("not_after" in f["detail"] for f in validity)
    assert d["progress"] is None and isinstance(d["errors"], list)

    # the next day, with --previous: progress appears
    r = _run([*base, "--previous", str(out1), "-o", str(out2)], home, work)
    assert r.returncode == 0, r.stderr
    p = json.loads(out2.read_text(encoding="utf-8"))["progress"]
    assert {"resolved", "new", "improved", "previous_generated"} <= set(p)

    # a broken --previous does not stop the run
    bad = work / "bad.json"
    bad.write_text("{ not json", encoding="utf-8")
    r = _run([*base, "--previous", str(bad), "-o", str(out2)], home, work)
    assert r.returncode == 0, r.stderr
    d2 = json.loads(out2.read_text(encoding="utf-8"))
    assert d2["progress"] is None and any("--previous" in e for e in d2["errors"])

    # it writes nothing but -o: not in HOME, not in the working directory
    assert list(home.iterdir()) == []
    assert sorted(x.name for x in work.iterdir()) == ["bad.json", "day1.json", "day2.json"]


def test_deadline_ids_exist_in_the_catalogue():
    actions = yaml.safe_load(resources.files("pqc_compass.rules").joinpath("actions.yaml")
                             .read_text("utf-8"))["actions"]
    assert DEADLINE_IDS <= set(actions)
