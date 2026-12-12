#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
#
# Live test of the OPC UA probe: start tests/servers/opcua/server.py (asyncua,
# installed into its own venv, never a pqc-compass dependency) and scan it.
# The server offers None, Basic256Sha256 Sign / SignAndEncrypt,
# Aes256_Sha256_RsaPss and the deprecated Basic256; every one must be reported
# with its level, the chosen endpoint as `negotiated`, and the RSA certificate.
set -eu

SRC="${1:-$(pwd)}"
WORK="$(mktemp -d)"
PORT=4840

echo "== venvs"
python3 -m venv "$WORK/server"
"$WORK/server/bin/pip" install -q asyncua
echo "fact: asyncua $("$WORK/server/bin/pip" show asyncua | sed -n 's/^Version: //p')"
python3 -m venv "$WORK/pc"
"$WORK/pc/bin/pip" install -q "$SRC"

echo "== server"
"$WORK/server/bin/python" "$SRC/tests/servers/opcua/server.py" "$PORT" "$WORK" >"$WORK/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for i in $(seq 1 60); do grep -q ready "$WORK/server.log" && break; sleep 1; done
grep -q ready "$WORK/server.log" || { cat "$WORK/server.log"; exit 1; }

echo "== scan"
"$WORK/pc/bin/pqc-compass" scan -q -f json -o "$WORK/scan.json" "opc.tcp://localhost:$PORT/pqc-compass/" || true
"$WORK/pc/bin/pqc-compass" plan -q -f json -o "$WORK/plan.json" --from "$WORK/scan.json" || true

"$WORK/pc/bin/python" - "$WORK/scan.json" "$WORK/plan.json" <<'PY'
import json, sys
scan, plan = (json.load(open(p)) for p in sys.argv[1:3])
for e in scan["errors"]:
    print(f"fact: scan error: {e}")
got = sorted({(f["algorithm"], f["role"], f["level"])
              for f in scan["findings"] if f["category"] == "security-policy"})
for g in got:
    print(f"fact: endpoint {g}")
ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)
# (one finding per policy and role: Basic256Sha256 Sign and SignAndEncrypt merge;
# the sign-only one is flagged separately below)
check(got == sorted([
    ("None", "supported", "L0"),
    ("Basic256Sha256", "supported", "L1"),
    ("Aes256_Sha256_RsaPss", "negotiated", "L1"),
    ("Basic256", "supported", "L0"),
]), "every policy reported with its level; the highest SecurityLevel endpoint is negotiated")
check(any(f["category"] == "security-mode" and f["algorithm"] == "mode-Sign" for f in scan["findings"]),
      "the sign-only endpoint is flagged")
check(any(f["category"] == "certificate" and f["algorithm"] == "RSA-2048" and f["protocol"] == "opcua"
          for f in scan["findings"]), "the server certificate (RSA-2048) is read")
t = scan["posture"].get("opc.tcp://localhost:4840", {})
check(t.get("key_exchange") == "L1" and t.get("overall") == "L0", f"posture {t}")
ids = [a["id"] for a in plan["actions"]]
check("opcua-weak-endpoints" in ids and "watch-opcua-pq" in ids, f"plan actions {ids}")
sys.exit(0 if all(ok) else 1)
PY
grep -iE "error|exception" "$WORK/server.log" | grep -v "DNSNames" | head -5 || true
echo "integration-opcua: all checks passed"
