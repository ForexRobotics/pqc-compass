#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
#
# Live integration test: start local TLS and SSH servers, scan them with
# PQC Compass, and check the levels it reports.
#
# It installs packages and starts sshd as root, so it refuses to run outside CI
# unless PQC_COMPASS_INTEGRATION_LOCAL=1 is set (use a throwaway machine).
#
#   sudo --preserve-env=CI ci/integration.sh /path/to/checkout
set -eu

SRC="${1:-$(pwd)}"
if [ "${CI:-}" != "true" ] && [ "${PQC_COMPASS_INTEGRATION_LOCAL:-}" != "1" ]; then
    echo "refusing to run outside CI (set PQC_COMPASS_INTEGRATION_LOCAL=1 on a throwaway host)" >&2
    exit 1
fi
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

WORK="$(mktemp -d)"
PIDS=""
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
    [ -f "$WORK/ssh-def.pid" ] && kill "$(cat "$WORK/ssh-def.pid")" 2>/dev/null || true
    [ -f "$WORK/ssh-cl.pid" ] && kill "$(cat "$WORK/ssh-cl.pid")" 2>/dev/null || true
}
trap cleanup EXIT

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
if [ -n "${CI:-}" ]; then
    apt-get update -q >/dev/null
    apt-get install -y -q golang-go openssh-server python3-venv >/dev/null
fi
go version
/usr/sbin/sshd -V 2>&1 | head -1 || true

echo "== install pqc-compass"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$SRC"
SC="$WORK/venv/bin/pqc-compass"

echo "== TLS servers"
( cd "$SRC/tests/servers/tls" && go build -o "$WORK/tlsserver" . )
for spec in 18443:hybrid 18444:classic 18445:tls12; do
    "$WORK/tlsserver" -addr "127.0.0.1:${spec%%:*}" -mode "${spec#*:}" &
    PIDS="$PIDS $!"
done

echo "== SSH servers"
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$WORK/hk_ed25519"
cat > "$WORK/def.conf" <<EOF
Port 12222
ListenAddress 127.0.0.1
HostKey $WORK/hk_ed25519
PidFile $WORK/ssh-def.pid
EOF
cat > "$WORK/classic.conf" <<EOF
Port 12223
ListenAddress 127.0.0.1
HostKey $WORK/hk_ed25519
KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1
PidFile $WORK/ssh-cl.pid
EOF
/usr/sbin/sshd -f "$WORK/def.conf"
/usr/sbin/sshd -f "$WORK/classic.conf" || {
    # newer OpenSSH may have removed group1-sha1 entirely
    sed -i 's/,diffie-hellman-group1-sha1//' "$WORK/classic.conf"
    /usr/sbin/sshd -f "$WORK/classic.conf"
}
sleep 1

echo "== scan"
"$SC" scan -q --delay 0 -f json -o "$WORK/scan.json" \
    127.0.0.1:18443 127.0.0.1:18444 127.0.0.1:18445 ssh://127.0.0.1:12222 ssh://127.0.0.1:12223

echo "== check"
"$WORK/venv/bin/python" - "$WORK/scan.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema_version"] == 1, d["schema_version"]
neg = {(f["target"], f["category"]): f for f in d["findings"]
       if f["role"] == "negotiated" and f["category"] == "key-exchange"}
post = d["posture"]

def kex(t):
    return neg[(t, "key-exchange")]

ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)

check(kex("tls://127.0.0.1:18443")["algorithm"] == "X25519MLKEM768", "hybrid TLS negotiates X25519MLKEM768")
check(post["tls://127.0.0.1:18443"]["key_exchange"] == "L2", "hybrid TLS key exchange is L2")
check(kex("tls://127.0.0.1:18444")["algorithm"] == "x25519", "classic TLS negotiates x25519")
check(post["tls://127.0.0.1:18444"]["key_exchange"] == "L1", "classic TLS key exchange is L1")
check(kex("tls://127.0.0.1:18445")["algorithm"] == "TLS1.2-ECDHE", "TLS 1.2-only server detected")
ssh_def = kex("ssh://127.0.0.1:12222")["algorithm"]
check(ssh_def in ("mlkem768x25519-sha256", "sntrup761x25519-sha512",
                  "sntrup761x25519-sha512@openssh.com"), f"default sshd negotiates hybrid PQ ({ssh_def})")
check(post["ssh://127.0.0.1:12222"]["key_exchange"] == "L2", "default sshd key exchange is L2")
check(kex("ssh://127.0.0.1:12223")["algorithm"] == "curve25519-sha256", "classic sshd negotiates curve25519")
check(post["ssh://127.0.0.1:12223"]["key_exchange"] == "L1", "classic sshd key exchange is L1")
check(not d["errors"], f"no scan errors {d['errors']}")
sys.exit(0 if all(ok) else 1)
EOF

echo "== --fail-on"
if "$SC" scan -q --delay 0 127.0.0.1:18444 --fail-on L1 -o /dev/null; then
    echo "FAIL --fail-on L1 should exit 2 for a classic-only server"; exit 1
fi
"$SC" scan -q --delay 0 127.0.0.1:18443 --fail-on L0 -o /dev/null
echo "PASS --fail-on"

echo "== CBOM"
"$SC" scan -q --delay 0 -f cbom -o "$WORK/cbom.json" 127.0.0.1:18443
"$WORK/venv/bin/python" -c "import json,sys; b=json.load(open(sys.argv[1])); \
assert b['bomFormat']=='CycloneDX' and b['specVersion']=='1.6' and b['components']" "$WORK/cbom.json"
echo "PASS CBOM"
echo "integration: all checks passed"
