#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
#
# Live test of the Go-based web servers in a disposable container: the distro's
# own Caddy (where the distro has one) and Traefik's official release binaries,
# one built with Go 1.23 and a current one. No config sets curves, so each must
# support the default of the Go version its binary was built with, and
# `pqc-compass local` must infer that group from the binary's build info.
# The "fact:" lines record what the Caddy/Traefik plugins rest on.
#
# Installs packages and starts servers as root: refuses to run outside CI unless
# PQC_COMPASS_INTEGRATION_LOCAL=1 is set (use a throwaway machine).
set -eu

SRC="${1:-$(pwd)}"
TRAEFIK_VERSIONS="${TRAEFIK_VERSIONS:-v3.4.0 v3.8.0}"
if [ "${CI:-}" != "true" ] && [ "${PQC_COMPASS_INTEGRATION_LOCAL:-}" != "1" ]; then
    echo "refusing to run outside CI (set PQC_COMPASS_INTEGRATION_LOCAL=1 on a throwaway host)" >&2
    exit 1
fi
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
WORK="$(mktemp -d)"
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
if [ -n "${CI:-}" ]; then
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
    apt-get update -q >/dev/null
    apt-get install -y -q curl ca-certificates openssl python3 python3-venv iproute2 procps \
        >"$WORK/apt.log" 2>&1 || { tail -40 "$WORK/apt.log"; exit 1; }
    if ! apt-get install -y -q caddy >"$WORK/apt-caddy.log" 2>&1; then
        echo "fact: this release has no caddy package; Caddy checks skipped"
    fi
fi

. /etc/os-release
echo "fact: os: $PRETTY_NAME"

echo "== install pqc-compass"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$SRC"
PC="$WORK/venv/bin/pqc-compass"

# check.py <scan.json> <local.json> <service> <target>
cat > "$WORK/check.py" <<'PY'
import json, sys
scan, local = (json.load(open(p)) for p in sys.argv[1:3])
service, target = sys.argv[3], sys.argv[4]
neg = {f["target"]: f["algorithm"] for f in scan["findings"]
       if f["role"] == "negotiated" and f["category"] == "key-exchange"}
sup = sorted(f["algorithm"] for f in scan["findings"] if f["target"] == target
             and f["role"] == "supported" and f["category"] == "key-exchange")
vers = sorted(f["algorithm"] for f in scan["findings"] if f["target"] == target
              and f["role"] == "supported" and f["category"] == "protocol-version")
print(f"fact: {target} negotiates {neg.get(target)}; groups {sup}; versions {vers}")
for e in scan["errors"]:
    print(f"fact: scan error: {e}")
inferred = [f for f in local["findings"] if f["protocol"] == service and f["category"] == "key-exchange"
            and f["role"] == "default"]
for f in inferred:
    print(f"fact: local infers {f['algorithm']} for {f['target']} from {f['detail'].get('inferred_from')}")
ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)
check(target in neg, f"{service}: TLS handshake observed")
groups = {f["algorithm"] for f in inferred}
check(len(groups) == 1, f"{service}: local infers one default group")
if len(groups) == 1:
    g = groups.pop()
    # The inferred group is what the binary enables by default. Go 1.23 enables
    # X25519Kyber768Draft00, but today's clients offer X25519MLKEM768 and so
    # negotiate x25519 with it: check "supported" for every Go version, and
    # "negotiated" where the default is the standard hybrid.
    check(g in sup, f"{service}: the server supports the default local infers ({g})")
    if g == "X25519MLKEM768":
        check(neg.get(target) == g, f"{service}: negotiates X25519MLKEM768")
    else:
        check("X25519MLKEM768" not in sup, f"{service}: no X25519MLKEM768 offered, as local infers")
check(vers == ["TLS1.2", "TLS1.3"], f"{service}: TLS 1.2 and 1.3 by default")
configured = sorted({f["algorithm"] for f in local["findings"] if f["protocol"] == service
                     and f["category"] == "protocol-version"})
check(configured == ["TLS1.2", "TLS1.3"], f"{service}: local reports TLS 1.2 and 1.3 ({configured})")
if service == "caddy":
    certs = [f for f in local["findings"] if f["protocol"] == "file" and "/caddy/certificates/" in f["target"]]
    check(bool(certs), "caddy: local reads the certificate Caddy issued itself")
sys.exit(0 if all(ok) else 1)
PY

wait_port() {
    for i in $(seq 1 30); do ss -ltn | grep -q ":$1 " && return 0; sleep 1; done
    echo "fact: nothing listens on $1"
    return 1
}

FAILED=0

if command -v caddy >/dev/null; then
    echo "== caddy"
    echo "fact: caddy $(caddy version 2>&1 | head -1)"
    mkdir -p /etc/caddy
    cat > /etc/caddy/Caddyfile <<'EOF'
{
    admin off
    skip_install_trust
}

localhost:8443 {
    tls internal
    respond "ok"
}
EOF
    HOME=/root caddy run --config /etc/caddy/Caddyfile >"$WORK/caddy.log" 2>&1 &
    wait_port 8443 || true
    sleep 2
    "$PC" scan -q --delay 0 -f json -o "$WORK/scan-caddy.json" localhost:8443 || true
    "$PC" local -q -f json -o "$WORK/local-caddy.json" || true
    "$WORK/venv/bin/python" "$WORK/check.py" "$WORK/scan-caddy.json" "$WORK/local-caddy.json" \
        caddy tls://localhost:8443 || FAILED=1
    pkill -x caddy || true
fi

mkdir -p /etc/traefik/certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj /CN=localhost \
    -keyout /etc/traefik/certs/site.key -out /etc/traefik/certs/site.crt 2>/dev/null
cat > /etc/traefik/traefik.yml <<'EOF'
entryPoints:
  websecure:
    address: ":8444"
providers:
  file:
    filename: /etc/traefik/dynamic.yml
log:
  level: ERROR
EOF
cat > /etc/traefik/dynamic.yml <<'EOF'
http:
  routers:
    all:
      rule: "PathPrefix(`/`)"
      entryPoints: [websecure]
      service: noop@internal
      tls: {}
tls:
  certificates:
    - certFile: /etc/traefik/certs/site.crt
      keyFile: /etc/traefik/certs/site.key
EOF

for TV in $TRAEFIK_VERSIONS; do
    echo "== traefik $TV"
    BASE="https://github.com/traefik/traefik/releases/download/$TV"
    TAR="traefik_${TV}_linux_amd64.tar.gz"
    if ! curl -fsSL -o "$WORK/$TAR" "$BASE/$TAR" \
            || ! curl -fsSL -o "$WORK/sums-$TV.txt" "$BASE/traefik_${TV}_checksums.txt"; then
        echo "FAIL traefik $TV: release not downloadable"
        FAILED=1
        continue
    fi
    if ! (cd "$WORK" && grep " $TAR\$" "sums-$TV.txt" | sha256sum -c -); then
        FAILED=1
        continue
    fi
    rm -f "$WORK/traefik"
    tar -xzf "$WORK/$TAR" -C "$WORK" traefik
    install -m 0755 "$WORK/traefik" /usr/local/bin/traefik
    echo "fact: traefik $(traefik version 2>&1 | grep -iE '^(version|go version)' | tr -s ' ' | paste -sd ';' -)"
    traefik --configFile=/etc/traefik/traefik.yml >"$WORK/traefik-$TV.log" 2>&1 &
    wait_port 8444 || true
    sleep 1
    "$PC" scan -q --delay 0 -f json -o "$WORK/scan-$TV.json" localhost:8444 || true
    "$PC" local -q -f json -o "$WORK/local-$TV.json" || true
    "$WORK/venv/bin/python" "$WORK/check.py" "$WORK/scan-$TV.json" "$WORK/local-$TV.json" \
        traefik tls://localhost:8444 || FAILED=1
    pkill -x traefik || true
    for i in $(seq 1 10); do ss -ltn | grep -q ":8444 " || break; sleep 1; done
done

[ "$FAILED" = 0 ] || exit 1
echo "integration-web: all checks passed"
