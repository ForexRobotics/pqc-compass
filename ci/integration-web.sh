#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
#
# Live test of the Go-based web servers in a disposable container: the distro's
# own Caddy (where the distro has one) and Traefik's official release binary.
# Neither config sets curves, so each must negotiate the default of the Go
# version its binary was built with, and `pqc-compass local` must infer that
# same group from the binary's build info. The "fact:" lines record what the
# Caddy/Traefik plugins rest on.
#
# Installs packages and starts servers as root: refuses to run outside CI unless
# PQC_COMPASS_INTEGRATION_LOCAL=1 is set (use a throwaway machine).
set -eu

SRC="${1:-$(pwd)}"
TRAEFIK_VERSION="${TRAEFIK_VERSION:-v3.4.0}"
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
    apt-get install -y -q curl ca-certificates openssl python3 python3-venv iproute2 \
        >"$WORK/apt.log" 2>&1 || { tail -40 "$WORK/apt.log"; exit 1; }
    if ! apt-get install -y -q caddy >"$WORK/apt-caddy.log" 2>&1; then
        echo "fact: this release has no caddy package; Caddy checks skipped"
    fi
fi

. /etc/os-release
echo "fact: os: $PRETTY_NAME"

TARGETS=""
if command -v caddy >/dev/null; then
    echo "fact: $(caddy version 2>&1 | head -1)"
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
    TARGETS="$TARGETS localhost:8443"
fi

echo "== traefik $TRAEFIK_VERSION"
BASE="https://github.com/traefik/traefik/releases/download/$TRAEFIK_VERSION"
TAR="traefik_${TRAEFIK_VERSION}_linux_amd64.tar.gz"
curl -fsSL -o "$WORK/$TAR" "$BASE/$TAR"
curl -fsSL -o "$WORK/sums.txt" "$BASE/traefik_${TRAEFIK_VERSION}_checksums.txt"
(cd "$WORK" && grep " $TAR\$" sums.txt | sha256sum -c -)
tar -xzf "$WORK/$TAR" -C "$WORK" traefik
install -m 0755 "$WORK/traefik" /usr/local/bin/traefik
echo "fact: $(traefik version 2>&1 | grep -iE '^(version|go version)' | tr -s ' ' | paste -sd ';' -)"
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
traefik --configFile=/etc/traefik/traefik.yml >"$WORK/traefik.log" 2>&1 &
TARGETS="$TARGETS localhost:8444"

for i in $(seq 1 30); do
    ss -ltn | grep -q ":8444 " && { ! command -v caddy >/dev/null || ss -ltn | grep -q ":8443 "; } && break
    sleep 1
done

echo "== install pqc-compass"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$SRC"
PC="$WORK/venv/bin/pqc-compass"

echo "== scan and local"
# shellcheck disable=SC2086
"$PC" scan -q --delay 0 -f json -o "$WORK/scan.json" $TARGETS || true
"$PC" local -q -f json -o "$WORK/local.json" || true

"$WORK/venv/bin/python" - "$WORK/scan.json" "$WORK/local.json" <<'PY'
import json, sys
scan, local = (json.load(open(p)) for p in sys.argv[1:3])
neg = {f["target"]: f["algorithm"] for f in scan["findings"]
       if f["role"] == "negotiated" and f["category"] == "key-exchange"}
sup, vers = {}, {}
for f in scan["findings"]:
    if f["role"] == "supported" and f["category"] == "key-exchange":
        sup.setdefault(f["target"], []).append(f["algorithm"])
    if f["role"] == "supported" and f["category"] == "protocol-version":
        vers.setdefault(f["target"], []).append(f["algorithm"])
for t in sorted(set(neg) | set(sup)):
    print(f"fact: {t} negotiates {neg.get(t)}; groups {sorted(sup.get(t, []))}; versions {sorted(vers.get(t, []))}")
for e in scan["errors"]:
    print(f"fact: scan error: {e}")
ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)
for service, target in (("caddy", "tls://localhost:8443"), ("traefik", "tls://localhost:8444")):
    inferred = [f for f in local["findings"] if f["protocol"] == service and f["category"] == "key-exchange"
                and f["role"] == "default"]
    if service == "caddy" and not inferred and target not in neg:
        print("fact: no Caddy here")
        continue
    for f in inferred:
        print(f"fact: local infers {f['algorithm']} for {f['target']} from {f['detail'].get('inferred_from')}")
    check(target in neg, f"{service}: TLS handshake observed")
    check(len({f["algorithm"] for f in inferred}) == 1, f"{service}: local infers one default group")
    if inferred:
        check(neg.get(target) == inferred[0]["algorithm"],
              f"{service}: negotiates the group local infers from the Go version ({inferred[0]['algorithm']})")
    check(sorted(vers.get(target, [])) == ["TLS1.2", "TLS1.3"], f"{service}: TLS 1.2 and 1.3 by default")
    configured = sorted(f["algorithm"] for f in local["findings"] if f["protocol"] == service
                        and f["category"] == "protocol-version")
    check(set(configured) == {"TLS1.2", "TLS1.3"}, f"{service}: local reports TLS 1.2 and 1.3 ({configured})")
caddy_certs = [f for f in local["findings"] if f["protocol"] == "file" and "/caddy/certificates/" in f["target"]]
if any(f["protocol"] == "caddy" for f in local["findings"]):
    check(bool(caddy_certs), "caddy: local reads the certificate Caddy issued itself")
print(f"fact: local services {sorted({f['protocol'] for f in local['findings']})}")
sys.exit(0 if all(ok) else 1)
PY
echo "integration-web: all checks passed"
