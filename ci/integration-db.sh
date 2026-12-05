#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
#
# Live database test in a disposable container: install the distro's own
# PostgreSQL, MySQL or MariaDB (default-mysql-server) and Redis, record their TLS
# defaults, start them, and check what `pqc-compass scan` and `local` see.
# The printed "fact:" lines are what the database rules and plan advice rest on.
#
# Installs packages and starts servers as root: refuses to run outside CI unless
# PQC_COMPASS_INTEGRATION_LOCAL=1 is set (use a throwaway machine).
set -eu

SRC="${1:-$(pwd)}"
if [ "${CI:-}" != "true" ] && [ "${PQC_COMPASS_INTEGRATION_LOCAL:-}" != "1" ]; then
    echo "refusing to run outside CI (set PQC_COMPASS_INTEGRATION_LOCAL=1 on a throwaway host)" >&2
    exit 1
fi
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
WORK="$(mktemp -d)"
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
if [ -n "${CI:-}" ]; then
    apt-get update -q >/dev/null
    apt-get install -y -q postgresql default-mysql-server redis-server ssl-cert openssl \
        python3 python3-venv procps >/dev/null
fi

. /etc/os-release
echo "fact: os: $PRETTY_NAME"
echo "fact: $(openssl version)"

echo "== PostgreSQL"
PGV="$(ls /usr/lib/postgresql | sort -n | tail -1)"
echo "fact: postgresql $PGV"
runuser -u postgres -- /usr/lib/postgresql/$PGV/bin/postgres --describe-config 2>/dev/null \
    | awk -F'\t' '$1 ~ /^ssl(_min_protocol_version|_max_protocol_version|_ecdh_curve|_groups)?$/ || $1=="listen_addresses" {print "fact: postgresql default " $1 " = " $5}'
grep -hE "^\s*(ssl|ssl_[a-z_]+|listen_addresses)\s*=" /etc/postgresql/$PGV/main/postgresql.conf \
    | sed 's/^/fact: postgresql distro config: /'
pg_ctlcluster "$PGV" main start || true

echo "== MySQL / MariaDB"
if command -v mariadbd >/dev/null; then MYD=mariadbd; else MYD=mysqld; fi
echo "fact: $($MYD --version)"
$MYD --verbose --help 2>/dev/null | grep -E "^(tls-version|ssl|ssl-cert|bind-address|require-secure-transport|ssl-curves|tls-groups) " \
    | sed 's/  */ = /' | sed 's/^/fact: mysql default /' || true
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld 2>/dev/null || true
(service mariadb start || service mysql start || ($MYD --user=mysql >/dev/null 2>&1 &)) >/dev/null 2>&1 || true

echo "== Redis"
echo "fact: $(redis-server --version | cut -d' ' -f1-3)"
grep -hE "^\s*(bind|port|tls-port|protected-mode)\b" /etc/redis/redis.conf | sed 's/^/fact: redis distro config: /'
redis-server /etc/redis/redis.conf --daemonize yes >/dev/null 2>&1 || true
# a second instance with TLS on 6380, to see what Redis negotiates when TLS is on
make-ssl-cert generate-default-snakeoil --force-overwrite >/dev/null 2>&1 || true
chmod 644 /etc/ssl/private/ssl-cert-snakeoil.key 2>/dev/null || true
redis-server --port 0 --tls-port 6380 --tls-cert-file /etc/ssl/certs/ssl-cert-snakeoil.pem \
    --tls-key-file /etc/ssl/private/ssl-cert-snakeoil.key --tls-auth-clients no \
    --daemonize yes --save "" >/dev/null 2>&1 || echo "fact: redis TLS instance did not start (built without TLS?)"

for i in $(seq 1 30); do
    ss -ltn 2>/dev/null | grep -q ":3306 " && ss -ltn | grep -q ":5432 " && break
    sleep 2
done

echo "== install pqc-compass"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$SRC"
PC="$WORK/venv/bin/pqc-compass"

echo "== scan"
"$PC" scan -q --delay 0 -f json -o "$WORK/scan.json" \
    postgres://127.0.0.1 mysql://127.0.0.1 rediss://127.0.0.1:6380 || true
"$PC" local -q -f json -o "$WORK/local.json" || true
"$PC" plan -q --local postgres://127.0.0.1 mysql://127.0.0.1 --lang en -o "$WORK/plan.md" || true

"$WORK/venv/bin/python" - "$WORK/scan.json" "$WORK/local.json" <<'PY'
import json, sys
scan, local = (json.load(open(p)) for p in sys.argv[1:3])
neg = {f["target"]: f["algorithm"] for f in scan["findings"]
       if f["role"] == "negotiated" and f["category"] == "key-exchange"}
sup = {}
for f in scan["findings"]:
    if f["category"] == "key-exchange" and f["role"] == "supported":
        sup.setdefault(f["target"], []).append(f["algorithm"])
vers = {}
for f in scan["findings"]:
    if f["category"] == "protocol-version" and f["role"] == "supported":
        vers.setdefault(f["target"], []).append(f["algorithm"])
for t in sorted(set(neg) | set(sup)):
    print(f"fact: {t} negotiates {neg.get(t)}; groups {sorted(sup.get(t, []))}; versions {sorted(vers.get(t, []))}")
for e in scan["errors"]:
    print(f"fact: scan error: {e}")
ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)
check("postgres://127.0.0.1:5432" in neg, "PostgreSQL: TLS handshake observed via SSLRequest")
check("mysql://127.0.0.1:3306" in neg, "MySQL/MariaDB: TLS handshake observed via SSLRequest packet")
services = {f["protocol"] for f in local["findings"]}
print(f"fact: local services {sorted(services)}")
sys.exit(0 if all(ok) else 1)
PY
echo "== plan"
grep '^### ' "$WORK/plan.md" || true
echo "integration-db: all checks passed"
