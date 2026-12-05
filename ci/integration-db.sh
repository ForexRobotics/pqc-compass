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
FAILED=0
WORK="$(mktemp -d)"
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
if [ -n "${CI:-}" ]; then
    # Containers have no init: keep package scripts from starting services
    # (this script starts them itself).
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
    apt-get update -q >/dev/null
    if ! apt-get install -y -q postgresql redis-server mosquitto ssl-cert openssl \
            python3 python3-venv procps iproute2 >"$WORK/apt.log" 2>&1; then
        tail -40 "$WORK/apt.log"
        exit 1
    fi
    # MySQL 8.0's package setup fails in containers on Ubuntu 22.04/24.04; its
    # facts there come from a full VM instead. Carry on without it.
    if ! apt-get install -y -q default-mysql-server >"$WORK/apt-mysql.log" 2>&1; then
        echo "fact: default-mysql-server could not be set up in this container; MySQL checks skipped"
        # purge the half-installed packages too: a leftover mysqld binary plus
        # option files would rightly look like an installed MySQL to `local`
        dpkg --purge --force-remove-reinstreq default-mysql-server mysql-server \
            mysql-server-8.0 mysql-server-core-8.0 mysql-common >/dev/null 2>&1 || true
        rm -rf /etc/mysql
        command -v mysqld >/dev/null && echo "fact: mysqld still present after purge"
        touch "$WORK/no-mysql"
    fi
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
if [ -e "$WORK/no-mysql" ]; then MYD=true
elif command -v mariadbd >/dev/null; then MYD=mariadbd; else MYD=mysqld; fi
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
# (its own throwaway certificate: the system snakeoil key must stay private)
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 1 \
    -keyout "$WORK/redis.key" -out "$WORK/redis.crt" >/dev/null 2>&1
chmod 644 "$WORK/redis.key"
redis-server --port 0 --tls-port 6380 --tls-cert-file "$WORK/redis.crt" \
    --tls-key-file "$WORK/redis.key" --tls-auth-clients no \
    --daemonize yes --save "" >/dev/null 2>&1 || echo "fact: redis TLS instance did not start (built without TLS?)"

echo "== Mosquitto"
echo "fact: $(mosquitto -h 2>&1 | head -1)"
# a TLS listener with a throwaway certificate, in the distro's own conf.d
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 1 \
    -keyout /etc/mosquitto/certs/pqc-test.key -out /etc/mosquitto/certs/pqc-test.crt >/dev/null 2>&1
chown mosquitto /etc/mosquitto/certs/pqc-test.* 2>/dev/null || chmod 644 /etc/mosquitto/certs/pqc-test.*
printf 'listener 8883\ncertfile /etc/mosquitto/certs/pqc-test.crt\nkeyfile /etc/mosquitto/certs/pqc-test.key\n' \
    > /etc/mosquitto/conf.d/pqc-test.conf
# the stock config of 2.0.11 writes a pid file and a log under directories a
# container has not created
mkdir -p /run/mosquitto /var/log/mosquitto
chown mosquitto /run/mosquitto /var/log/mosquitto 2>/dev/null || true
mosquitto -c /etc/mosquitto/mosquitto.conf -d || echo "fact: mosquitto did not start"
sleep 1
ss -ltn | grep -q ":8883 " || { echo "fact: mosquitto is not listening on 8883"; tail -5 /var/log/mosquitto/mosquitto.log 2>/dev/null; }

for i in $(seq 1 30); do
    ss -ltn 2>/dev/null | grep -q ":5432 " && { [ -e "$WORK/no-mysql" ] || ss -ltn | grep -q ":3306 "; } && break
    sleep 2
done

echo "== install pqc-compass"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$SRC"
PC="$WORK/venv/bin/pqc-compass"

echo "== scan"
"$PC" scan -q --delay 0 -f json -o "$WORK/scan.json" \
    postgres://127.0.0.1 mysql://127.0.0.1 rediss://127.0.0.1:6380 mqtts://127.0.0.1:8883 || true
"$PC" local -q -f json -o "$WORK/local.json" || true
"$PC" plan -q --local postgres://127.0.0.1 mysql://127.0.0.1 --lang en -o "$WORK/plan.md" || true

"$WORK/venv/bin/python" - "$WORK/scan.json" "$WORK/local.json" "$([ -e "$WORK/no-mysql" ] && echo skip)" <<'PY'
import json, sys
scan, local = (json.load(open(p)) for p in sys.argv[1:3])
skip_mysql = len(sys.argv) > 3 and sys.argv[3] == "skip"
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
scan["errors"] = [e for e in scan["errors"] if not (skip_mysql and e.startswith("mysql://"))]
ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)
check("postgres://127.0.0.1:5432" in neg, "PostgreSQL: TLS handshake observed via SSLRequest")
my_err = [e for e in scan["errors"] if e.startswith("mysql://")]
if not skip_mysql:
    check("mysql://127.0.0.1:3306" in neg or any("does not offer TLS" in e for e in my_err),
          "MySQL/MariaDB: TLS handshake observed, or the server says it has no TLS")
if my_err:
    print("fact: MySQL/MariaDB ships with TLS off here")
# Mosquitto sets no groups: it must negotiate OpenSSL's default, and `local`
# must infer that same default for the TLS listener.
ossl = next((f["algorithm"] for f in local["findings"] if f["algorithm"].startswith("OpenSSL-")), "")
want = "X25519MLKEM768" if tuple(int(x) for x in ossl[8:].split(".")[:2]) >= (3, 5) else "x25519"
check(neg.get("mqtts://127.0.0.1:8883") == want, f"Mosquitto negotiates OpenSSL's default group ({want})")
check(sorted(vers.get("mqtts://127.0.0.1:8883", [])) == ["TLS1.2", "TLS1.3"], "Mosquitto: TLS 1.2 and 1.3 by default")
inferred = [f["algorithm"] for f in local["findings"] if f["protocol"] == "mosquitto"
            and f["category"] == "key-exchange" and f["target"].endswith("#listener-8883")]
check(inferred == [want], f"local infers {want} for the Mosquitto listener (got {inferred})")
services = {f["protocol"] for f in local["findings"]}
print(f"fact: local services {sorted(services)}")
sys.exit(0 if all(ok) else 1)
PY
echo "== plan"
grep '^### ' "$WORK/plan.md" || true
# every server here listens on loopback only, so the plan must not touch them
if grep -qE '^### .*(PostgreSQL|MySQL|MariaDB|Redis)' "$WORK/plan.md"; then
    echo "FAIL plan has a database action although every database is loopback-only"; FAILED=1
else
    echo "PASS plan leaves loopback-only databases alone"
fi

echo "== experiment: X25519MLKEM768 in PostgreSQL's group setting"
if runuser -u postgres -- psql -tAc "SHOW ssl_groups" >/dev/null 2>&1; then
    SETTING=ssl_groups; VALUE="X25519MLKEM768:X25519:prime256v1"
else
    SETTING=ssl_ecdh_curve; VALUE="X25519MLKEM768"
fi
runuser -u postgres -- psql -qc "ALTER SYSTEM SET $SETTING = '$VALUE'" >/dev/null 2>&1 || echo "fact: ALTER SYSTEM SET $SETTING failed"
pg_ctlcluster "$PGV" main reload >/dev/null 2>&1 || true
sleep 2
echo "fact: postgresql $PGV after $SETTING = '$VALUE': SHOW $SETTING -> $(runuser -u postgres -- psql -tAc "SHOW $SETTING" 2>&1)"
grep -hiE "ecdh|ssl_groups|curve|group" /var/log/postgresql/postgresql-$PGV-main.log 2>/dev/null | tail -3 | sed 's/^/fact: postgresql log: /' || true
"$PC" scan -q --delay 0 -f json -o "$WORK/pgexp.json" postgres://127.0.0.1 || true
OSSL=$(openssl version | awk '{print $2}')
"$WORK/venv/bin/python" - "$WORK/pgexp.json" "$SETTING" "$OSSL" <<'PY' || FAILED=1
import json, sys
d = json.load(open(sys.argv[1]))
setting, ossl = sys.argv[2], sys.argv[3]
neg = [f["algorithm"] for f in d["findings"] if f["role"] == "negotiated" and f["category"] == "key-exchange"]
print(f"fact: with {setting} set to include X25519MLKEM768 (OpenSSL {ossl}), postgres negotiates {neg} errors={d['errors']}")
has_mlkem = tuple(int(x) for x in ossl.split(".")[:2] if x.isdigit()) >= (3, 5)
if setting == "ssl_groups" and has_mlkem:
    ok = neg == ["X25519MLKEM768"]
    print(("PASS " if ok else "FAIL ") + "PostgreSQL 18: ssl_groups with X25519MLKEM768 negotiates it (plan: postgresql-pq-groups)")
    sys.exit(0 if ok else 1)
if setting == "ssl_ecdh_curve":
    ok = "X25519MLKEM768" not in neg
    print(("PASS " if ok else "FAIL ") + "PostgreSQL <=17: no X25519MLKEM768 via ssl_ecdh_curve (plan: postgresql-upgrade-18)")
    sys.exit(0 if ok else 1)
PY
runuser -u postgres -- psql -qc "ALTER SYSTEM RESET $SETTING" >/dev/null 2>&1 || true
pg_ctlcluster "$PGV" main reload >/dev/null 2>&1 || true
[ "$FAILED" = 0 ] && echo "integration-db: all checks passed"
exit "$FAILED"
