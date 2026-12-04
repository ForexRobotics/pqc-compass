#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.
#
# Live mail test: install stock Postfix and Dovecot from the distro, then check
# that STARTTLS (SMTP/IMAP/POP3) and implicit TLS (IMAPS/POP3S) are probed, that
# `local` reads both services, and print the facts the plan's advice relies on
# (versions, Postfix's default curve list, what a modern client negotiates).
#
# Installs packages as root: refuses to run outside CI unless
# PQC_COMPASS_INTEGRATION_LOCAL=1 is set (use a throwaway machine).
set -eu

SRC="${1:-$(pwd)}"
if [ "${CI:-}" != "true" ] && [ "${PQC_COMPASS_INTEGRATION_LOCAL:-}" != "1" ]; then
    echo "refusing to run outside CI (set PQC_COMPASS_INTEGRATION_LOCAL=1 on a throwaway host)" >&2
    exit 1
fi
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
WORK="$(mktemp -d)"

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
if [ -n "${CI:-}" ]; then
    echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
    echo "postfix postfix/mailname string mail.example.test" | debconf-set-selections
    apt-get update -q >/dev/null
    apt-get install -y -q postfix dovecot-imapd dovecot-pop3d python3-venv >/dev/null
    systemctl restart postfix dovecot || true
fi
sleep 2

echo "== facts"
. /etc/os-release && echo "os: $PRETTY_NAME"
openssl version
echo "postfix: $(postconf -h mail_version)"
echo "postfix default tls_eecdh_auto_curves: $(postconf -d -h tls_eecdh_auto_curves)"
echo "postfix effective tls_eecdh_auto_curves: $(postconf -h tls_eecdh_auto_curves)"
echo "postfix default smtpd_tls_protocols: $(postconf -d -h smtpd_tls_protocols)"
echo "dovecot: $(dovecot --version)"
echo "dovecot ssl_min_protocol: $(doveconf -h ssl_min_protocol 2>&1 || true)"
echo "dovecot ssl_curve_list: '$(doveconf -h ssl_curve_list 2>&1 || true)'"

echo "== install pqc-compass"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$SRC"
PC="$WORK/venv/bin/pqc-compass"

echo "== scan"
"$PC" scan -q --delay 0 -f json -o "$WORK/scan.json" \
    smtp://127.0.0.1 imap://127.0.0.1 pop3://127.0.0.1 127.0.0.1:993 127.0.0.1:995
"$PC" local -q -f json -o "$WORK/local.json"
"$PC" plan -q --local smtp://127.0.0.1 imap://127.0.0.1 --lang en -o "$WORK/plan.md"

"$WORK/venv/bin/python" - "$WORK/scan.json" "$WORK/local.json" <<'PY'
import json, sys
scan, local = (json.load(open(p)) for p in sys.argv[1:3])
neg = {f["target"]: f["algorithm"] for f in scan["findings"]
       if f["role"] == "negotiated" and f["category"] == "key-exchange"}
for t in sorted(scan["posture"]):
    print(f"fact: {t} negotiates {neg.get(t)} -> {scan['posture'][t]}")
ok = []
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    ok.append(cond)
for t in ("smtp://127.0.0.1:25", "imap://127.0.0.1:143", "pop3://127.0.0.1:110",
          "imaps://127.0.0.1:993", "pop3s://127.0.0.1:995"):
    check(t in neg, f"{t}: TLS handshake observed")
check(not scan["errors"], f"no scan errors {scan['errors']}")
services = {f["protocol"] for f in local["findings"]}
check({"postfix", "dovecot"} <= services, f"local reads postfix and dovecot ({sorted(services)})")
sys.exit(0 if all(ok) else 1)
PY
echo "== plan"
grep '^### ' "$WORK/plan.md"
grep -q "Add X25519MLKEM768 to Postfix" "$WORK/plan.md" && echo "PASS plan includes the Postfix curve-list step"

echo "== experiment: X25519MLKEM768 in Postfix's tls_eecdh_auto_curves"
# Evidence for the plan's Postfix advice: does putting the hybrid group in
# Postfix's own curve list make SMTP negotiate it? Restored afterwards.
ORIG="$(postconf -h tls_eecdh_auto_curves)"
postconf -e "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1"
postfix reload >/dev/null 2>&1 || true
sleep 2
"$PC" scan -q --delay 0 -f json -o "$WORK/exp.json" smtp://127.0.0.1 || true
OPENSSL_35=$(openssl version | awk '{split($2,v,"."); print (v[1]>3 || (v[1]==3 && v[2]>=5)) ? 1 : 0}')
"$WORK/venv/bin/python" - "$WORK/exp.json" "$OPENSSL_35" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
neg = [f["algorithm"] for f in d["findings"] if f["role"] == "negotiated" and f["category"] == "key-exchange"]
print(f"fact: with X25519MLKEM768 first in tls_eecdh_auto_curves, smtp negotiates {neg} errors={d['errors']}")
# The plan's "Add X25519MLKEM768 to Postfix" advice rests on this: it must work on
# OpenSSL 3.5+, and be harmless (x25519 still works) below it.
want = "X25519MLKEM768" if sys.argv[2] == "1" else "x25519"
ok = neg == [want] and not d["errors"]
print(("PASS " if ok else "FAIL ") + f"Postfix advice holds: negotiates {want}")
sys.exit(0 if ok else 1)
PY
grep -h "warning.*\(curve\|group\|eecdh\)" /var/log/mail.log 2>/dev/null | tail -3 | sed 's/^/fact: postfix log: /' || true
journalctl -u postfix --no-pager -n 50 2>/dev/null | grep -i "warning.*\(curve\|group\|eecdh\)" | tail -3 | sed 's/^/fact: postfix journal: /' || true
postconf -e "tls_eecdh_auto_curves = $ORIG"
postfix reload >/dev/null 2>&1 || true
echo "integration-mail: all checks passed"
