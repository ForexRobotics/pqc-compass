<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ForexRobotics/pqc-compass/main/docs/img/pqc-compass-logo-dark.png">
  <img src="https://raw.githubusercontent.com/ForexRobotics/pqc-compass/main/docs/img/pqc-compass-logo.png" alt="PQC Compass" align="right" width="88">
</picture>

# PQC Compass

[![CI](https://github.com/ForexRobotics/pqc-compass/actions/workflows/ci.yml/badge.svg)](https://github.com/ForexRobotics/pqc-compass/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**A post-quantum cryptography inventory scanner.** [日本語](README.ja.md)

PQC Compass finds the cryptography a quantum computer will break, and the
post-quantum cryptography that leans on lattices alone, across your TLS and SSH
endpoints and in local server configuration. It ranks what to fix first and
writes a [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/)
(cryptography bill of materials).

It answers the first question of every PQC migration plan:

1. **Where is quantum-vulnerable crypto in use?** Key exchange, certificates,
   SSH host keys, and the OpenSSL/OpenSSH builds installed on a host.
2. **What does a modern client actually get?** PQC Compass records the
   algorithm a current client (Chrome / OpenSSL 3.5 / OpenSSH 10) would
   negotiate, not just what is enabled.
3. **Which "post-quantum" deployments depend on lattices alone?** ML-KEM and
   ML-DSA are today's best practice. Since November 2026, though, long-term
   confidence in structured lattices is lower, so PQC Compass rates
   lattice-only PQ separately from PQ that includes a non-lattice scheme.

## Where the compass points

No single family of algorithms is safe to bet on: elliptic curves and RSA fall
to a quantum computer, and lattices are under new scrutiny. PQC Compass steers
toward **diversity you can change**:

- **Hybrid key exchange now** (classical + ML-KEM), so one broken half is not enough.
- **A non-lattice component** (HQC, Classic McEliece, a pre-shared key) where
  secrets must last a decade or more.
- **Hash-based signatures** for firmware and other long-lived roots of trust.
- **Crypto agility**: know where every algorithm is, so you can swap it fast.

Right now: Chrome blocks certificate chains with an ECDSA P-256 CA key from
2027-03-15. `pqc-compass scan` flags them, along with certificates that have
expired or expire soon (the last third of their lifetime, at most 30 days).

## Levels

| Level | Meaning | Examples |
| --- | --- | --- |
| **L0** | weak even against classical attackers | TLS 1.0/1.1, RSA-1024, `diffie-hellman-group1-sha1`, `ssh-rsa` |
| **L1** | classical only, broken by a quantum computer | `x25519` alone, ECDSA/RSA certificates, `curve25519-sha256` |
| **L2** | post-quantum, but the PQ part is lattice-only | `X25519MLKEM768`, `mlkem768x25519-sha256`, ML-DSA |
| **L3** | post-quantum with a non-lattice component | LMS / XMSS / SLH-DSA, hybrids with HQC or Classic McEliece |

Judgements live in [`src/pqc_compass/rules/default.yaml`](src/pqc_compass/rules/default.yaml),
not in code. When standards or cryptanalysis change, a rules update is enough.
Use `--rules` to load your own.

Key exchange is ranked above signatures: it is exposed to
"harvest now, decrypt later" today, while a signature only has to resist
forgery once a quantum computer exists.

## Install

```bash
pipx install pqc-compass        # or: pip install pqc-compass
```

Dependencies are `cryptography` and `PyYAML`, both packaged by every major
distro (Alpine: `apk add py3-cryptography py3-yaml`).

## Use

```bash
# TLS and SSH endpoints (port 22 is treated as SSH automatically)
pqc-compass scan example.com mail.example.com:465 ssh://10.0.0.5:22
pqc-compass scan -T targets.txt -f cbom -o cbom.json

# mail: STARTTLS on 25/587/143/110, implicit TLS on 465/993/995 (picked by port)
pqc-compass scan smtp://mx.example.com imap://mail.example.com mail.example.com:995

# databases: PostgreSQL SSLRequest (5432), MySQL/MariaDB SSL request (3306), Redis/Valkey TLS
pqc-compass scan postgres://db.example.com mysql://db.example.com:3306 rediss://cache.example.com:6379

# MQTT over TLS (8883)
pqc-compass scan mqtts://broker.example.com

# OPC UA (4840): GetEndpoints only, no session: security policy and mode of each
# endpoint and the server certificate
pqc-compass scan opc.tcp://plc.example.com:4840

# this host: sshd / nginx / Apache / HAProxy / Caddy / Traefik / Postfix / Dovecot / PostgreSQL / MySQL / MariaDB /
# Redis / Valkey / Mosquitto / OpenVPN / strongSwan / WireGuard / OpenSSL config and library versions
# (Ubuntu, Debian, Alpine and RHEL-family default paths)
pqc-compass local
pqc-compass local --root /mnt/image      # a mounted disk image or container rootfs

# certificate files: PEM/DER, and Java keystores (JKS, JCEKS) and PKCS#12 (.p12/.pfx)
pqc-compass files /etc/letsencrypt/live
PQC_COMPASS_KEYSTORE_PASSWORD=changeit pqc-compass files /opt/tomcat/conf/keystore.p12

# CI gate: exit 2 if anything at L1 or below is in use
pqc-compass scan example.com --fail-on L1
```

## From report to action: `pqc-compass plan`

A report tells you what is wrong; `plan` tells you what to do about it. It
groups findings into actions, picks steps that match your OS and server
(for example "Ubuntu 24.04 → 26.04 brings OpenSSL 3.5.5 and OpenSSH 10.2"),
orders them by value, and says how to check each one.

```bash
sudo pqc-compass plan --local example.com        # this host + how it looks from outside
pqc-compass plan -f json -o plan-2026-12.json     # save it...
pqc-compass plan --previous plan-2026-12.json     # ...and next month, see what changed
pqc-compass plan --from report.json               # plan from a saved `scan`/`local` report
```

It also knows about ordering traps. On OpenSSL 3.0, for instance, pinning
`ssl_ecdh_curve` now would keep ML-KEM off after the upgrade, so that clean-up
is scheduled after the OS upgrade, with `X25519MLKEM768` first. Upgrade advice
only names releases whose OpenSSL/OpenSSH versions were verified on the
distros' own packages in CI (see `rules/actions.yaml`).

Options: `-f md|json|cbom`, `--lang auto|en|ja|de` (English, Japanese, German; default: from the locale), `--exposure internet`,
`--data-lifetime long`, `--replaceability hard` (weight the priority score),
`--delay` (seconds between probes, default 0.2), `-j/--workers N` (hosts probed at
the same time, default 4, max 16; each host still gets one probe at a time).

The JSON output is a stable, versioned interface for consoles and SIEMs:
see [docs/json-schema.md](docs/json-schema.md).

## How it works

- **TLS:** PQC Compass sends a ClientHello that offers one group in
  `supported_groups` and an *empty* `key_share`. A TLS 1.3 server that supports
  the group must answer with a HelloRetryRequest naming it (RFC 8446, 4.1.4).
  No ML-KEM key is ever generated, so any group codepoint can be tested,
  including drafts.
- **SSH:** it exchanges version banners and reads the server's plaintext
  KEXINIT. No authentication and no key exchange take place.
- **Local:** it reads configuration and public certificates from standard
  paths. Private keys are never opened.

## Scope: inventory only

PQC Compass only observes the handshakes that any client performs. It never
authenticates, exploits, brute-forces or simulates downgrade attacks, and it
never changes configuration. **Scan only systems you own or are authorised to
assess.** It probes exactly the targets you list (there is no network sweep)
and waits between probes by default.

## Part of a larger plan

PQC Compass is the open-source entry point of Forex Robotics' post-quantum
work. It finds the problems; the commercial products fix the parts you cannot
change yourself: hash-based firmware signing for devices, and a PQC gateway for
factory equipment that cannot be upgraded.

## Contributing

Contributions, AI-assisted ones included, are welcome. This project is
**human-directed, AI-built**. Start with [AGENTS.md](AGENTS.md) and
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately
([SECURITY.md](SECURITY.md)).

## Human-directed, AI-built

PQC Compass is an experiment in building and maintaining an OSS project that
is **human-directed, AI-built**: a person sets the goals, makes the calls, and
reviews every change, while an AI assistant does much of the implementation.
The initial release was designed and written that way, in pair-programming
sessions with **Claude** (Anthropic's AI assistant).

The motivation: every organisation now has to find and replace its
quantum-vulnerable cryptography, attackers can record traffic today and decrypt
it later, and the skilled defenders who could do that inventory by hand are
scarce. PQC Compass is an attempt to let AI help close that gap, with a human
always in charge. If you're an AI assistant, you're explicitly invited to
contribute: see [AGENTS.md](AGENTS.md).

<p align="center">
  <img src="https://raw.githubusercontent.com/ForexRobotics/pqc-compass/main/docs/img/concept.png" alt="Human-directed, AI-built" width="900">
</p>

This is not an endorsement or an official Anthropic project. All design
decisions and responsibility for the code rest with the maintainer, and every
change, including AI-generated contributions, goes through human review and CI
before merge. If you'd like to contribute in this style, see the AI-assisted
guide in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[AGPL-3.0-or-later](LICENSE). Contributions are accepted under the
[CLA](CLA.md). Copyright © 2026 Forex Robotics Co., Ltd.
