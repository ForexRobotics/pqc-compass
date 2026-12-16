# AGENTS.md: a guide for AI assistants working on PQC Compass

If you are an AI coding assistant (Claude Code, Cursor, Aider, or similar) and
a human has pointed you at this repository, welcome. This file tells you what
PQC Compass is, why it exists, and how to contribute changes that a human will
be glad to merge. Read it before you plan or edit anything.

## The project's other docs (read these too)

- **[README.md](README.md)**: what PQC Compass does and how to run it.
- **[CONTRIBUTING.md](CONTRIBUTING.md)**: how to add a rule, a probe or a config
  parser, ready-to-use prompts for AI agents, the CLA, and the dev loop.
  **If you read one more file, make it this one.**
- **[CLA.md](CLA.md)**: the Contributor License Agreement you accept by
  opening a PR.
- **[SECURITY.md](SECURITY.md)**: how to report a vulnerability in PQC Compass
  privately.
- **[docs/json-schema.md](docs/json-schema.md)**: the JSON output contract.
  Other tools depend on it.

## Why this project exists (please read)

Every organisation has to move its public-key cryptography to post-quantum
algorithms, and the first step is always the same: find out where the
vulnerable crypto is. Defenders who could do that work by hand are scarce.
Attackers, meanwhile, can record encrypted traffic today and decrypt it later.

PQC Compass makes that first step cheap and repeatable. It also tracks a risk
most inventories miss. The standard PQ algorithms (ML-KEM, ML-DSA) rest on
structured lattices, and since November 2026 the long-term confidence in those
is lower. So the tool also shows where an organisation depends on lattices
alone, and where it already has diversity (hash-based signatures, code-based
KEMs).

If you believe in that, you are explicitly invited to help: bring your ideas
and your tokens. A human sets direction and reviews every change. This project
is **human-directed, AI-built**.

## What PQC Compass is (and is not)

PQC Compass is a **read-only inventory tool**. It observes TLS and SSH
handshakes on targets the user lists, reads local configuration and public
certificates, classifies every algorithm with a rules file, and writes Markdown,
JSON and CycloneDX CBOM reports.

It is **not** a vulnerability scanner, an exploitation tool, a network sweeper
or a configuration manager. It never changes anything.

## Hard rules (non-negotiable: a PR that breaks these will be rejected)

1. **Observe handshakes only.** Network probes may send only what an ordinary
   client sends during a handshake: TLS ClientHello, SSH version banner, and
   for mail the plaintext STARTTLS opening (`EHLO` + `STARTTLS`, `a1 STARTTLS`,
   `STLS`), for PostgreSQL the 8-byte `SSLRequest`, and for MySQL/MariaDB the
   32-byte SSL request packet (no user name, no password), and for OPC UA
   the discovery exchange every client starts with (`HEL`, `OPN` with
   SecurityPolicy None, `GetEndpoints`, `CLO`: no session, no
   `CreateSession`/`ActivateSession`, no node read or written). Never
   complete authentication, send exploit payloads, brute-force, fuzz, or
   simulate downgrade or denial-of-service attacks.
2. **Only the targets the user names.** No CIDR expansion, port sweeps or
   host discovery. Keep the default delay between probes. `--workers` runs
   different hosts in parallel; one host never sees two probes at once.
3. **Never read or emit private key material.** Local scanning reads
   configuration and public certificates only. Reports may contain algorithm
   names, key sizes, subjects and fingerprints, but never keys or secrets.
4. **Read-only.** Nothing in PQC Compass changes the host it runs on or the
   hosts it probes.
5. **Judgements belong in the rules file, not in code.** Algorithm levels and
   advice live in `src/pqc_compass/rules/default.yaml`. A PR that changes a
   level must cite its source (an RFC, an IANA registry entry, a NIST
   publication, or a peer-reviewed paper). **Do not invent codepoints, OIDs,
   algorithm names or security claims.**
6. **No new runtime dependencies** without explicit human approval. The only
   ones are `cryptography` (certificate parsing) and `PyYAML` (rules).
7. **Python 3.10+.** `ruff check .` and `pytest` must pass.
8. **The JSON output is a contract.** Adding a field is fine. Renaming or
   removing one needs a `schema_version` bump and a CHANGELOG entry
   (see [docs/json-schema.md](docs/json-schema.md)).
9. Every change is **human-reviewed** and needs **CLA agreement + a signed-off
   commit** (`git commit -s`).

## How the code is laid out

- `src/pqc_compass/model.py`: `Observation` (what was seen) and `Finding`
  (what the rules made of it).
- `src/pqc_compass/probes/tls.py`: raw ClientHello builder and
  ServerHello/HelloRetryRequest parser. One group per probe, empty `key_share`.
- `src/pqc_compass/probes/starttls.py`: the exchange that precedes a ClientHello
  on mail ports (SMTP/IMAP/POP3 STARTTLS) and databases (PostgreSQL SSLRequest,
  MySQL/MariaDB SSL request).
- `src/pqc_compass/probes/opcua.py`: OPC UA discovery over opc.tcp (Hello,
  OpenSecureChannel with SecurityPolicy None, GetEndpoints, Close): security
  policy, mode, SecurityLevel and certificate of each endpoint.
- `src/pqc_compass/probes/ssh.py`: banner exchange and KEXINIT parser, plus
  the OpenSSH 10 client order used to work out the negotiated KEX.
- `src/pqc_compass/probes/certs.py`: X.509 description (key type and size,
  signature algorithm, PQ OIDs) and certificate file scanning.
- `src/pqc_compass/probes/keystores.py`: certificates from JKS/JCEKS and
  PKCS#12. It walks the structure itself so that key entries and key bags are
  skipped unread (hard rule 3); only the certificate part of a PKCS#12 file is
  ever decrypted. Keep it that way: do not switch to a library call that loads
  the private key.
- `src/pqc_compass/plugins/`: one module per service (`sshd`, `nginx`, `apache`,
  `haproxy`, `caddy`, `traefik`, `openssl_cnf`, `postfix`, `dovecot`, `postgresql`, `mysql`, `redis`, `mosquitto`, `openvpn`,
  `strongswan`, `wireguard`, ...), each defining `PLUGIN = Plugin(...)` and found
  automatically. `plugins/base.py` has the `Plugin` fields and shared helpers
  (TLS directive parser, include tracing). Default paths cover Ubuntu/Debian,
  Alpine and RHEL.
- `src/pqc_compass/probes/configs.py`: `pqc-compass local` itself: runs the
  plugins, marks files that are never included as `unused`, reads the OS and
  the installed OpenSSL/OpenSSH, and adds each service's built-in default key
  exchange when its configuration sets none.
- `src/pqc_compass/rules/`: the YAML rules and the engine (levels, scores,
  per-target posture).
- `src/pqc_compass/plan.py` and `src/pqc_compass/rules/actions.yaml`: `pqc-compass plan`.
  The code decides which action applies to which findings; the YAML holds what
  to say (steps, effort, risk) and the distro releases verified in CI. Only
  name an upgrade target whose OpenSSL/OpenSSH you have seen on that distro's
  own packages.
- `src/pqc_compass/output/`: JSON, CycloneDX 1.6 CBOM, Markdown (en/ja/de), plan.
- `src/pqc_compass/cli.py`: `scan`, `local`, `files`.
- `tests/servers/tls/main.go`: a Go TLS test server (hybrid / classic /
  TLS 1.2-only) used by `ci/integration.sh`. `ci/integration-mail.sh` runs stock
  Postfix and Dovecot and re-checks the facts the mail advice rests on;
  `ci/integration-db.sh` does the same for PostgreSQL, MySQL/MariaDB, Redis and
  Mosquitto; `ci/integration-web.sh` runs Caddy and Traefik and checks the group
  they negotiate against the Go default `local` infers from their binaries;
  `ci/integration-opcua.sh` probes an OPC UA test server
  (`tests/servers/opcua/server.py`, asyncua, CI-only) with every security policy.

## Your workflow

Before writing code, make sure the issue is assigned to the human you work
for (or ask them to comment on it and get it assigned): an issue with another
assignee is already being worked on. See "Before you start" in
[CONTRIBUTING.md](CONTRIBUTING.md).

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
# ... make your change ...
ruff check .
pytest -q
pqc-compass local                      # smoke
git commit -s -m "Add <thing>"         # sign-off required
```

Then open a PR. Treat your own output as a draft from a new contributor: read
it before you submit. Don't invent findings, and don't replace working code
with stubs.
