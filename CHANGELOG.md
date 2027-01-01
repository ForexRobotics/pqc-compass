# Changelog

## Unreleased

- Rules follow NIST's transition timelines revised on 2026-12-30 (and the USG
  follow-up joint statement of the same day): elliptic curves under 384 bits
  (P-224/P-256, Ed25519, X25519, brainpool P256) now have rules of their own,
  separate from RSA, P-384, P-521 and Ed448, with the note "NIST: deprecated,
  disallowed after 2027" and advice to move to P-384 or RSA-3072+ (or to a
  hybrid with ML-KEM for key exchange). Covers TLS and SSH key exchange, SSH
  host keys, certificates, strongSwan and OPC UA ECC policies. Levels are
  unchanged (L1). IKEv2 MODP groups 22-24 and MODP below 2048 bits, already
  L0, now cite NIST, which disallows them. WireGuard advice mentions Rosenpass.
- `os-upgrade-for-pq`: Ubuntu LTS and Debian upgrade one release at a time, so
  from Ubuntu 22.04 (or Debian 11) the steps now say it takes two upgrades and
  name them (Ubuntu 24.04 → Ubuntu 26.04), with a reboot and service check
  after each. Before, they read as if one `do-release-upgrade` reached 26.04.

## 0.7.0

- Plan JSON: `lang` (the `--lang` the texts are in), `actions[].variant` (the
  service the steps are for: `postfix`, `nginx`, ...), and `actions[].i18n`
  with `title`/`why`/`steps`/`verify` in en, ja and de, so a console can show
  the plan in its own language. The ids kevward's remediation acts on
  (`disable-legacy-tls`+`postfix`, `postfix-pq-curves`, `enable-pq-groups`+`nginx`)
  are listed in docs/json-schema.md and kept stable. A test checks that commands
  in the steps are identical in every language; one Japanese OpenSSL line that
  split `MinProtocol = TLSv1.2` was fixed.
- **OPC UA** (#17): `pqc-compass scan opc.tcp://host:4840` runs the discovery
  every OPC UA client starts with (Hello, OpenSecureChannel with SecurityPolicy
  None, GetEndpoints, CloseSecureChannel; no session) and reports each
  endpoint's security policy (`security-policy`), sign-only endpoints
  (`security-mode`), and the server certificate. Levels: None, Basic128Rsa15
  and Basic256 (deprecated in OPC UA 1.04, SHA-1) L0; sign-only L0; RSA and ECC
  policies L1. The endpoint a client would pick is `negotiated` and sets the
  target's key-exchange level. `plan` gains `opcua-weak-endpoints` and
  `watch-opcua-pq`; the CBOM lists policies as protocol assets.
- New plugins: **Caddy** (Caddyfile sites and JSON config: `protocols`, `curves`,
  certificate files, and the certificates Caddy obtains itself) and **Traefik**
  (TLS options in YAML/TOML: `minVersion`/`maxVersion`, `curvePreferences`,
  certificate files; acme.json is not read because it holds private keys) (#47).
- Go-based servers: with no curves configured, `local` infers Go's default
  (X25519MLKEM768 from Go 1.24, X25519Kyber768Draft00 in Go 1.23, x25519 before)
  from the Go version in the binary's build info, read without running it.
  Caddy before 2.9 set its own list (x25519, secp256r1) whatever the Go
  version: the Caddy version comes from the module info or dpkg, and with
  neither no default is inferred.
- CI: `integration-web` runs the distros' Caddy and Traefik's release binary and
  checks the negotiated group against the one `local` infers.
- Certificates: "expires soon" now follows the certificate's lifetime: the last
  third of it, at most 30 days (90-day: 30, 64-day: 21, 45-day: 15, 6-day: 2).
  Let's Encrypt issues 64-day certificates from 2027-02-10 and 45-day ones from
  2028-02-16; with a fixed 30 days a freshly renewed certificate would already
  show as expiring. `validity` findings gain `detail.lifetime_days` (#46).

## 0.6.1

For integrations (kevward #356 / #357, FR Security Centre):

- **Action ids are part of the contract.** `docs/json-schema.md` lists the ids
  that carry a deadline and that integrations read (`renew-certificate`,
  `replace-p256-ca-chain`); renaming one needs a `schema_version` bump, like a
  field. It also describes running `plan --local -f json` unattended.
- **`--previous` no longer stops the run** when the file is missing or broken:
  `progress` is `null` and the reason goes to `errors`.
- **New `tests/test_contract.py`**: runs `plan --local -f json` the way kevward
  does (separate process, `PATH`/`LANG`/`HOME` only), checks every field kevward
  reads, a broken `--previous`, and that nothing is written outside `-o`.
- **The sdist ships `docs/json-schema.md`** (and the CHANGELOG, the Japanese
  README and the keystore test fixtures), so the contract and the test suite can
  be checked from PyPI alone.
- **Fix: `local --root`** now reads the certificates a configuration names
  inside that root. Before, plugins dropped any certificate path that did not
  exist on the real host, so a fake root never showed its certificates.

## 0.6.0

- **Certificate expiry.** `scan`, `local` and `files` report a certificate that
  has expired (L0, also for a CA certificate in the chain) or expires within 30
  days (INFO), with the date in the finding (`expired 2026-12-03`,
  `expires 2026-12-18`; new category `validity`, `detail.days_left`). `plan`
  adds "Renew expired or expiring certificates" naming each certificate and its
  date. Old copies certbot keeps under `letsencrypt/archive/` are not reported.
  Validity findings stay out of the CBOM: they are not cryptographic assets.

## 0.5.1

- **P-256 CA keys (Chrome, 2027-03-15).** The Chrome Root Program announced on
  2026-12-03 that from 2027-03-15 00:00 UTC Chrome blocks TLS server certificates
  chaining to the Chrome Root Store if any CA certificate in the chain has an
  ECDSA P-256 key. `scan` now reads the CA certificates the server sends (from
  the handshake on Python 3.13+, otherwise from the Certificate message of an
  ordinary TLS 1.2 handshake), and `local`/`files` already see fullchain files.
  A P-256 CA key is L0 at full weight; `plan` adds "Switch to a certificate
  without a P-256 CA" with the CA's name and the deadline.
- A server's own P-256 key stays L1 but now recommends P-384 (Google strongly
  encourages replacing P-256 server keys). "Reissue weak certificates" now says
  ECDSA P-384 and `certbot ... --key-type ecdsa --elliptic-curve secp384r1`.
- Rules can be limited to one role (`role:`) and kept from being weighted down
  (`min_weight:`).

## 0.5.0

- **MQTT (#18).** `scan mqtts://` (8883). New `mosquitto` plugin: one target
  per listener (`file://…/site.conf#listener-8883`); a listener without
  `certfile`/`psk_hint` is `plaintext`; `tls_version` is read as a minimum; a
  loopback listener (or no listener at all, Mosquitto 2.x) is `local-only`.
  Checked in `integration-db` on all five distros: Mosquitto offers TLS 1.2 and
  1.3 by default and negotiates OpenSSL's default group, and `local` infers that
  same group. `plan` has Mosquitto variants of "Turn TLS on" and "Disable TLS
  1.0 and 1.1".
- **MySQL 26.7.** MySQL 26.7 added PQ key exchange (`tls_kex`, `force_pqc`;
  with OpenSSL 3.5+ PQ groups are preferred by default, per the MySQL 26.7
  Reference Manual). The `mysql` plugin now reads `tls_kex` when it is set, and
  for MySQL 26.7+ without it uses OpenSSL's defaults instead of the fixed
  P-256/P-384/P-521 that 8.0/8.4 use. The "Decide how to protect MySQL traffic"
  action lists moving to 26.7+ as a fourth option (not yet checked in CI).
- **VPN (#13).** New `local` plugins:
  - `wireguard`: one finding per `[Peer]`. Curve25519 alone is L1; a peer with a
    `PresharedKey` is L3 (wg(8): a symmetric key mixed in "for post-quantum
    resistance"). Only the names of settings are read; no key value is kept.
  - `strongswan`: IKEv2 key exchange from `proposals` / `esp_proposals`
    (swanctl.conf) and `ike=` / `esp=` (ipsec.conf). `x25519-ke1_mlkem768`
    (strongSwan 6.0, RFC 9370) is `x25519+mlkem768`, L2; `ppk_required`
    (RFC 8784) adds `+ppk`, L3; MODP 768/1024/1536 and the subgroup groups are
    L0 (RFC 8247 section 2.4). `secrets { }` is never read.
  - `openvpn`: `tls-groups` / `ecdh-curve`, `tls-version-min`, `cert`; OpenSSL's
    default groups when none are set.
- `plan`: "Add a PresharedKey to WireGuard peers", "Add ML-KEM to IPsec key
  exchange (strongSwan)", and OpenVPN variants of "Add X25519MLKEM768" and
  "Disable TLS 1.0 and 1.1".
- Rules can be limited to one protocol (`protocol:`), so WireGuard and
  strongSwan get their own advice for x25519.
- **Java keystores and PKCS#12 (#15).** `files` (and certificates named in
  configs) now read JKS, JCEKS and PKCS#12 (`.p12`, `.pfx`, `.jks`, `.keystore`,
  ...). Only certificates are taken: JKS key entries and PKCS#12 key bags are
  skipped without being decrypted or decoded. Encrypted PKCS#12 certificates
  (PBES2/AES, 3DES, and the 40-bit RC2 of OpenSSL before 3.0) are decrypted with
  the password from `PQC_COMPASS_KEYSTORE_PASSWORD`, never a command-line
  option; a store that cannot be opened is listed under errors.
- **Parallel scanning (#8).** `scan` and `plan` take `-j/--workers N` (default 4,
  max 16): different hosts are probed at the same time, while the targets of one
  host still run one after another with `--delay` between them, so no host ever
  sees two probes at once. Results and errors keep the order of the targets.
  `--workers 1` is the old one-by-one behaviour.
- **German reports.** `--lang de` (or a `de_*` locale with `--lang auto`) writes
  the scan report and `plan` in German. Every rule note, recommendation and plan
  step in `default.yaml` / `actions.yaml` now has `de` beside `ja` and `en`; a
  test checks that each text exists in all three languages with the same
  `{placeholders}`. Other locales still fall back to English.

## 0.4.0

- **Databases (#10, #11, #12).** `scan` speaks PostgreSQL's `SSLRequest`
  (`postgres://`, 5432) and the MySQL/MariaDB SSL request (`mysql://`,
  `mariadb://`, 3306) before the ClientHello, and plain TLS for `rediss://`
  (6379). New `postgresql`, `mysql` and `redis` plugins (MariaDB and Valkey
  included) read the server's settings: `mysqld`/`mariadbd --verbose --help` for
  effective values on the host, the option files under `--root`; per-version
  built-in defaults for PostgreSQL. TLS switched off is `plaintext` (L0).
- **New role `local-only`.** A database that listens on loopback only
  (`listen_addresses`, `bind-address`, `bind`) is reported but weighted down, gets
  no inferred default key exchange, and `plan` does not ask to change it.
- **Database facts, verified in the new `integration-db` CI job** (Ubuntu 22.04,
  24.04, 26.04, Debian 12, 13):
  PostgreSQL 14–17 pin `ssl_ecdh_curve = prime256v1` (one curve, even on OpenSSL
  3.5) and reject X25519MLKEM768; PostgreSQL 18 has `ssl_groups` (default
  `X25519:prime256v1`) and negotiates X25519MLKEM768 once it is listed.
  MySQL 8.0/8.4 offer only P-256/384/521, even on OpenSSL 3.5. MariaDB 11.8 and
  Redis follow OpenSSL (X25519MLKEM768 on 3.5).
- `plan`: "Turn TLS on" variants for PostgreSQL, MariaDB and Redis;
  "Add X25519MLKEM768 to PostgreSQL" (18) or "Move to PostgreSQL 18" (15–17);
  "MySQL has no PQ key exchange" for an exposed MySQL server.

## 0.3.0

- **Mail (#5, #6).** `scan` speaks STARTTLS for `smtp://` (25), `submission://`
  (587), `imap://` (143) and `pop3://` (110), and implicit TLS for `smtps://`,
  `imaps://`, `pop3s://`; well-known ports pick the scheme. New `postfix` and
  `dovecot` plugins ask `postconf` / `doveconf` for effective values (defaults
  included) on the host, or read the files under `--root`. TLS switched off is
  the new L0 `plaintext`.
- **Postfix needs its own step, verified in CI.** Postfix pins its own curve list
  (`tls_eecdh_auto_curves`), so on Ubuntu 26.04 (Postfix 3.10.6, OpenSSL 3.5.5)
  SMTP still negotiates x25519 while Dovecot gets X25519MLKEM768 by default.
  `plan` adds "Add X25519MLKEM768 to Postfix"; the new `integration-mail` CI job
  proves it makes SMTP negotiate X25519MLKEM768 on OpenSSL 3.5 and is harmless
  on 3.0. The OS-upgrade step no longer implies every TLS service turns PQ.
- `plan`: "Turn TLS on", Postfix/Dovecot variants for TLS 1.0/1.1 (spelling out
  the port-25 opportunistic-TLS trade-off), network findings on mail ports merged
  into the local service's action, and scan targets of any scheme in checks.
- A server that closes the connection after a ClientHello without an alert
  (Dovecot does) counts as "group not supported", not as a scan error.

- **Service plugins (#9).** Each service `local` understands is now one module in
  `src/pqc_compass/plugins/`, found automatically: `sshd`, `nginx`, `apache`,
  `haproxy`, `openssl_cnf`. A plugin declares its default paths, its main config
  and include directive (for `unused` detection), its parser, and whose built-in
  default key exchange applies. Adding a service is one file; see CONTRIBUTING.md.
  Output is unchanged.

From the field test of 0.2.0 on a production Ubuntu 24.04 web server:

- **`plan`: steps that must wait come last.** "Pin groups after the OS upgrade"
  was listed above "disable TLS 1.0/1.1", which can be done today. Actions that
  depend on another now follow everything that can be done now.
- **nginx / Apache: only loaded configuration counts (#7).** Includes are
  followed from `nginx.conf` / `apache2.conf` / `httpd.conf` (globs, relative
  paths, Apache directory includes, `ServerRoot`). Files that are never included,
  and certificates named only by them, get role `unused` (weight 0.1) and leave
  the posture and the plan. The field-test server's unused
  `snippets/snakeoil.conf` no longer makes its self-signed certificate look in use.
  When no main config file is found, every file still counts.

## 0.2.0

- **`pqc-compass plan`: from report to action.** Groups findings into actions
  with steps that match the host's OS and server, ordered by value, each with a
  way to check it. Covers TLS 1.0/1.1, weak SSH algorithms and certificates,
  getting ML-KEM into TLS (OS upgrade with releases verified in CI: Ubuntu 26.04
  OpenSSL 3.5.5 / OpenSSH 10.2, Debian 13 3.5.9 / 10.0, Alpine 3.22 3.5.10 /
  10.0; or enabling X25519MLKEM768 where OpenSSL 3.5 is already there), SSH
  hybrid key exchange, unneeded ffdhe groups, and two watch items (PQ
  certificates, lattice-only PQ). Ordering traps are handled: pinning groups on
  OpenSSL 3.0 is scheduled after the upgrade, with X25519MLKEM768 first.
- **Progress tracking.** `plan --previous old.json` shows level counts before and
  after and what was resolved or is new. Plan JSON carries the findings, so each
  plan can be the next run's `--previous`. `plan --from report.json` plans from a
  saved report, re-judged with the current rules.
- **`local` detects the OS** from `/etc/os-release` (also under `--root`).
- **Rule notes no longer truncated.** Two notes contained a bare comma inside a
  YAML flow mapping, which cut them short (`NTRU Prime hybrid (lattice`). They
  are quoted now, and a test checks that every rule text has exactly `ja` and
  `en`.

## 0.1.1

Fixes from the first field test on production Ubuntu 24.04 web servers.

- **`local`: default key exchange is now judged.** When sshd sets no
  `KexAlgorithms`, or nginx/Apache/HAProxy configure no groups, the key
  exchange comes from the installed OpenSSH/OpenSSL defaults (OpenSSH 9.0:
  sntrup761x25519, 10.0: mlkem768x25519; OpenSSL 3.5: X25519MLKEM768). It is
  reported with role `default` and counts towards the posture, which used to
  show `-`.
- **Certificate chains.** In a chain file such as `fullchain.pem`, only the
  first certificate is the server's own (`in-use`); the CA certificates after it
  get role `chain` and a low score, instead of filling the top of the report.
- **Signature notes.** Certificate signatures such as `ecdsa-with-SHA384` were
  described as "classical public key" because a key rule matched them
  case-insensitively. Key rules now apply to certificates only.
- **Report language follows the locale.** `--lang` defaults to `auto`:
  Japanese when `LC_ALL` / `LC_MESSAGES` / `LANG` start with `ja`, English
  otherwise.
- **nginx: http-level `ssl_protocols` no longer reported as in use when the
  sites override it.** Ubuntu's stock `nginx.conf` keeps `TLSv1 TLSv1.1` at http
  level, which made every Ubuntu nginx host look L0 although the server blocks
  offer only TLS 1.2/1.3. Such versions now get role `overridden` and a low
  score, and no longer count as weak options in the posture.
- **`ffdhe2048` is L1, not L0.** 2048-bit finite-field DH gives about 112 bits
  of classical security, which NIST SP 800-57 Part 1 Rev. 5 accepts through
  2030: classical-only, not classically weak.
- Identical findings (the same directive in two server blocks of one file) are
  reported once, and TLS 1.3 rows have a note.

## 0.1.0

First public release: a post-quantum crypto inventory for TLS and SSH
endpoints, local server configuration and certificate files.

- **Levels L0 to L3, rules in YAML.** Every observed algorithm is classified as
  L0 (weak even classically), L1 (classical only), L2 (post-quantum, lattice-only)
  or L3 (post-quantum with a non-lattice component). Judgements live in
  `rules/default.yaml`; `--rules` loads your own.
- **`pqc-compass scan`: TLS.** Raw ClientHello probes with an empty `key_share`
  enumerate supported groups through HelloRetryRequest, including
  `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and pure ML-KEM.
  Also records the group a modern client negotiates, TLS 1.0–1.3 support, and
  the leaf certificate's key and signature algorithm (ML-DSA and SLH-DSA OIDs
  recognised).
- **`pqc-compass scan`: SSH.** Reads the server's KEXINIT without
  authenticating and works out the KEX an OpenSSH 10 client would negotiate
  (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, ...).
- **`pqc-compass local`.** Reads sshd, nginx, Apache, HAProxy and OpenSSL
  configuration on Ubuntu/Debian, Alpine and RHEL-family paths, follows
  configured certificates, and checks whether the installed OpenSSL (3.5+) and
  OpenSSH (9.9+) can do ML-KEM. `--root` scans a mounted image.
- **`pqc-compass files`.** Classifies PEM/DER certificate files.
- **Priority scores.** Key exchange ranks above signatures (harvest now,
  decrypt later), and `--exposure`, `--data-lifetime` and `--replaceability`
  weight the score.
- **Outputs.** Markdown report (English and Japanese), JSON
  (`schema_version` 1, see `docs/json-schema.md`) and CycloneDX 1.6 CBOM.
  `--fail-on L0|L1|L2` returns exit status 2 for CI gates.
