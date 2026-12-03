# Changelog

## Unreleased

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
