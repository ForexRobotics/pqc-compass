# JSON output (`-f json`)

The JSON report is a stable interface for consoles, SIEMs and other tools.
`schema_version` changes only when a field is renamed, removed or changes
meaning. Adding fields does not bump it, so consumers must ignore fields they
do not know.

Current version: **1**

```jsonc
{
  "schema_version": 1,
  "tool": {"name": "pqc-compass", "version": "0.1.0"},
  "generated": "2026-12-04T10:00:00+00:00",        // UTC, ISO 8601
  "summary": {"L1": 12, "L2": 3, "INFO": 7},        // count per level; absent levels are omitted
  "posture": {
    "tls://example.com:443": {
      "key_exchange": "L2",      // level of what a modern client negotiates (or the first configured group)
      "authentication": "L1",    // certificate or host key in use
      "overall": "L1",           // worst of the above, installed libraries, and any L0 option
      "weak_options": []         // L0 algorithms that are merely enabled (downgrade risk)
    }
  },
  "findings": [ /* sorted by score, highest first */ ],
  "errors": ["tls://10.0.0.9:443: connect: timed out"]
}
```

## `findings[]`

| Field | Type | Meaning |
| --- | --- | --- |
| `target` | string | `tls://host:port`, `ssh://host:port`, mail (`smtp://`, `submission://`, `smtps://`, `imap://`, `imaps://`, `pop3://`, `pop3s://`), databases (`postgres://`, `mysql://`, `mariadb://`, `rediss://`), `mqtts://`, `opc.tcp://host:port` (OPC UA), `file:///path` (a Mosquitto listener is `file:///path#listener-<port>`, a Caddy site `#site-<address>` or JSON server `#server-<name>`, a Traefik TLS option `#tlsoption-<name>`), `host://localhost` |
| `protocol` | string | `tls` (any TLS endpoint, mail included), `ssh`, `opcua`, a service plugin's name (`sshd`, `nginx`, `apache`, `haproxy`, `openssl`, `postfix`, `dovecot`, `postgresql`, `mysql`, `mariadb`, `redis`, `valkey`, ...), `file`, `host` |
| `category` | string | `key-exchange`, `certificate`, `signature`, `host-key`, `protocol-version`, `cipher`, `library`, `note`, `security-policy` (OPC UA: one per endpoint, `algorithm` = the policy name such as `Basic256Sha256` or `None`; `detail.security_mode`, `detail.security_level`, `detail.user_tokens`, `detail.endpoint_url`, `detail.application_uri`; the endpoint a client would pick, highest SecurityLevel among SignAndEncrypt, has `role` `negotiated`), `security-mode` (OPC UA endpoint that signs without encrypting, `mode-Sign`), `validity` (an expired certificate, `algorithm` = `expired YYYY-MM-DD`, or one expiring soon, `expires YYYY-MM-DD`: within a third of its lifetime, at most 30 days, so 30 for a 90-day certificate and 21 for a 64-day one; `detail.days_left`, `detail.lifetime_days`) |
| `algorithm` | string | canonical name, e.g. `X25519MLKEM768`, `ECDSA-secp256r1`, `OpenSSL-3.0.13` |
| `role` | string | `negotiated`, `in-use`, `chain`, `configured`, `default`, `overridden`, `unused`, `local-only` (the service listens on loopback only), `chain` (a CA certificate a server sends or a fullchain file holds), `installed`, `supported` |
| `level` | string | `L0`, `L1`, `L2`, `L3` or `INFO` |
| `family` | string | `classic`, `lattice`, `hybrid-lattice`, `hash`, `code`, `hybrid-code`, `symmetric`, `protocol`, `validity`, `unknown` |
| `score` | number | priority, higher first; comparable within one run |
| `note` | string | short explanation in the report language |
| `recommendation` | string | suggested action in the report language, may be empty |
| `detail` | object | protocol-specific extras (certificate subject, config line, server rank, banner, ...). Keys may be added at any time |

## Plan JSON (`pqc-compass plan -f json`)

The same top-level fields as a report (`schema_version`, `tool`, `generated`,
`summary`, `posture`, `findings`, `errors`), so a plan file can be passed to the
next run as `--previous`, plus:

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `"plan"` |
| `lang` | string | the `--lang` the texts were written in (`en`, `ja`, `de`) |
| `actions[]` | array | ordered: `kind` `fix` first by value, then `watch` |
| `actions[].id` | string | stable identifier from `rules/actions.yaml`, e.g. `os-upgrade-for-pq` |
| `actions[].variant` | string | which service the steps are written for: `postfix`, `nginx`, `apache`, `dovecot`, `openssl`, ..., or `generic`. One `id` can appear once per variant (TLS 1.0/1.1 in Postfix and in nginx are two actions) |
| `actions[].title`, `why`, `steps` | string | Markdown, in the `--lang` language (`lang` above) |
| `actions[].verify` | string[] | checks to run afterwards, same language |
| `actions[].i18n` | object | the same four texts in every language, `{"en": {"title", "why", "steps", "verify"}, "ja": {...}, "de": {...}}`; JSON output only. A language whose text is missing is left out (the console then falls back to `title` etc.) |
| `actions[].effort`, `risk` | string | codes `low`, `medium`, `high`, never translated |
| `actions[].score` | number | ordering value |
| `actions[].after` | string or null | id of an action that must be done first |
| `actions[].targets`, `findings` | array | what the action addresses |
| `progress` | object or null | with `--previous`: `before` / `after` counts per level, `resolved`, `new`, `improved`; `null` without `--previous`, or when that file cannot be read (the reason is then in `errors`) |

### Action ids other tools rely on

Action ids are part of the contract: renaming or removing one needs a
`schema_version` bump and a CHANGELOG entry, like a field. These ids carry a
deadline and are read by integrations such as
[kevward](https://github.com/ForexRobotics/kevward) (its daily report shows the
earliest date):

| `id` | Deadline it carries |
| --- | --- |
| `renew-certificate` | certificate expiry; the dates are in `findings[]` with `category` `validity` (`detail.not_after`) |
| `replace-p256-ca-chain` | 2027-03-15, Chrome stops trusting chains with an ECDSA P-256 CA key |

`tests/test_contract.py` fails if either id disappears from `rules/actions.yaml`.

These `id` + `variant` pairs are what kevward's remediation (applied from FR
Security Centre) is tied to; they are kept like the ids above:

| `id` | `variant` | What it does |
| --- | --- | --- |
| `disable-legacy-tls` | `postfix` | Postfix: refuse TLS 1.0 and 1.1 (`smtpd_tls_protocols` and `smtpd_tls_mandatory_protocols` = `>=TLSv1.2`) |
| `postfix-pq-curves` | `generic` | Postfix: put X25519MLKEM768 first in `tls_eecdh_auto_curves` |
| `enable-pq-groups` | `nginx` | nginx: put X25519MLKEM768 first in `ssl_ecdh_curve`, or remove the line so OpenSSL 3.5's default applies |

`tests/test_actions_i18n.py` fails if any of these pairs stops being produced
for a Postfix + nginx host, or if a command in `steps` differs between
languages.

### Language of the action texts

`title`, `why`, `steps` and `verify` follow `--lang`, like `note` and
`recommendation` in `findings[]`; every action has en, ja and de texts. Values
taken from the host (versions, file paths, line numbers, domain names) are the
same in every language. Commands and configuration lines are in backticks and
are never translated, except a `<placeholder>` the reader replaces
(`<your-domain>`, `<自分のドメイン>`). With `-f json`, `i18n` carries all three
languages, so a console can follow its own language instead of the host's.

### Running it from another tool

`pqc-compass plan --local -f json -q -o FILE` is safe to run unattended as root
with a minimal environment (`PATH`, `LANG`, `HOME`): exit status 0 means the
report was written, whatever it found (add `--fail-on` only if you want a
non-zero status for findings). It writes nothing but `-o`, and does not use
`HOME` itself; the service tools it asks for effective settings (`postconf`,
`doveconf`, `mysqld`/`mariadbd --verbose --help`) only read their own
configuration, which for MySQL includes `$HOME/.my.cnf` when present.

`note` and `recommendation` follow `--lang`. Everything else is
language-neutral, so consoles should key on `level`, `category`, `family` and
`algorithm`.
