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
| `target` | string | `tls://host:port`, `ssh://host:port`, `file:///path`, `host://localhost` |
| `protocol` | string | `tls`, `ssh`, `sshd`, `nginx`, `apache`, `haproxy`, `openssl`, `file`, `host` |
| `category` | string | `key-exchange`, `certificate`, `signature`, `host-key`, `protocol-version`, `cipher`, `library`, `note` |
| `algorithm` | string | canonical name, e.g. `X25519MLKEM768`, `ECDSA-secp256r1`, `OpenSSL-3.0.13` |
| `role` | string | `negotiated`, `in-use`, `chain`, `configured`, `default`, `overridden`, `installed`, `supported` |
| `level` | string | `L0`, `L1`, `L2`, `L3` or `INFO` |
| `family` | string | `classic`, `lattice`, `hybrid-lattice`, `hash`, `code`, `hybrid-code`, `symmetric`, `protocol`, `unknown` |
| `score` | number | priority, higher first; comparable within one run |
| `note` | string | short explanation in the report language |
| `recommendation` | string | suggested action in the report language, may be empty |
| `detail` | object | protocol-specific extras (certificate subject, config line, server rank, banner, ...). Keys may be added at any time |

`note` and `recommendation` follow `--lang`. Everything else is
language-neutral, so consoles should key on `level`, `category`, `family` and
`algorithm`.
