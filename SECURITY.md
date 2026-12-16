# Security Policy

PQC Compass is a security tool that parses data sent by servers it does not
control, so we take vulnerabilities in it seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Preferred: use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on
<https://github.com/ForexRobotics/pqc-compass/security/advisories>.

Alternatively, email **security@forexrobotics.jp** with:

- a description of the issue and its impact,
- steps to reproduce (a minimal PoC if possible),
- the PQC Compass version (`pqc-compass --version`) and OS.

Please **start the subject line with `[VULN]`** (for example
`[VULN] crash on a crafted certificate`). security@ receives a lot of spam, so
mail without this tag gets no automatic acknowledgement and is only reviewed
in batches later.

We aim to acknowledge reports within **5 business days** and to agree a
disclosure timeline with you. We support coordinated disclosure and will credit
reporters who wish to be named.

## Scope

In scope: the PQC Compass code itself. For example:

- a malicious TLS or SSH server that makes the scanner crash, hang past its
  timeout, exhaust memory, or write outside the requested output file;
- a crafted configuration or certificate file that does the same during
  `pqc-compass local` or `pqc-compass files`;
- anything that causes private key material or secrets to be read or written
  into a report;
- a misclassification that labels quantum-vulnerable cryptography as safe
  (for example L1 reported as L2 or L3). Please report these privately too,
  because users rely on the levels.

Out of scope: weaknesses in the systems PQC Compass reports on (that is what
it is for), and vulnerabilities in `cryptography`, `PyYAML` or Python itself;
please report those upstream.

## Verifying a release

Every release on PyPI is built and uploaded by the `publish.yml` workflow in
this repository via Trusted Publishing (OIDC; no stored PyPI token), and PyPI
records a signed provenance attestation for each file. To check that a file
you are about to install came from this repository's workflow:

```sh
python3 -m venv /tmp/sc && /tmp/sc/bin/pip install pypi-attestations
/tmp/sc/bin/pypi-attestations verify pypi \
  --repository https://github.com/ForexRobotics/pqc-compass \
  pypi:pqc_compass-X.Y.Z-py3-none-any.whl
```

Replace `X.Y.Z` with the version. The same check can be run for the sdist
(`pypi:pqc_compass-X.Y.Z.tar.gz`).

Release hygiene on the repository side:

- release tags (`v*`) cannot be deleted or moved;
- `main` only changes through pull requests that pass CI;
- workflow actions are pinned to full commit SHAs;
- release tags are created by the `release-tag.yml` workflow when a
  `release/X.Y.Z` pull request is merged, only after the branch name,
  `pyproject.toml`, `src/pqc_compass/__init__.py` and the CHANGELOG all say
  `X.Y.Z`;
- PyPI uploads come only from the `pypi` environment, which accepts `v*` tags
  only.

## Supported versions

During the `0.x` series, only the latest released version receives security
fixes.
