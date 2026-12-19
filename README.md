# Cakka Crypto Guard

An open-source, local-first cryptographic asset discovery toolkit from Cakka Security.

**Version: v0.1.0-alpha.2 developer preview.** Inventory public X.509 certificates, discover cryptographic metadata from explicitly authorised TLS and SSH endpoints, and combine local JSON snapshots into a unified inventory. Local directory discovery is available on Linux and macOS. This preview is intended for controlled evaluations and community feedback. It is not a comprehensive cryptographic audit, a compliance attestation, a validated CBOM generator or an assessment of an organisation's overall quantum readiness.

## Who it is for

IT and security teams in companies and civil-society organisations anywhere — including Finland, Myanmar and beyond — can use the software free of charge under Apache-2.0. It is especially designed for smaller or resource-constrained teams that do not have an enterprise cryptographic inventory platform. Community use does not require an account or paid service. Organisations can optionally engage Cakka Security for scoped professional assessments, interpretation, remediation planning and training.

## Getting started

Install the versioned developer preview from its GitHub release tag (available once the release is published).  New to cryptographic inventory? Start with the practical use cases and a small authorised pilot.

Requires Python 3.11–3.13. Installation may require network access to obtain the Python dependency. Scans are local except for explicitly authorised TLS or SSH connections; no vendor account is needed.

```bash
git clone --branch v0.1.0-alpha.2 https://github.com/cakkasec/cakka-crypto-guard.git
cd cakka-crypto-guard
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows PowerShell, instead:
# .venv\Scripts\Activate.ps1
python -m pip install .
crypto-guard --version
crypto-guard --help
```

Try the [offline quick-start](docs/QUICKSTART.md) and [synthetic examples](examples/README.md) before collecting real data. The alpha is distributed from GitHub source, not PyPI. Python 3.11–3.13 are covered by CI on Linux, macOS and Windows; local directory discovery is Linux/macOS only.

Inspect a public certificate file (one PEM or DER X.509 certificate, maximum 1 MiB):

```bash
crypto-guard certificate /path/to/public-certificate.crt
```

Single-endpoint authorised TLS discovery. Observe one TLS service that you are authorised to assess:

```bash
crypto-guard tls example.com --port 443 --authorized
```

The example host is a placeholder for your own permitted target. Do not use the tool against systems without permission. The TLS connection uses the operating system/Python trust configuration, hostname verification, a cooperative shared connection deadline and at most four address attempts (system DNS resolution may exceed the deadline), and the runtime's secure TLS defaults. Failed connections are reported as unsuccessful observations, not proof of insecurity. It does not enumerate every protocol, cipher, certificate chain or key establishment algorithm.

Observe one SSH-2 service that you are authorised to assess (Stage 1: advertised transport metadata only, no authentication, key exchange or host-key verification):

```bash
crypto-guard ssh example.com --port 22 --authorized
```

The raw SSH server version banner is omitted by default to minimise infrastructure fingerprinting. Pass `--include-banner` only if explicitly needed and treat the output as more sensitive. Stage 1 reports **advertised** `SSH_MSG_KEXINIT` algorithm lists and protocol extension indicators (`ext-info-s`, `kex-strict-s-v00@openssh.com`), not negotiated algorithms, host key sizes or verified server identity.

Run extended verified TLS discovery (`0.2-tls-extended`) with optional bounded TLS 1.2/1.3 probes (no insecure fallback, no TLS 1.0/1.1 probing):

```bash
crypto-guard tls-extended example.com --port 443 --probe-versions --probe-ciphers --authorized
```

Both TLS commands refuse TLS key logging configuration and require certificate and hostname verification. Extended TLS resolves the target once, pins all probes to the baseline socket address while preserving SNI/hostname verification, enforces `MAX_BASELINE_CONNECT_ATTEMPTS=4`, `MAX_TOTAL_CONNECT_ATTEMPTS=12`, and `MAX_TOTAL_PROBES=12` under a shared monotonic deadline, and stops immediately if baseline verification fails.

Discover public X.509 certificate metadata in an explicitly selected local directory on Linux or macOS (Phase 1C-A1, `0.2-local-certificates`):

```bash
crypto-guard certificates-local /path/to/public-certs --authorized --confirm-local
crypto-guard certificates-local /path/to/public-certs --authorized --confirm-local --recursive --include-paths
```

Supply an absolute real path without symlink components. On macOS, use `cd /path/to/public-certs && pwd -P` to obtain the real path (for example `/private/var/...` rather than `/var/...`). Phase 1C-A1 supports Linux and macOS only using descriptor-relative no-follow traversal (`dir_fd`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`); Windows and unsupported runtimes fail safely before traversal. Resource limits: 1,000 entries, 500 open attempts, depth 4 (recursive), 1 MiB/file, 32 MiB aggregate read, 100 certs/bundle, 500 parse attempts/occurrences, 30s cooperative work budget, and 1,792 KiB serialized output. `--include-paths` emits validated relative paths in raw output only and is always stripped during inventory ingestion and `shareable` export.

Merge operator-selected collector JSON snapshots offline into a unified `0.2-inventory` view:

```bash
crypto-guard inventory reports/cert.json reports/tls.json reports/ssh.json --profile local
crypto-guard inventory reports/cert.json reports/tls.json --profile shareable --scope "Internal pilot"
```

The `shareable` profile builds an allowlisted export with fresh random export-local identifiers across all six collections, pseudonymises unknown/vendor algorithm names, and omits hostnames, IPs, banners, fingerprints, free text, URLs, declared scope descriptions, ports and all timestamps including certificate validity dates. Collection ordering uses fresh random export IDs only. Shareable outputs remain potentially sensitive and are not guaranteed anonymous. Offline JSON imports never confer independent verification or authentication status. Their findings and observation confidence are labelled imported claims, and SSH algorithm classifications are recomputed from the supplied advertised lists.

The tool writes JSON to standard output. Redirect it only to an approved, access-controlled location:

```bash
crypto-guard certificate public-certificate.crt > reports/my-inventory.json
```

Create the reports directory yourself first. Inventory data is sensitive. Do not commit real reports, certificates or keys to GitHub.

## Project documents

- [Project charter](docs/CHARTER.md)
- [Technical architecture and threat model](docs/ARCHITECTURE.md)
- [Development roadmap](docs/ROADMAP.md)
- [Offline quick-start](docs/QUICKSTART.md)
- [Use cases](docs/USE_CASES.md)
- [Release notes](CHANGELOG.md)
- [Privacy](PRIVACY.md)
- [Vulnerability reporting](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Optional professional services

For organisations that want assistance with authorised discovery, validation, risk prioritisation, management reporting, remediation and future post-quantum migration planning, contact **hello@cakkasecurity.org**. Services are scoped and priced separately. There is no requirement to buy support.

## Licence

Apache License 2.0. See [LICENSE](LICENSE). Third-party dependencies retain their respective licences.
