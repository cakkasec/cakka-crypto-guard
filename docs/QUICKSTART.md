# Quick-start: developer preview

The alpha is for controlled testing, not an assurance of security or compliance.

## Install from the release tag

The following commands apply once the versioned release tag is published.

Install Python 3.11, 3.12 or 3.13 and Git. The installation can contact package repositories to obtain build tools and the cryptography dependency.

```bash
git clone --branch v0.1.0-alpha.2 https://github.com/cakkasec/cakka-crypto-guard.git
cd cakka-crypto-guard
python -m venv .venv
```

Activate the environment on Linux/macOS with `source .venv/bin/activate`, or in Windows PowerShell with `.venv\Scripts\Activate.ps1`. If activation is restricted by local policy, run the environment's Python and crypto-guard executables directly rather than weakening that policy.

```bash
python -m pip install .
crypto-guard --version
crypto-guard --help
```

The version should be `0.1.0a2`. See [README](../README.md) for all discovery commands.

## Try a safe offline example

No certificate store, live service or organisational data is required.

```bash
crypto-guard inventory examples/synthetic-local-certificates.json --profile local
crypto-guard inventory examples/synthetic-local-certificates.json --profile shareable
```

The first command produces a unified inventory with a synthetic RSA certificate asset and two observations (a directory scan summary and a certificate occurrence). The second produces a privacy-minimised inventory with newly randomised graph IDs. Offline imports are marked as unverified collector claims. A classical quantum-vulnerable signal describes the public-key family and does not establish that the organisation is vulnerable or that migration is complete.

## Collect with permission

- Use the certificate command only with explicitly selected public X.509 files. Never supply private keys or secret containers.
- Use tls, tls-extended or ssh only for a single endpoint you have explicit permission to assess. Replace the README placeholder hostname with your authorised target.
- On Linux/macOS, the certificates-local command accepts an absolute local directory. Both --authorized and --confirm-local are required. Recursive discovery must be requested separately. Omit --include-paths unless necessary.
- Save snapshots only in an access-controlled folder. Merge collector snapshots with the inventory command. Treat all outputs, including shareable output, as potentially sensitive.

## Interpret results

Read status, observation_completeness, coverage_summary, provenance and individual findings together. A partial observation, unsupported feature, failed connection or zero findings cannot establish that an asset is secure. SSH Stage 1 reports advertised algorithms without authenticating or negotiating them. Extended TLS probes use verified connections only; the runtime may not expose chain or key-establishment details.

## Report issues

Use synthetic examples for public issues and contributions. Never upload real infrastructure inventories or private information. Follow [SECURITY.md](../SECURITY.md) for security issues and [PRIVACY.md](../PRIVACY.md) for data-handling guidance.
