# Release notes

## v0.1.0-alpha.1

First developer preview of Cakka Crypto Guard. Apache-2.0, local-first, no account or telemetry.

### Included

- Public X.509 certificate inspection and preliminary certificate findings.
- Verified single-endpoint TLS discovery and optional bounded TLS 1.2/1.3 probing.
- SSH-2 Stage 1 advertised algorithm discovery without authentication or key exchange.
- Bounded public certificate discovery from a selected local directory on Linux/macOS.
- Unified JSON inventory with provenance, certificate deduplication and a privacy-minimised shareable profile.
- Offline quick-start and synthetic input/output example.

### Limits

- Windows directory discovery and native stores are deferred. SSH host key verification, HTML/CSV reporting and validated CycloneDX CBOM export are not included.
- TLS runtime visibility is limited. Neither protocol observations nor known classical algorithms establish overall post-quantum readiness.
- Scans are authorised and explicitly scoped. Not a comprehensive audit or compliance certification. Shareable exports are not guaranteed anonymous.
- Pre-release software intended for testing and feedback. Use within controlled, operator-approved environments.

### Verification

The discovery implementation in PR #5 was independently reviewed and merged at 3679b56, with 83 unit tests passing and 18 PR CI jobs successful. Release packaging and documentation are reviewed separately. 
