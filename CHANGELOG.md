# Release notes

## v0.1.0-alpha.2

- Shareable exports use randomly ordered identifiers across every collection and omit ports, exact times and certificate validity dates. Coverage counters are recalculated from the exported graph.
- Basic TLS refuses configured key logging and uses a shared cooperative deadline and four address attempts.
- Imported findings and observations carry imported-claim confidence; SSH classifications are recomputed from advertised lists.
- Additional schema, graph and defensive-copy checks; failed extended TLS probes cannot mint positive graph evidence.
- Python support is bounded to 3.11–3.13; cryptography is bounded to the 50.x series. Dependencies are not fully locked.
- CI uses commit-pinned actions with read-only repository permissions.

See the corresponding GitHub release notes for the full release commit SHA and verified test and CI results.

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

Release commit: `bbc4648f17082d5f1bde1c2fbd3453c9f0c7da47`. Local suite: 83 tests. CI matrix: nine jobs per run across Linux, macOS and Windows with Python 3.11–3.13. The release commit main-branch run passed all nine jobs.
