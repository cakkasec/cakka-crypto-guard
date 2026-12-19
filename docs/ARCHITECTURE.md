# Architecture and initial threat model v1.0

## Data flow

Explicit operator scope -> collector -> metadata normalisation -> preliminary assessment -> local JSON output.

- File collector: one operator-selected regular public certificate file, PEM or DER, no search of key stores or directories.
- TLS collector: one DNS name or IP and TCP port, explicitly authorised by the operator. Verified handshake, no protocol downgrade or certificate-validation bypass.
- Normalisation: source type, observation time, certificate SHA-256 fingerprint, validity window, public key family, key size where applicable, signature algorithm, and negotiated TLS version/cipher where observed. No certificate subjects, SANs, serial numbers, raw certificates, key bytes or secrets in results.
- Assessment: expiry status, short RSA keys and legacy signature hashes; indicative post-quantum classification of certificate public-key family (not the whole service). Unknowns stay unknown.
- JSON output: custom prototype schema, not CycloneDX CBOM. A result for one endpoint is a snapshot, not an inventory of everything in use.

## Trust boundaries and threats

| Threat | Control / residual risk |
| --- | --- |
| Excessive scanning or unauthorised use | Explicit target, authorisation flag, no discovery ranges or automation by default. Operator still must obtain permission. |
| Accidental sensitive file access | Only read operator-selected regular files with a size cap; reject PEM files containing material other than one certificate. Never supply private-key files. A mislabeled file may still be read into memory before rejection. |
| Malformed certificates | Maintained parser, bounded inputs, fail closed, no raw parsing errors in the output. Parser bugs remain possible. |
| Network interception | Standard certificate and hostname verification; unsuccessful handshake returns a generic error. Trust-store configuration matters. |
| Sensitive inventories | Metadata minimisation; local stdout only; no telemetry; protect redirected reports and review before sharing. Endpoint identifiers and fingerprints may still reveal infrastructure. |
| Misleading assessments | Findings tied to evidence; coverage limits and unknown classifications. No automatic remediation or compliance score. |
| Supply chain | Minimal dependency; review package releases/licences; test before upgrading; do not install dependencies from unknown sources. |

## Next architecture increments

- Optional tightly scoped SSH and certificate-store discovery after privacy review.
- Rule identifiers, provenance, coverage and confidence model; policy profiles based on reviewed authoritative guidance.
- Validated CycloneDX CBOM export with stable relationships and schema tests.
- Inventory history, certificate expiry monitoring, configurable retention and access controls.
- PQC readiness planning with context for usage, confidentiality lifetime, dependencies, algorithm roles and vendor support.

## Reference baseline

- NIST NCCoE Migration to Post-Quantum Cryptography: https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc
- NIST IR 8547 (final, October 2026): https://csrc.nist.gov/pubs/ir/8547/final
- NIST PQC standards and project: https://csrc.nist.gov/projects/post-quantum-cryptography
- OWASP CycloneDX CBOM: https://cyclonedx.org/capabilities/cbom/

References guide future policy development. No certification, regulatory applicability or full alignment is claimed.
