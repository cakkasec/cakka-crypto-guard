# Architecture and initial threat model v1.0

## Data flow

Explicit operator scope -> collector -> metadata normalisation -> preliminary assessment -> local JSON output.

- File collector: one operator-selected regular public certificate file, PEM or DER, no search of key stores or directories.
- Local directory collector (`0.2-local-certificates`, Phase 1C-A1): one explicitly selected local directory on Linux or macOS (`--authorized --confirm-local`). Uses descriptor-anchored `dir_fd` traversal (`O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`), single-link `S_ISREG` checks, root `st_dev` confinement, and pre/post-read `fstat(fd)` + fresh parent-relative stat comparisons. Hard limits: `1,000` entries, `500` opens, depth `4` (recursive), `1 MiB`/file, `32 MiB` aggregate, `100` certs/bundle, `500` parses/occurrences, `30s` cooperative work budget, `1,792 KiB` serialized output. Windows and runtimes lacking required primitives refuse before traversal. Integrates into `0.2-inventory` via `contains_public_certificate` + `certificate_asset_id` (relative paths stripped).
- TLS collector: one DNS name or IP and TCP port, explicitly authorised by the operator. Verified handshake, no protocol downgrade or certificate-validation bypass.
- Extended TLS collector (`0.2-tls-extended`): single authorised host/port, fails closed when `SSLKEYLOGFILE` or `ctx.keylog_filename` is set (never exposes the path), preserves stronger local TLS version/cipher policies (never lowers `minimum_version` or exceeds `maximum_version`), enforces TLS 1.2 floor on baseline, resolves DNS once and pins probes to the connected baseline socket address (preserving SNI/hostname verification), max `4` baseline TCP attempts, max `12` total TCP attempts, max `12` logical probes, shared monotonic deadline, no TLS 1.0/1.1 probing, no OpenSSL SECLEVEL weakening, no insecure fallback, no app data. Fresh contexts prevent deliberate client-side session reuse (note: `OP_NO_TICKET` does not guarantee a remote TLS 1.3 server never sends session tickets). Stops immediately if baseline verification fails. Distinguishes `peer_leaf_presented` (position 0 matching leaf cert) from `runtime_validated_chain_member` (max `10` chain certs, `1 MiB` each, `4 MiB` total). Keeps TLS 1.3 key-exchange group / hybrid PQC status as `"unknown_not_exposed_by_runtime"` / `"unknown"`.
- SSH collector (Stage 1): one DNS name or IP and TCP port, explicitly authorised by the operator. Read-only RFC 4253 identification string exchange and `SSH_MSG_KEXINIT` parsing only; no key exchange, host key size inspection, authentication or subprocess execution.
- Normalisation: source type, observation time, certificate SHA-256 fingerprint, validity window, public key family, key size where applicable, signature algorithm, negotiated TLS version/cipher where observed, and advertised SSH algorithm lists/protocol extension indicators where observed. Raw SSH banners are omitted by default (`--include-banner` opt-in). No certificate subjects, SANs, serial numbers, raw certificates, key bytes or secrets in results.
- Assessment: expiry status, short RSA keys and legacy signature hashes; indicative post-quantum classification of certificate public-key family (not the whole service). Unknowns stay unknown.
- JSON output: custom prototype schema, not CycloneDX CBOM. A result for one endpoint is a snapshot, not an inventory of everything in use.

## Trust boundaries and threats

| Threat | Control / residual risk |
| --- | --- |
| Excessive scanning or unauthorised use | Explicit target, authorisation flag, no discovery ranges or automation by default. Operator still must obtain permission. |
| Accidental sensitive file access | Only read operator-selected regular files with a size cap; reject PEM files containing material other than one certificate. Never supply private-key files. A mislabeled file may still be read into memory before rejection. |
| Malformed certificates | Maintained parser, bounded inputs, fail closed, no raw parsing errors in the output. Parser bugs remain possible. |
| Network interception | Standard certificate and hostname verification for TLS; unsuccessful handshake returns a generic error. SSH Stage 1 performs no server identity verification and explicitly reports advertised-only data as unverified. |
| Malformed or abusive SSH peers | Bounded RFC 4253 parsing with project safety caps (detailed below), monotonic deadline, and zero retries. OS DNS resolution (`getaddrinfo`) may block beyond the socket deadline on some platforms. |
| SSH extension misinterpretation | `ext-info-s` and `kex-strict-s-v00@openssh.com` are separated as protocol extension signals, not cryptographic algorithms. Presence does not prove full Terrapin immunity; absence alone does not establish exploitability. |
| Partial SSH observations | Incomplete observations (`status: "partial"`, `authenticated: false`, `observation_completeness: "identification_only"`) explicitly state they must not be mistaken for complete or authenticated security assessments. |
| Sensitive inventories | Metadata minimisation; local stdout only; no telemetry; protect redirected reports and review before sharing. Endpoint identifiers and fingerprints may still reveal infrastructure. |
| Misleading assessments | Findings tied to evidence; coverage limits and unknown classifications. No automatic remediation or compliance score. |
| Supply chain | Minimal dependency; review package releases/licences; test before upgrading; do not install dependencies from unknown sources. |

### SSH Stage 1 parser limits: RFC-mandated vs project-specific

| Limit | Value | Origin |
| --- | --- | --- |
| Identification string max length | `255` bytes (incl. CR LF) | RFC 4253 §4.2 |
| Max algorithm identifier length | `64` characters | RFC 4251 §6 |
| Minimum packet alignment | `(4 + packet_length) % 8 == 0` | RFC 4253 §6 |
| Minimum padding length | `>= 4` bytes | RFC 4253 §6 |
| Minimum required accepted packet size | `>= 35000` bytes | RFC 4253 §6.1 (project cap `65536` satisfies this) |
| Max pre-banner lines before `SSH-` | `8` lines | Project-specific safety limit (tarpit mitigation) |
| Max binary packet length | `65536` bytes | Project-specific safety limit (memory bound) |
| Max name-list byte length | `16384` bytes | Project-specific safety limit (allocation bound) |
| Max algorithms per name-list | `256` entries | Project-specific safety limit (allocation bound) |
| Max TCP connect attempts per host | `4` resolved addresses | Project-specific safety limit (shared monotonic deadline) |
| Socket timeout / deadline | `0.5–30.0` seconds (default `5.0`) | Project-specific safety limit (note: `getaddrinfo` DNS may block longer) |

### Phase 1D inventory import trust boundaries and resource limits

- **Offline & direct library trust boundary:** Both offline JSON snapshots (`crypto-guard inventory`, `import_snapshot_files()`) and caller-supplied dicts passed to `InventoryBuilder.add_record()` are treated as untrusted input. Originating collector claims (such as TLS `verified_by_runtime`) are preserved separately as `reported_*` metadata, never promoted to independently verified or authenticated status (`verification_status: "imported_claim_unverified"`, `authenticated: false`). Only the unexported internal `_TRUSTED_RUNTIME_TOKEN` path may record runtime verification. TLS server identity verification is never treated as client authentication or organisation-wide trust.
- **Certificate conflict handling:** Certificate assets are keyed by full 64-hex SHA-256 fingerprint (`asset_cert:<sha256>`). Contradictory intrinsic metadata for the same fingerprint raises `DiscoveryError`. All record ingestion uses atomic staging that enforces aggregate limits (`10000` sources/assets/capabilities/observations/findings, `50000` relationships) before allocation so rejected records never partially mutate the inventory.
- **Allowlisted `shareable` export:** Applies explicit field **and value** allowlists (including an exact reviewed set of public TLS cipher names rather than a regex, plus allowlists for key families, OIDs, hashes, PQC signals, rules versions, completeness, reported validation, and relationship contexts). Generates fresh random export-local IDs across all six collections (including `capabilities`), pseudonymises unknown/vendor algorithm names, and omits free text, URLs, internal references, declared scope, hostnames, IPs, banners, and fingerprints.
- **Graph provenance & import limits:** `verify_referential_integrity()` verifies ID uniqueness, prefix types, `observed_by` source matching, certificate/protocol asset-type matching, and finding observation matching. Import caps: `2 MiB` per file, `16 MiB` cumulative, max `100` files, JSON nesting depth `16` (`RecursionError` caught safely), collection size `1024`, non-finite numbers including exponent overflow (`1e309`) rejected, and repeated algorithm/evidence deduplication.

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


## Alpha.2 hardening notes

Basic TLS and extended TLS both reject configured key logging before network discovery, with certificate and hostname verification mandatory. Basic TLS uses at most four address attempts and a shared cooperative deadline covering connection and handshake. System DNS resolution itself may exceed this deadline. Failed or mismatched extended probes retain negative observation context only and do not create positive certificate, protocol or capability graph evidence.

Shareable exports omit port and all observation, generation and certificate validity timestamps. All six collections are ordered by newly generated random identifiers, rather than the original deterministic identifiers. Graph patterns and retained algorithm/key properties can still correlate infrastructure. Offline snapshot observations and findings use imported-claim confidence; SSH classifications are recomputed from claimed advertised algorithm lists, without independent verification of those claims. Builder inputs and returned inventories are copied. Shareable coverage counts and completion status are recomputed from the exported graph instead of trusting caller-supplied counters. The export API checks collection bounds and referential integrity; it is intended for builder-generated local inventories, not as an authenticity verifier of arbitrary JSON graphs.
