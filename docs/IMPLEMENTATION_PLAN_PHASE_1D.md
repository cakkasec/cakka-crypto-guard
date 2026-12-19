> Historical design notes. Implementation and release status are tracked in ROADMAP.md and CHANGELOG.md. These plans are retained for design traceability.

# Phase 1D Design Specification — Unified Cryptographic Inventory Model

**Document status:** Approved with mandatory refinements — implementing on `feat/phase-1d-crypto-inventory`  
**Repository:** `https://github.com/cakkasec/cakka-crypto-guard` (`0.1.0.dev0`, Apache-2.0)  
**Date:** 2026-12-19  
**Baseline commit:** `50e6205` (PR #1 merged: Phase 1A Stage 1 SSH discovery)  
**Approved sequence:** `1A (Stage 1, merged) → 1D (this milestone) → 1B → 1C → 1E`  
**Target schema version:** `0.2-inventory` (zero new runtime dependencies; stdlib only)

---

## 1. Objectives & Scope

### 1.1 In Scope
- Unified cryptographic inventory data model (`schema_version: "0.2-inventory"`).
- Adapters for existing `0.1-prototype` outputs: `public_certificate_file`, `tls_endpoint`, `ssh_endpoint` (Stage 1), plus safe handling of legacy error records lacking source or timestamp.
- Full-length SHA-256 deterministic identifiers with collision/conflict detection.
- Deduplication with full provenance, historical preservation, and idempotent re-import.
- Coverage and completeness aggregation distinguishing supplied-record coverage from organisation-wide inventory completeness.
- `local` and `shareable` export profiles (random, export-specific pseudonyms for `shareable`, mapping never exported).
- Strict untrusted JSON snapshot ingestion validation and minimal offline `crypto-guard inventory` CLI subcommand.
- Backward compatibility with all existing `0.1-prototype` CLI commands.

### 1.2 Out of Scope (Deferred)
- Extended TLS discovery (Phase 1B).
- Local certificate-store discovery (Phase 1C).
- SSH Stage 2 key exchange / host-key size extraction.
- Standalone HTML reports, CSV export, dashboard, or hosted service (Phase 1E).
- CycloneDX CBOM export or compliance validation (`cbom_compliance_status` remains `"not_validated"`).
- SQL database or persistent inventory service.

---

## 2. Mandatory Design Refinements

### 2.1 Intrinsic Asset Identity vs Contextual Observation Properties
- Deduplicated `assets` contain **only stable intrinsic properties**:
  - Certificate asset: `fingerprint_sha256`, `not_before`, `not_after`, `public_key_family`, `public_key_bits`, `signature_algorithm_oid`, `signature_hash`, `pqc_public_key_signal`.
  - Protocol asset: `protocol`, `protocol_version`.
- Contextual properties (`verification_status`, `verification_context`, `usage_role`, `source_id`, `observed_at`, `connected_address`, `authenticated`, `ingestion_method`, `originating_collector`) live on **observations** and their associated **relationships**, never overwriting another observation's verification state.
- Distinct verification/trust contexts:
  - `certificate_parsing`
  - `certificate_trust_validation`
  - `tls_server_identity_verification` (never interpreted as client auth or organisation-wide trust)
  - `ssh_advertised_capabilities`
  - `imported_collector_claim`
  - `independent_verification`
- Unverified SSH protocol observations are **not** represented as verified cryptographic assets.

### 2.2 Full-Length Deterministic Identifiers & Idempotency
- Every local identifier uses **full 64-hex SHA-256** with entity-type domain separation:
  - `source:<sha256>`
  - `asset_cert:<sha256>`
  - `asset_proto:<sha256>`
  - `capability:<sha256>`
  - `observation:<sha256>`
  - `finding:<sha256>`
  - `relationship:<sha256>`
- Canonical serialization: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")`.
- Collision/conflict detection: inserting an identical ID with differing canonical content raises `DiscoveryError`.
- `observation_id` hashes **normalised evidence**, collector, source, timestamp, status, completeness, `connected_address`, `authenticated`, and `ingestion_method`. Re-importing an identical record is idempotent; distinct records with identical timestamps produce distinct observations.
- For `public_certificate_file` sources without an explicit opaque source identifier, the source ID includes the observation's certificate fingerprint so two records are not assumed to originate from the same physical file.
- Endpoint identity (`source_id`) is keyed on `(source_type, host, port)` only. The resolved `connected_address` is stored on the **observation** so DNS changes preserve historical evidence.

### 2.3 Evidence, Capabilities & Findings
- **Advertised ≠ Negotiated ≠ Verified:** SSH Stage 1 advertised algorithms and protocol extension indicators (`ext-info-s`, `kex-strict-s-v00@openssh.com`) are stored in `capabilities` (`capability_state: "advertised"`), never promoted to verified assets or used to infer key sizes/deployment.
- Algorithm classifications retain their applicable `rules_version`.
- Multi-algorithm findings preserve the original `evidence` list and link via `applies_to` relationships to both the originating `observation_id` and every matching `capability_id` in that observation.
- Legacy findings lacking `rules_version`, `reference_basis`, or `reference` record explicit `null` and list them in `missing_metadata` — references are **never** fabricated.
- Historical and conflicting observations are preserved, never silently overwritten by "latest".

### 2.4 Coverage vs Organisation-Wide Completeness
`coverage_summary` explicitly reports:
- `declared_scope` (`str | None`)
- `observations_by_status` (`observed`, `partial`, `error`)
- `sources_assessed`
- `partial_observations`
- `failed_observations`
- `known_limitations`
- `scope_completion_status`: `"not_declared" | "incomplete" | "all_supplied_records_observed"`
- `organisation_inventory_complete`: **always `false`** (successful processing of supplied records never implies organisation-wide completeness)
- `security_conclusion`: `"not_assessed_no_findings_does_not_imply_security_or_compliance"`

### 2.5 Privacy-Preserving Export (`local` vs Allowlisted `shareable`)
- **`local` (default):** Deep copy retaining permitted metadata locally.
- **`shareable`:** Builds brand-new allowlisted records (original inventory untouched) with **random, export-specific pseudonyms** generated with `secrets.token_hex(16)` across **all six collections** (`sources`, `assets`, `capabilities`, `observations`, `findings`, `relationships`):
  - Removes `host`, `connected_address`, `source_label`, `raw_banner`, full `fingerprint_sha256`, `declared_scope`, free-text `detail`, arbitrary `reference`, URLs, and imported `limitations`.
  - Preserves recognised public algorithm names; replaces unknown/vendor-specific algorithm names with random export-local pseudonyms (`unknown-alg-<token>`).
  - Rewrites **every** graph reference consistently and re-validates referential integrity.
  - **Never** hashes predictable hostnames, **never** truncates fingerprints as a privacy control, and **never** exports the pseudonym mapping.
  - Includes an explicit `privacy_notice` warning that shareable outputs remain potentially sensitive and are **not** guaranteed anonymous.

### 2.6 Untrusted JSON Input Validation & Imported Trust
- **Imported trust:** Offline JSON imports never automatically receive independently verified or authenticated status (`verification_status: "imported_claim_unverified"`, `authenticated: false`). Originating collector claims are preserved separately (`reported_peer_validation`, `reported_server_identity_verified`, `reported_client_authenticated: false`).
- **Atomic staging & conflict handling:** Primary certificate identity is the full 64-hex SHA-256 fingerprint (`asset_cert:<sha256>`). Policy-derived `pqc_public_key_signal` stays on observations/relationships. Contradictory intrinsic certificate metadata raises `DiscoveryError` with zero partial mutation.
- **Parser & resource limits:** File cap `2 MiB`, cumulative cap `16 MiB`, max `100` files, JSON nesting depth `16` (`RecursionError` caught safely), collection size `1024`, strict UTF-8, duplicate key rejection, non-finite float rejection **including exponent overflow (`1e309`)**, aggregate graph caps (`10000` assets/capabilities/observations, `50000` relationships), and repeated algorithm/evidence deduplication.
- **Semantic validation:** Observed TLS requires `certificate` + `negotiated_tls` (`version` & `cipher_suite`); observed SSH Stage 1 requires `advertised_algorithms` and requires `negotiated_algorithms`/`verified_host_keys` to remain `null`; partial/failed records cannot claim complete observation status; contradictory source-specific fields are rejected.
- **Graph integrity:** Enforces ID uniqueness, exact prefix/type matching, and relation-specific edge typing across all six collections.

### 2.7 CycloneDX Compatibility
- `cbom_compliance_status` is fixed to `"not_validated"`.
- No CycloneDX CBOM export or compliance claim is implemented in Phase 1D.

---

## 3. Planned Files & Testing

- **Create:** `src/crypto_guard/inventory.py`
- **Create:** `tests/test_inventory.py` (covers all 12 mandatory test requirements plus negative/adversarial checks)
- **Modify:** `src/crypto_guard/cli.py` (add offline `inventory` subcommand; existing commands untouched)
- **Update:** `docs/ROADMAP.md` (included on this branch)

### Mandatory Test Matrix (All 12)
1. Same certificate from local file and verified TLS → 1 certificate asset, separate evidence/relationships.
2. Reversing observation import order preserves asset identity and verification provenance.
3. Repeated import of the same record is idempotent.
4. Distinct records with identical timestamps do not silently overwrite one another.
5. Changed `connected_address` (DNS change) preserves historical evidence.
6. Unknown and advertised capabilities remain distinct from verified cryptographic assets.
7. `shareable` exports contain no original hostnames, IPs, fingerprints, banners, or identifying IDs.
8. All graph references remain valid after redaction.
9. Redaction leaves the original local inventory completely unchanged.
10. Malformed JSON, duplicate keys, non-finite numbers, oversized inputs, extra fields, and unsupported schema versions fail safely.
11. Legacy findings missing metadata do not gain fabricated references.
12. Successful observations do not imply `organisation_inventory_complete: true`.
