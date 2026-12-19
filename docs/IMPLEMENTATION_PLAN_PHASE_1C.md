# Phase 1C Design: Local Public Certificate Discovery

Status: Draft for review. No Phase 1C implementation authorised by this document.
Date: 2026-12-19
Baseline: 82e5c578a96800cfb42a05078f1650d0b6f450ee (PR #3 merged)
Proposed branch for later implementation: feat/phase-1c-local-certificates

## Purpose

Inventory public X.509 certificate metadata from an explicitly selected local source. Preserve existing collectors and integrate with the six-collection inventory model. Discovery is local and read-only. Presence does not establish trust, deployment, active use, server identity, private-key possession or organisation-wide completeness.

## Proposed stages and decisions

1C-A: Bounded public certificate file discovery in one operator-selected directory, on Windows, macOS and Linux. No automatic home-directory or disk search.
1C-B: Windows native public certificate enumeration, following a separate platform API and permissions review.
1C-C: macOS native public certificate enumeration, following a separate API, permissions and dependency review.

This sequence is a proposal to reduce implementation scope. Native store coverage is not claimed by 1C-A. System directories or stores are never silently selected. Linux distribution-specific trust locations are future explicit presets, not assumptions.

Zero new runtime dependencies is a target for 1C-A. Native adapters must document and justify dependencies before implementation. No handwritten cryptographic protocols.

## Proposed 1C-A interface

crypto-guard certificates-local DIRECTORY --authorized
Optional --recursive, disabled by default.
Optional --include-paths, disabled by default and always removed from shareable export.

The existing certificate command retains its single-file behaviour. The new command has no network operations, privilege escalation, trust-store modifications or interactive credential prompts.

## Scope and filesystem handling

- Accept one local directory selected by the operator. Reject symlink roots, network/UNC paths where detectable and special files. Require operator confirmation that a mounted path is local: portable automatic mount classification is not guaranteed.
- Default to immediate directory children. Recursive mode must be explicit, bounded and must not cross symlinks, junctions/reparse points or filesystem boundaries where these can be detected safely.
- Do not traverse hidden subdirectories by default.
- Candidate extensions: .pem, .crt, .cer and .der, matched case-insensitively. An extension permits parsing, not trust.
- Reject PKCS#12/PFX, private-key formats, encrypted containers and mixed PEM key/certificate files. Never attempt passwords, decryption or private-key extraction.
- Read only bounded candidate bytes. A misleading extension or mixed PEM file can cause private-key bytes to enter process memory before rejection. Document this limit explicitly. Never log or output raw content.
- Use descriptor-based regular-file checks and no-follow facilities where available. Before implementation, define a platform-specific race-resistant strategy. Do not silently substitute pathname checks where equivalent protection is unavailable.
- File metadata changes during reading result in an incomplete observation, not a claim that the directory was scanned atomically.
- Conservative unsupported handling is required when equivalent filesystem protections cannot be enforced.

Proposed hard limits, subject to fixture validation:
- 5,000 directory entries examined, including skipped entries.
- 1,000 candidate files opened.
- Depth 4 when recursion is enabled.
- 1 MiB per file, 32 MiB aggregate bytes read.
- 100 certificates per PEM bundle, 2,000 parsed certificates overall.
- 30-second monotonic work budget, checked between bounded operations.

Stop on the first exhausted global limit and report partial coverage. OS filesystem operations may block beyond that work budget. This is not a hard wall-clock guarantee. Resource caps include duplicate certificates and malformed candidates, not only successful assets.

## Parsing and outcomes

Support one DER certificate or a PEM bundle containing only public certificate blocks and whitespace. Reject an entire mixed/invalid bundle atomically. Use existing cryptography parsing and certificate metadata functions.

Per-entry outcomes distinguish observed certificate metadata, invalid format, inaccessible input, excluded input, changed input and not attempted due to budget. Generic error codes omit paths, filenames, account names, parser text and raw certificate data by default.

A scan with zero certificates is not labelled secure or compliant. Failed/inaccessible entries and budget exhaustion make scope coverage incomplete. Intentional exclusions and non-recursive scope must remain visible as coverage limitations.

## Inventory and evidence

Propose a separate collector schema, 0.2-local-certificates, validated before ingestion. Do not overload TLS or SSH records.

- Source: selected local certificate collection, with an opaque scan-local identifier by default. No machine name, user name or absolute path by default.
- Assets: certificates keyed by existing full SHA-256 fingerprint identity. Duplicate certificates across files reuse assets.
- Observations: preserve each source occurrence through bounded scan-local entry identifiers, timestamps and public certificate evidence. Entry identifiers do not encode or hash paths.
- Relationships: add a specifically named contains_public_certificate relation after schema review. Never use presents_certificate to imply network deployment.
- No inferred capabilities, certificate chain validation, trust status or private-key availability.
- Runtime parsing means public metadata was parsed. It does not mean the certificate or identity was verified.
- Imported snapshots remain imported_claim_unverified. Caller-supplied runtime labels cannot elevate trust.
- Conflicting intrinsic metadata must reject the affected batch atomically.
- Agree the complete JSON schema and synthetic examples before coding.

## Privacy and export

Reuse allowlisted exports and fresh export-local graph IDs. Always remove optional paths, entry names, scan identifiers, host/account identifiers and arbitrary error text from shareable output. Certificate fingerprints remain local only under existing redaction policy.

Certificate dates, algorithms, counts and graph shape can still correlate infrastructure. Shareable does not mean anonymous.

No telemetry, upload, persistent cache or automatic report file creation. Operators control stdout capture, retention and sharing.

## Native adapters: separate acceptance gates

Windows: investigate a read-only public-certificate enumeration API for an explicitly selected store. Establish user/machine scope, supported encodings, result/resource limits, memory cleanup and permissions. Do not access private-key handles or perform revocation/network retrieval.

macOS: investigate an explicitly selected keychain's public certificate enumeration. Evaluate safe native bindings versus an absolute-path subprocess with no shell, bounded output, timeout and process cleanup. No broad keychain dump, unlock requests, key/password access or changes.

For both adapters, validate official platform documentation and real controlled fixtures before selecting the implementation. Unsupported platforms fail clearly. Native store visibility does not imply all application stores were covered.

## Files proposed for implementation

- src/crypto_guard/local_certificates.py
- tests/test_local_certificates.py
- tests/test_local_certificates_fs.py
- Minimal extensions to cli.py and inventory.py
- README.md, PRIVACY.md, docs/ARCHITECTURE.md and docs/ROADMAP.md

Existing network collectors and outputs remain unchanged. The roadmap should record 1B as merged when this design is adopted.

## Test and review plan

Use synthetic temporary certificate files and controlled local fixtures only. Do not enumerate real user stores in tests.

Test PEM/DER/bundles, duplicate certificates, mixed key material rejection, invalid bytes, hidden entries, every resource bound, oversized files, permissions, symlink loops, root symlinks, reparse/junction cases, file replacement races, deterministic scope accounting, partial failures and graph rollback.

Assert no filesystem writes or network calls by the collector, no raw contents or paths in errors, and shareable export removal of identifiers. Verify that shared certificates do not erase separate observations.

Run the full existing suite and Windows/macOS/Linux CI on Python 3.11-3.13. Native integration fixtures are required for later native adapters, alongside independent review before each merge.

## Approval gate

Review the proposed staged scope, resource limits, source identity semantics and filesystem protections. Implementation begins only after the design is approved. No compliance, complete asset coverage or certificate trust claims are made.
