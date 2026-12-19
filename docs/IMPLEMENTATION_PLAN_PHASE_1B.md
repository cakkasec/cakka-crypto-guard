> Historical design notes. Implementation and release status are tracked in ROADMAP.md and CHANGELOG.md. These plans are retained for design traceability.

# Phase 1B Design Specification — Extended TLS Cryptographic Discovery

**Document status:** Approved with mandatory refinements — implementing on `feat/phase-1b-extended-tls`  
**Repository:** `https://github.com/cakkasec/cakka-crypto-guard` (`0.1.0.dev0`, Apache-2.0)  
**Date:** 2026-12-19  
**Baseline commit:** `be0d17a` (PR #2 merged: Phase 1D Unified Cryptographic Inventory Model)  
**Target collector schema:** `0.2-tls-extended` (integrating into `0.2-inventory`)  
**Approved sequence:** `1A (Stage 1, merged) → 1D (merged) → 1B (implementing) → 1C → 1E`  
**Dependencies:** Zero new runtime dependencies (Python stdlib `ssl` + existing `cryptography`)

---

## 1. Objectives & Non-Negotiable Constraints

### 1.1 Objectives
Extend TLS cryptographic visibility beyond the single default leaf-certificate handshake in `core.inspect_tls()` while keeping the existing verified collector untouched and strictly maintaining certificate validation on every connection:
- TLS protocol version discovery (`TLSv1.3`, `TLSv1.2`, and capability-aware reporting of runtime limitations for legacy versions).
- Cipher suite identification (distinguishing the single **negotiated** cipher suite from explicitly **probed/tested** supported suites).
- Key exchange / named group discovery where reliably observable by the runtime (explicitly reporting `"unknown_not_exposed_by_runtime"` when unavailable — **never** guessing or hand-rolling TLS cryptography).
- Public certificate chain metadata where exposed by the Python runtime (`get_verified_chain()` on Python 3.13+, explicit limitation on 3.11/3.12).
- Versioned, source-backed classical and post-quantum migration indicators.
- Clean mapping into the merged `0.2-inventory` schema (`sources`, `assets`, `capabilities`, `observations`, `findings`, `relationships`).

### 1.2 Mandatory Refinements & Connection Safety
- **Connection limits:**
  - Maximum `4` distinct TCP connection attempts for the baseline (`MAX_BASELINE_CONNECT_ATTEMPTS = 4`).
  - Maximum `12` total TCP connection attempts across the entire operation including failed attempts (`MAX_TOTAL_CONNECT_ATTEMPTS = 12`).
  - Maximum `12` logical probes including the baseline (`MAX_TOTAL_PROBES = 12`).
- **DNS pinning:** Resolve the target **once** via `getaddrinfo()`. Pin all subsequent probes to the exact successfully connected baseline socket address while preserving the original hostname for SNI and identity verification.
- **Shared deadline:** Single monotonic deadline across all connection and handshake operations. Remaining OS DNS resolution (`getaddrinfo`) timeout caveat is documented.
- **Fail-closed baseline:** If baseline verification fails, **do not** run any optional probes.
- **No app data / no key logging:** Zero application data sent, zero credentials, no STARTTLS. Fails closed if `SSLKEYLOGFILE` or `ctx.keylog_filename` is set (without exposing paths or mutating `os.environ`). Fresh contexts prevent deliberate client-side session reuse; `OP_NO_TICKET` does not guarantee a remote TLS 1.3 server never sends session tickets.
- **Protocol/cipher probing:** Restricted strictly to `TLSv1.2` and `TLSv1.3` (no `TLSv1.0`/`TLSv1.1`). Fresh verified `SSLContext` per probe; checks **both** baseline and each fresh context's `minimum_version`/`maximum_version` and permitted TLS 1.2 ciphers before modifying settings (skipping excluded probes without connecting as `not_probed_policy`). Empty or unavailable cipher allowlists fail closed (never treated as unrestricted permission). No OpenSSL SECLEVEL weakening; no TLS 1.3 cipher enumeration via `set_ciphers()`. TLS 1.2 cipher probes verify `negotiated_cipher == requested_cipher`; version-only probes record negotiated ciphers as `negotiated` (not `probed_supported`).
- **Exact probe outcomes:** `supported_verified`, `handshake_failed`, `verification_failed`, `unavailable_in_local_runtime`, `timed_out`, `not_probed_policy`, `not_attempted_budget`. `handshake_failed` and `timed_out` cannot claim `observed` status or `leaf_and_negotiated_tls` completeness. Failed probes never assert server non-support.
- **Chain provenance & limits:** Max `10` certs, `1 MiB` each, `4 MiB` total. Explicitly distinguishes `peer_leaf_presented` (position 0, role `tls_server_leaf_certificate`, matching leaf fingerprint) from `runtime_validated_chain_member` (positions 1..n, role `runtime_validated_chain_certificate`). Never labels every validated chain member as presented/deployed by the server.
- **Crypto evidence & PQC:** Uses `tls.version()`, reports `ssl.cipher()[2]` as `reported_cipher_secret_bits` (`1–4096`, not overall strength), and schema-enforces `key_exchange_group: "unknown_not_exposed_by_runtime"` and `pqc_key_establishment_signal: "unknown"` (rejecting unsupported claimed values). Separates certificate PQC signal from TLS key-establishment assessment.
- **Inventory integration:** Versioned `0.2-tls-extended` schema with bounded `probes` collection, integrated directly into `src/crypto_guard/inventory.py` (`0.2-inventory`) with strict validation, graph provenance, atomic conflict checks, and `shareable` allowlists. Offline imports never become independently verified.

---

## 2. Existing Implementation Review

`src/crypto_guard/core.py:inspect_tls()` currently:
- Uses `ssl.create_default_context()` (OS trust store, hostname verification, secure runtime defaults).
- Connects via `socket.create_connection((host, port), timeout=5.0)`.
- Captures the single leaf certificate metadata and `negotiated_tls = {version, cipher_suite, peer_validation: "verified_by_runtime"}`.
- Returns a `0.1-prototype` envelope.

**Important:** `inspect_tls()` will **not** be weakened or altered in breaking ways. Extended TLS discovery will live in a dedicated module: `src/crypto_guard/tls_extended.py`.

---

## 3. Proposed Architecture

```text
CLI: crypto-guard tls-extended <host> [--port 443] [--timeout 5]
                               [--probe-versions] [--probe-ciphers] --authorized
        │
        ▼
  Input validation (validate_host, validate_port, validate_timeout)
  Shared monotonic deadline + MAX_CONNECT_ATTEMPTS = 4 per probe
  Global probe cap: MAX_TOTAL_PROBES = 12 (bounded wall-clock budget)
        │
        ▼
  Baseline Verified Handshake (REQUIRED first step)
  ├── Verified ssl.create_default_context() (NO CERT_NONE, NO hostname bypass)
  ├── Records:
  │     - negotiated TLS version (ssl.version())
  │     - negotiated cipher suite (ssl.cipher()[0]) + symmetric bits (ssl.cipher()[2])
  │     - peer validation: "verified_by_runtime" (server identity only, != client auth)
  │     - leaf certificate metadata (via existing parse_certificate / certificate_inventory)
  │     - public verified chain metadata IF available (Python 3.13+ get_verified_chain())
  │     - key exchange / named group: "unknown_not_exposed_by_runtime" unless exposed
  │     - resolved connected_address (sensitive infrastructure metadata)
        │
        ▼ (Only if --probe-versions / --probe-ciphers explicitly requested)
  Bounded Verified Compatibility Probes (each uses verified context + hostname check)
  ├── Protocol version probes (allowlist: TLSv1.3, TLSv1.2)
  │     - Sets minimum_version = maximum_version = target_version on a fresh verified context
  │     - Records per-version outcome: "supported_verified" | "rejected_or_unsupported" | "unavailable_in_local_runtime" | "timed_out"
  │     - Legacy TLSv1.0 / TLSv1.1 probing is NOT enabled by default and is NOT forced if disabled by OpenSSL security policy
  └── Cipher suite probes (small curated TLS 1.2 allowlist, max 8 probes, verified context)
        - Note: TLS 1.3 cipher suites cannot be restricted via SSLContext.set_ciphers() in Python stdlib
        - Records each tested cipher as capability_state: "probed_supported" (never conflated with "negotiated")
        │
        ▼
  Versioned TLS Assessment Rules (TLS_RULES_VERSION = "2026.12.1")
  ├── Distinguishes current weaknesses vs policy recommendations vs PQC considerations
  ├── Records RFC 8446, RFC 8996, RFC 9325, NIST IR 8547 (final Oct 2026), FIPS 203
  └── Leaves unknown ciphers / unobservable key-exchange groups as "unknown"
        │
        ▼
  Structured Output (0.1-prototype compatible envelope + extended tls fields)
  └── Ready for adapter integration into 0.2-inventory
```

---

## 4. Technical Capability Reality Check (Cross-Platform Python 3.11–3.13)

| Feature | Python 3.11 | Python 3.12 | Python 3.13 | Strategy |
| --- | --- | --- | --- | --- |
| Negotiated TLS version (`tls.version()`) | Yes | Yes | Yes | Record as `negotiated` |
| Negotiated cipher + bits (`tls.cipher()`) | Yes | Yes | Yes | Record as `negotiated` |
| Verified leaf certificate | Yes | Yes | Yes | Reuse `core.certificate_inventory()` |
| Verified certificate chain (`get_verified_chain()`) | **No** | **No** | **Yes** | Use when present (`hasattr(tls, "get_verified_chain")`), else explicitly record `"chain_unavailable_on_runtime"` |
| Negotiated KEX / named group (e.g., `X25519`, `X25519MLKEM768`) | **No** | **No** | **No** (not in stdlib `ssl`) | Explicitly record `"unknown_not_exposed_by_runtime"` and add limitation note; evaluate optional C/OpenSSL/pyOpenSSL binding in a **separate future review** |
| TLS 1.2 cipher probing (`set_ciphers()`) | Yes | Yes | Yes | Curated bounded allowlist only (verified context) |
| TLS 1.3 cipher suite enumeration | **No** (not configurable in stdlib `ssl`) | **No** | **No** | Record negotiated TLS 1.3 cipher only; document limitation |
| Legacy TLS 1.0 / 1.1 support | Often disabled by OpenSSL SECLEVEL | Often disabled | Often disabled | Report `"unavailable_in_local_runtime"` rather than weakening TLS settings |

---

## 5. Distinction Between Capability States

Phase 1B preserves strict epistemic separation matching `0.2-inventory`:

| State | Meaning | Example |
| --- | --- | --- |
| `negotiated` | Observed in the baseline verified handshake | `TLSv1.3`, `TLS_AES_256_GCM_SHA384` |
| `probed_supported` / `tested` | Confirmed accepted in an isolated verified probe | `TLSv1.2` + `ECDHE-RSA-AES128-GCM-SHA256` |
| `advertised` | Listed by peer without confirming negotiation | Reserved for protocols exposing lists (e.g., SSH `KEXINIT`) |
| `unverified` | Not independently verified or imported from offline JSON | Imported snapshot claims |
| `unknown` | Not exposed by runtime or outside probe allowlist | TLS 1.3 key-share group (`X25519MLKEM768` vs `X25519`), untested ciphers |

---

## 6. Mapping Into Unified Inventory (`0.2-inventory`)

When Phase 1B is implemented and its adapter is added to `src/crypto_guard/inventory.py`:
- **Source:** `source_type: "tls_endpoint"`, keyed on `(type, host, port)`. `connected_address` stored on the **observation** (consistent with Phase 1A SSH).
- **Assets:**
  - Leaf certificate (and chain certificates when available on Python 3.13+): `asset_cert:<full-64-hex-sha256>` (intrinsic properties only).
  - Observed TLS protocol version(s): `asset_proto:<sha256>`.
- **Capabilities:**
  - Baseline negotiated cipher suite: `capability_state: "negotiated"`.
  - Probed supported TLS 1.2 cipher suites: `capability_state: "probed_supported"`.
  - Unobservable key exchange / named group: recorded in `observation.evidence_summary` as `"unknown_not_exposed_by_runtime"`, **not** fabricated as a capability.
- **Relationships:**
  - `presents_certificate` (`usage_role: "tls_server_leaf_certificate"`, `chain_provenance: "peer_leaf_presented"`, `chain_position: 0`) and `validates_chain_member` (`usage_role: "runtime_validated_chain_certificate"`, `chain_provenance: "runtime_validated_chain_member"`, `chain_position: 1..n`).
  - `negotiates_protocol`, `negotiates_capability` (baseline and version-only probes), and `supports_probed_capability` (exact TLS 1.2 cipher probes only).
- **Trust invariant:** Offline JSON imports of extended TLS records remain `imported_claim_unverified` (`authenticated: false`). Live runtime server verification sets `verification_context: "tls_server_identity_verification"` (never client authentication or organisation-wide trust).

---

## 7. Security, Privacy & Resource Bounds

| Threat | Control / Residual Risk |
| --- | --- |
| Unauthorised scanning | Single host/port only; `--authorized` required; no ranges or wildcards. |
| Certificate validation bypass | Forbidden by design. Every probe uses a verified `SSLContext` with `check_hostname = True`. Failed verification aborts/records failure cleanly. |
| Probe amplification / DoS | Bounded total probes (`MAX_TOTAL_PROBES = 12`), shared monotonic deadline across probes and resolved addresses (`MAX_CONNECT_ATTEMPTS = 4`), zero retries. |
| DNS blocking / IP drift | Documented `getaddrinfo` timeout caveat; `connected_address` recorded per observation (treated as sensitive metadata in `PRIVACY.md` and omitted in `shareable` export). |
| Chain metadata privacy | Subjects, issuers, SANs, serial numbers, and raw PEM/DER bytes are **never** emitted for leaf or chain certificates — only fingerprints, validity windows, key family/bits, and signature OID/hash. |
| Misleading PQC claims | Absence of observable TLS 1.3 `key_share` group is reported as `"unknown"`, **never** assumed classical-only or quantum-vulnerable for key establishment. Certificate public keys retain their indicative `classical_quantum_vulnerable` signal. |

---

## 8. Reference Standards

- **RFC 8446:** *The Transport Layer Security (TLS) Protocol Version 1.3*
- **RFC 8996:** *Deprecating TLS 1.0 and TLS 1.1*
- **RFC 9325:** *Recommendations for Secure Use of TLS and DTLS*
- **NIST IR 8547 (Final, October 2026):** *Transition to Post-Quantum Cryptography Standards*
- **NIST FIPS 203:** *Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)* (context for future hybrid TLS 1.3 key-share visibility such as `X25519MLKEM768` where runtime support permits)
- **OWASP CycloneDX 1.6 CBOM:** Future conceptual alignment only (`cbom_compliance_status: "not_validated"`).

---

## 9. Planned Files, Testing Strategy & Acceptance Criteria

### Planned Files (No changes yet — awaits design approval)
- **Create:** `src/crypto_guard/tls_extended.py`
- **Create:** `tests/test_tls_extended.py` (unit tests + controlled loopback TLS 1.2/1.3 fixtures)
- **Modify:** `src/crypto_guard/cli.py` (add `tls-extended` subcommand; keep existing `tls` untouched)
- **Modify:** `docs/ARCHITECTURE.md`, `PRIVACY.md`, `README.md`
- **Minimal optional extension:** `src/crypto_guard/inventory.py` adapter support for chain/probed fields (after review).

### Testing Strategy (Controlled Loopback Only)
1. Loopback TLS 1.2 baseline handshake with verified temporary CA fixture (deterministic across Windows, macOS, Linux).
2. Loopback TLS 1.3 handshake where supported by runner OpenSSL.
3. Version probe test: server pinned to TLS 1.2 rejects TLS 1.3 probe cleanly and reports `TLSv1.2: supported_verified`, `TLSv1.3: rejected_or_unsupported`.
4. Cipher probe test: server configured with specific TLS 1.2 cipher reports it as `probed_supported`, never conflated with `negotiated`.
5. Certificate verification failure test: untrusted/mismatched loopback cert **fails closed** with no insecure fallback.
6. Multi-address shared deadline and `MAX_TOTAL_PROBES` cap tests (mocked).
7. Chain metadata test: verify Python 3.13+ extracts chain metadata (without subjects/SANs) and Python 3.11/3.12 cleanly reports `"chain_unavailable_on_runtime"`.
8. Privacy test: no subjects, issuers, SANs, serial numbers, or raw cert bytes emitted; `connected_address` excluded in `shareable` inventory export.
9. CLI `--authorized` enforcement and generic error handling.
10. Full 9-job GitHub Actions matrix (Windows, macOS, Linux × Python 3.11, 3.12, 3.13).

### Acceptance Criteria (Phase 1B)
- [ ] Existing `core.inspect_tls()` behaviour remains unchanged.
- [ ] Zero certificate validation bypass or insecure fallback paths.
- [ ] Clear separation of `negotiated`, `probed_supported`, `unverified`, and `unknown` capabilities.
- [ ] Unobservable TLS 1.3 key-share / hybrid PQC groups reported as `"unknown_not_exposed_by_runtime"`.
- [ ] Cross-version Python 3.11–3.13 chain handling works cleanly on Windows, macOS, and Linux.
- [ ] Bounded probe count, shared monotonic deadline, and `connected_address` provenance enforced.
- [ ] Zero new runtime dependencies; all unit, loopback, and 9-job CI tests pass.
