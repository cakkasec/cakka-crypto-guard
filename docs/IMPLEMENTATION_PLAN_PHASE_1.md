> Historical design notes. Implementation and release status are tracked in ROADMAP.md and CHANGELOG.md. These plans are retained for design traceability.

# Phase 1 Implementation Plan — Cakka Crypto Guard

**Document status:** Phase 1A Stage 1 approved and implemented on `feat/phase-1a-ssh-discovery`  
**Repository:** `https://github.com/cakkasec/cakka-crypto-guard` (`0.1.0.dev0`, Apache-2.0)  
**Date:** 2026-12-19  
**Baseline commit:** `73f7c97` (`Stabilize loopback TLS fixture on Windows and report all CI jobs`)  
**Approved sequence:** `1A (Stage 1) → 1D → 1B → 1C → 1E`  
**Next approval gate:** Phase 1D (Unified Cryptographic Inventory Model) and separate Stage 2 SSH host-key inspection design review

---

## 1. Repository Audit & Independent Verification

### 1.1 Files Reviewed

- Governance & policy: `README.md`, `docs/CHARTER.md`, `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, `PRIVACY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE` (Apache License 2.0, January 2004).
- Packaging & CI: `pyproject.toml`, `.github/workflows/ci.yml`, `.gitignore`.
- Source code: `src/crypto_guard/__init__.py`, `src/crypto_guard/core.py`, `src/crypto_guard/cli.py`.
- Tests: `tests/test_core.py`, `tests/test_tls_local.py`.

### 1.2 Independent CI & Test Verification

| Check | Result | Evidence |
| --- | --- | --- |
| GitHub Actions run `50480133636` on `73f7c97` | **9 / 9 passed** | `ubuntu-latest`, `windows-latest`, `macos-latest` × Python `3.11`, `3.12`, `3.13` all `completed / success` |
| Earlier run `50480023484` on `1f19064` | Failed (superseded) | Resolved by `73f7c97` (TLS 1.2 loopback fixture determinism on Windows) |
| Local test execution (`PYTHONPATH=src python3 -m unittest discover -s tests -v`) | **8 / 8 passed** | Executed on macOS, Python 3.12.9, 0.156s |
| Working tree status | Clean | `main` up to date with `origin/main` |
| Licence compatibility | Confirmed | Project is Apache-2.0; sole runtime dependency is `cryptography>=45,<51` (Apache-2.0 / BSD-3-Clause dual-licensed) |

### 1.3 Existing Capabilities (Do Not Rewrite Unnecessarily)

- **Certificate file collector (`core.load_certificate`, `core.parse_certificate`):** Single regular file only, max 1 MiB (`MAX_CERT_BYTES`), `O_NOFOLLOW`/`O_NONBLOCK` flags, `fstat` regular-file check, rejects PEM bundles/private keys/mixed content.
- **Authorised TLS collector (`core.inspect_tls`):** Single validated host (`validate_host`: IPv4, IPv6, IDNA DNS hostname; rejects URLs, wildcards, CIDRs, whitespace, `host:port`), port range 1–65535, `--authorized` required CLI flag, `ssl.create_default_context()` with hostname verification, bounded socket timeout (5.0s default), extracts leaf cert metadata and negotiated TLS version/cipher only.
- **Metadata normalisation (`core.certificate_inventory`):** SHA-256 fingerprint, validity window (`not_before`, `not_after`), public key family (`RSA`, `EC`, `DSA`, `Ed25519`, `Ed448`, `unknown`), key size where applicable, signature algorithm OID and hash, indicative `pqc_public_key_signal`. Deliberately omits subject, issuer, SANs, serial numbers, raw certificate bytes, paths, and secrets.
- **Preliminary findings:** `CERT_NOT_YET_VALID`, `CERT_EXPIRED`, `CERT_EXPIRING` (≤30 days), `RSA_SHORT_KEY` (<2048 bits), `LEGACY_CERT_HASH` (`md5`, `sha1`).
- **CLI & error handling (`cli.py`):** Emits JSON (`schema_version: "0.1-prototype"`) to stdout; generic error JSON to stderr with exit code `2` on failure without leaking paths, bytes, or parser internals.

### 1.4 Minor Gaps Identified During Audit

1. **Test coverage gaps in existing prototype:** No negative test for symlinks/non-regular files, no explicit tests for EC/DSA/Ed25519/Ed448 certificates, `RSA_SHORT_KEY`, `LEGACY_CERT_HASH`, `CERT_NOT_YET_VALID`, or `cli.main(["tls", ..., "--authorized"])`.
2. **Roadmap terminology alignment:** `docs/ROADMAP.md` maps discovery to Milestone 1 and inventory/reporting to Milestone 2. This plan uses Phases 1A–1E as requested; `docs/ROADMAP.md` should be cross-referenced when milestones are updated.
3. **CI enhancements (future increment):** Current CI runs install + `unittest`. Adding wheel/sdist build verification and dependency/licence auditing will strengthen Milestone 1 gates without changing core runtime behavior.
4. **Input hygiene note:** `.gitignore` already excludes `reports/`, `*.pem`, `*.crt`, `*.cer`, `*.der`, `*.key`, `*.p12`, `*.pfx`, `.env*`. Add `*.json`, `*.csv`, `*.html` only under `reports/` (already ignored via `reports/`), not globally, to avoid hiding intentional test fixtures or docs.

---

## 2. Mandatory Engineering Principles Applied

| # | Principle | Concrete Phase 1 Control |
| --- | --- | --- |
| 1 | Privacy & data minimisation | No subjects/SANs/usernames/host keys/secrets in default output; fingerprints only for public keys/certs. |
| 2 | Local processing by default | All parsing, inventory, risk rules, and HTML/CSV/JSON generation run offline on the local machine. |
| 3 | No mandatory account/cloud | Zero accounts, licence checks, or cloud endpoints. |
| 4 | No telemetry/analytics | Zero outbound requests other than operator-authorised TLS/SSH probes. |
| 5 | No private keys/passwords/tokens | File/store collectors inspect public metadata only; SSH performs zero authentication. |
| 6 | Read-only discovery | Non-mutating reads; no config changes, no write operations on targets or keychains. |
| 7 | Explicit authorisation | `--authorized` required on all network collectors (`tls`, `ssh`, diagnostic probes). |
| 8 | No uncontrolled scanning | Single host/port per invocation; no CIDR, wildcard, or port-range sweeping. |
| 9 | No automatic remediation | Findings include advisory recommendations only. |
| 10 | No custom crypto primitives | Reuse stdlib `ssl` and PyCA `cryptography`; no hand-rolled cryptographic algorithms. |
| 11 | Cross-platform compatibility | Python 3.11–3.13 on Windows, macOS, Linux. |
| 12 | Transparent evidence & limits | Every observation records source, timestamp, coverage limits, and tool version. |
| 13 | Observed vs inferred vs unknown | Explicit fields distinguishing negotiated vs advertised vs inferred vs unknown values. |
| 14 | No external AI transmission | No AI SDKs or external API calls. |
| 15 | Apache-2.0 compatibility | Every new dependency requires licence and security review before adoption. |

---

## 3. Reference Standards Baseline

These standards inform classification, terminology, and future policy profiles. Cakka Crypto Guard does **not** claim certification, regulatory compliance, or full alignment.

- **NIST IR 8547 (Final, October 2026):** *Transition to Post-Quantum Cryptography Standards* — establishes the deprecation (after 2030-12-31) and disallowance (after 2035-12-31) horizon for quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH/ECDH). Used as indicative PQC timeline context only.
- **NIST PQC Standards:** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA). Used to distinguish classical quantum-vulnerable algorithms from PQC/hybrid algorithms when observed.
- **NIST NCCoE Migration to Post-Quantum Cryptography:** Discovery, inventory, and risk-prioritisation methodology context.
- **NIST SP 800-57 (Key Management Guidance):** Cryptographic key length and algorithm deprecation reference baseline.
- **OWASP CycloneDX 1.6 CBOM:** Defines `type: "cryptographic-asset"`, `cryptoProperties` (`assetType`: `algorithm`, `certificate`, `protocol`, `related-material`), `algorithmProperties`, and dependency relationships. Phase 1D prepares the internal data model for clean future mapping; **CBOM compliance is NOT claimed** until validated against the official versioned JSON schema.
- **IETF Standards:**
  - SSH: RFC 4253 (Transport Layer Protocol, banner & `SSH_MSG_KEXINIT`), RFC 8308 (Extension Negotiation: `ext-info-s`), RFC 9142 (KEX method updates and baseline recommendations), OpenSSH `kex-strict-s-v00@openssh.com` (Terrapin CVE-2023-48795 mitigation signal).
  - TLS: RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 8996 (Deprecating TLS 1.0 and TLS 1.1).

---

## 4. Phase 1 Roadmap Overview

| Sub-phase | Module | New Dependencies | Status |
| --- | --- | --- | --- |
| **1A** | SSH Cryptographic Discovery (`crypto-guard ssh`, Stage 1 only) | **None** (stdlib only) | **Implemented (Stage 1)** on `feat/phase-1a-ssh-discovery`; Stage 2 deferred to separate design review |
| **1B** | Extended TLS Discovery (`crypto-guard tls` + isolated diagnostic mode) | **None** (stdlib `ssl` + `cryptography`) | Pending (after 1D) |
| **1C** | Local Certificate Store Discovery (`crypto-guard store`) | OS-native read-only APIs (no elevated privileges) | Pending (after 1B) |
| **1D** | Unified Cryptographic Inventory Model (`inventory.py`) | **None** (stdlib dataclasses / JSON) | Next approval gate (CycloneDX 1.6-ready, not yet CBOM-claimed) |
| **1E** | Local Reporting (JSON, CSV, offline HTML) | **None** (stdlib `json`, `csv`, `html`) | Pending (after 1C) |

Approved execution order: **1A (Stage 1) → 1D → 1B → 1C → 1E**.

> **Stage 2 note (deferred):** Optional host-key size extraction (`--probe-host-keys`) is **not** implemented in Stage 1. It requires a separate design review comparing maintained SSH implementations (security, licensing, legacy algorithm support, cross-platform compatibility) without hand-rolling cryptographic primitives.

---

## 5. Detailed Plan — Phase 1A: SSH Cryptographic Discovery

### 5.1 Existing Implementation Review

- No SSH collector exists today.
- Reusable primitives already in `src/crypto_guard/core.py`:
  - `validate_host(host)` — validates single IPv4, IPv6, or IDNA DNS hostname.
  - `DiscoveryError` — safe, non-sensitive error type.
  - `envelope(source, result, now)` — standard prototype output wrapper (will remain compatible while extending cleanly for `ssh_endpoint`).
- Reusable CLI pattern in `src/crypto_guard/cli.py`:
  - `--authorized` required flag (`action="store_true", required=True`).
  - Generic stderr error JSON with exit code `2`.

### 5.2 Proposed Architecture (Stage 1 Approved; Stage 2 Deferred)

Phase 1A **Stage 1** (implemented) uses a **read-only, zero-authentication** SSH-2 transport probe built strictly on the Python standard library (`socket`, `struct`). **Stage 2 (`--probe-host-keys` / custom KEX) is DEFERRED and NOT approved for Phase 1A implementation**; it requires a separate design review comparing maintained SSH implementations without hand-rolling cryptographic primitives.

```text
CLI: crypto-guard ssh <host> [--port 22] [--timeout 5] [--probe-host-keys] --authorized
        │
        ▼
  validate_host(host) + port bounds (1..65535) + timeout bounds (0.5..30.0s)
        │
        ▼
  Stage 1: TCP connect (bounded timeout)
        ├── Read server identification string (RFC 4253 §4.2, bounded bytes/lines)
        ├── Send client identification string: SSH-2.0-CakkaCryptoGuard_0.1
        ├── Read server SSH_MSG_KEXINIT (msg type 20, bounded packet size)
        └── Parse algorithm name-lists:
              - kex_algorithms
              - server_host_key_algorithms
              - encryption_algorithms_c2s / s2c
              - mac_algorithms_c2s / s2c
              - compression_algorithms_c2s / s2c
              - ext-info-s (RFC 8308) & kex-strict-s-v00@openssh.com markers
        │
        ▼ (Only if --probe-host-keys is explicitly requested)
  Stage 2: Read-only single KEX host-key extraction (NO authentication)
        ├── Send minimal client SSH_MSG_KEXINIT requesting one supported KEX + host key type
        ├── Receive server KEX reply containing public host key blob
        ├── Parse public key via cryptography.hazmat.primitives.serialization.load_ssh_public_key()
        ├── Extract: algorithm, key family, bit size / curve, SHA-256 fingerprint
        └── Close TCP socket immediately (NEVER send NEWKEYS or USERAUTH)
        │
        ▼
  SSH Assessment Rules (transparent, evidence-linked)
        ├── Protocol version check (e.g., SSH-1.x / SSH-1.99 flagged)
        ├── Deprecated/weak KEX (e.g., diffie-hellman-group1-sha1, group14-sha1, *-sha1)
        ├── Legacy host key algorithms (e.g., ssh-dss, ssh-rsa SHA-1)
        ├── Weak encryption (e.g., 3des-cbc, arcfour*, *-cbc)
        ├── Weak MACs (e.g., hmac-md5*, hmac-sha1*, umac-64*)
        ├── Terrapin mitigation signal (absence of kex-strict-s-v00@openssh.com)
        ├── PQC signal (hybrid KEX e.g. sntrup761x25519-sha512, mlkem768x25519-sha256 vs classical)
        └── Host key size check (if Stage 2 probed: RSA < 2048 bits flagged)
        │
        ▼
  Normalised JSON output to stdout (observed / advertised / unknown / limitations)
```

#### Key Output Semantics (Observed vs Advertised vs Unknown)

- **Protocol version:** Parsed from banner (`SSH-2.0-...`, `SSH-1.99-...`, `SSH-1.5-...`). Raw server software comment is **minimised/omitted by default** or normalised to avoid leaking unnecessary server metadata; if retained for risk context, it should be clearly documented as an optional field (`--include-banner`).
- **Advertised algorithms:** Explicitly labeled `advertised_algorithms` (from `SSH_MSG_KEXINIT`), NOT claimed as negotiated unless a handshake occurred.
- **Host key sizes:**
  - Without `--probe-host-keys`: `host_keys: []`, coverage notes that `SSH_MSG_KEXINIT` advertises algorithm names only, not key sizes.
  - With `--probe-host-keys`: Records only the key(s) actually returned by the server for the probed algorithm(s), with `key_family`, `key_bits` (or curve name), and `fingerprint_sha256`. Algorithms not returned remain explicitly `"unknown"`.
- **Stage 2 scope limitation:** In Phase 1A, probing one host key algorithm per supported family (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256`/`rsa-sha2-512`) requires at most a small bounded number of short connections (e.g., max 4 connections total, bounded total wall-clock time). Servers may rate-limit repeated connections; this limitation is documented clearly.

#### Important Design Detail for Stage 2

Performing a minimal `curve25519-sha256` or `ecdh-sha2-nistp256` KEX_INIT exchange strictly to read the server's public host key blob:
- Uses `cryptography.hazmat.primitives.asymmetric.x25519` / `ec` solely to generate an ephemeral client public key for the single `KEX_ECDH_INIT` message.
- **Never** verifies user credentials, **never** sends `SSH_MSG_NEWKEYS`, **never** initiates `ssh-userauth`, and **never** executes commands.
- **Never** stores or outputs the ephemeral private key; discards it immediately when the function exits.
- **Never** implements custom cryptographic primitives.

### 5.3 Security & Privacy Implications (Phase 1A Threat Model Delta)

| Threat | Control / Residual Risk |
| --- | --- |
| Unauthorised SSH scanning | Single host/port only; `--authorized` required; no CIDR/range scanning. |
| Authentication / credential exposure | Zero auth packets sent; no passwords, agent forwarding, or private keys accepted or read. |
| Malicious banner / infinite pre-banner lines (tarpit/DoS) | Max 8 pre-banner lines, max 255 bytes per RFC 4253 line, strict socket timeout, total wall-clock cap. |
| Oversized or malformed `SSH_MSG_KEXINIT` packet | Strict packet length cap (e.g., `MAX_SSH_PACKET_BYTES = 65536`), exact bounds checks with `struct.unpack_from`, reject truncated/invalid UTF-8/name-list fields with generic `DiscoveryError`. |
| Shell injection / unsafe subprocess | Zero subprocess execution. Pure Python socket + `cryptography`. |
| Sensitive banner/error leakage | Error messages are generic; server banners sanitised/capped and excluded by default unless explicitly requested; no raw packet bytes emitted. |
| Host key spoofing / MITM | Observation records what was presented on the wire as `unverified_host_key` (because SSH has no global CA PKI like WebPKI). Explicitly documented as a limitation — not proof of server identity. |
| Network visibility & rate limits | TCP connections are visible to network operators and target IDS/fail2ban logs. Bounded connection count and timeouts reduce impact. |
| Required permissions | Unprivileged standard user network socket only; no admin/root privileges required. |

### 5.4 Recommended Libraries & Alternatives Evaluated

| Option | Licence | Maintenance | Dependencies | Verdict |
| --- | --- | --- | --- | --- |
| **Pure stdlib RFC 4253 parser + existing `cryptography`** | PSF + Apache-2.0 / BSD-3-Clause | Stdlib + actively maintained PyCA `cryptography` | **Zero new dependencies** | **Recommended** — minimal attack surface, exact control over bounds/timeouts, zero auth code paths, exposes full `KEXINIT` lists including legacy algorithms that high-level clients strip. |
| **Paramiko** | LGPL-2.1 | Mature, widely used; synchronous/threaded | `bcrypt`, `cryptography`, `pynacl` (+ transitive deps) | **Not recommended** for Phase 1A — recent versions drop legacy algorithms (defeating audit discovery of weak ciphers/KEX), adds full auth/SFTP/channel attack surface, adds LGPL compliance review burden and extra dependencies. |
| **AsyncSSH** | EPL-2.0 | Actively maintained; `asyncio`-based | `cryptography`, optional extras | **Not recommended** for Phase 1A — EPL-2.0 weak-copyleft review overhead, introduces `asyncio` architecture mismatch with current sync CLI, larger surface than needed for read-only transport metadata. |
| **Subprocess `ssh-keyscan` / OpenSSH** | BSD-style (OS-bundled) | OS-maintained | External binary | **Rejected** — inconsistent availability/flags across Windows, macOS, and Linux; brittle text parsing; subprocess/argument handling risk. |

### 5.5 Files to Create or Modify (Phase 1A)

- **Create:** `src/crypto_guard/ssh.py` — RFC 4253 banner & `KEXINIT` parser, optional Stage 2 host key blob extractor, SSH risk assessment rules, public `inspect_ssh()` entrypoint.
- **Modify:** `src/crypto_guard/cli.py` — add `ssh` subcommand (`host`, `--port`, `--timeout`, `--probe-host-keys`, `--authorized`).
- **Modify:** `src/crypto_guard/core.py` — **minimal change only** if extracting/sharing `validate_port()` or `validate_timeout()` helper; do not alter existing certificate or TLS logic.
- **Create:** `tests/test_ssh.py` — unit tests for packet parsing, rule evaluation, negative/adversarial inputs, and CLI authorization.
- **Create:** `tests/test_ssh_local.py` — controlled loopback mock SSH server integration tests (banner, `KEXINIT`, optional `KEX_ECDH_REPLY` host key extraction, malformed/oversized/tarpit servers).
- **Modify:** `docs/ARCHITECTURE.md` — add SSH collector trust boundaries and threat model rows.
- **Modify:** `README.md` — document `crypto-guard ssh` usage and explicit limitations (no public targets in examples beyond `example.com` placeholder).

### 5.6 Testing Strategy (Phase 1A)

1. **Unit tests (`tests/test_ssh.py`):**
   - Valid `SSH-2.0` banner with/without pre-banner RFC 4253 lines.
   - `SSH-1.5` and `SSH-1.99` banner detection and finding emission.
   - Synthetic `SSH_MSG_KEXINIT` parsing for all name-lists, `ext-info-s`, and `kex-strict-s-v00@openssh.com`.
   - Risk rule tests: deprecated KEX, legacy host key (`ssh-dss`, `ssh-rsa`), weak cipher (`3des-cbc`, `arcfour`, `*-cbc`), weak MAC (`hmac-md5`, `hmac-sha1`, `umac-64`), Terrapin strict-KEX absence, PQC hybrid KEX recognition (`sntrup761x25519-sha512`, `mlkem768x25519-sha256`).
   - Host key parsing using ephemeral synthetic keys generated in memory (RSA 1024/2048, ECDSA P-256, Ed25519).
   - Negative/adversarial tests: empty stream, non-SSH banner, >8 pre-banner lines, >255-byte banner line, declared packet length >65536, truncated packet, wrong message type, invalid UTF-8/control chars in algorithm names, non-printable injection attempts.
   - CLI tests: `--authorized` required (collector not invoked without it); error path emits generic JSON without leaking host/exception details.
2. **Controlled loopback integration tests (`tests/test_ssh_local.py`):**
   - Deterministic Python loopback TCP fixture simulating an SSH-2.0 server sending banner + `KEXINIT` + optional ephemeral `KEX_ECDH_REPLY` with in-memory synthetic host key.
   - Timeout/tarpit test verifying bounded disconnect.
   - Connection refused / reset test verifying safe `DiscoveryError`.
   - Zero external network connections.
3. **Cross-platform CI:**
   - All 9 matrix jobs (Windows, macOS, Linux × Python 3.11, 3.12, 3.13) must pass.

### 5.7 Acceptance Criteria (Phase 1A)

- [ ] `crypto-guard ssh` requires `--authorized` and validates single host, port, and bounded timeout.
- [ ] Accurately parses SSH protocol version and all `SSH_MSG_KEXINIT` algorithm lists from controlled fixtures.
- [ ] Optional `--probe-host-keys` extracts host key family, size/curve, and SHA-256 fingerprint without authenticating or sending `NEWKEYS`/`USERAUTH`.
- [ ] Distinguishes advertised algorithms, probed host keys, inferred findings, and unknown values.
- [ ] Zero new runtime dependencies added; Apache-2.0 compatibility preserved.
- [ ] Adversarial inputs (oversized packets, tarpits, control characters, truncated data) fail closed with generic `DiscoveryError`.
- [ ] No private keys, credentials, or raw server dumps emitted.
- [ ] Unit tests, loopback integration tests, and all 9 GitHub Actions jobs pass.
- [ ] `docs/ARCHITECTURE.md` and `README.md` updated with limitations and usage.

---

## 6. High-Level Design — Phases 1B to 1E

Each sub-phase below will receive a dedicated detailed spec before implementation begins.

### Phase 1B: Extended TLS Discovery

- **Goal:** Expand TLS visibility **without weakening** the existing verified `inspect_tls()` collector.
- **Capabilities:**
  - Preserve existing verified default handshake path as-is.
  - Extract certificate chain metadata (where exposed by runtime/OpenSSL; note Python `ssl` limitations on retrieving full unverified/verified chains across OS/Python versions — use `cryptography` or OpenSSL bindings carefully and document when chain depth is unavailable).
  - Add negotiated encryption parameters (protocol version, cipher suite, symmetric bits if reported by `tls.cipher()`).
  - Add an **explicitly separate, isolated diagnostic probe mode** (e.g., `--probe-versions` or `--probe-ciphers` requiring `--authorized`) using bounded allow-lists of protocol versions (`TLSv1.2`, `TLSv1.3`, and optional legacy detection only if supported by the local OpenSSL build) and cipher suites.
  - Strictly distinguish `negotiated_tls` (observed single handshake) from `probed_supported_protocols` / `probed_supported_ciphers` (confirmed via isolated probes) and `unknown` (e.g., disabled in local OpenSSL build).
  - **Security control:** Never disable hostname/certificate verification in the default verified collector. Any diagnostic mode that inspects expired/mismatched certs must be opt-in, clearly tagged `peer_validation: "diagnostic_unverified"`, isolated in its own function/module, and never conflated with verified results.
- **Planned files:** `src/crypto_guard/tls_extended.py`, `tests/test_tls_extended.py`, CLI flag extensions.

### Phase 1C: Local Certificate Store Discovery

- **Goal:** Safe, read-only public certificate metadata inventory on local systems without elevated privileges.
- **Platform evaluation (to be confirmed before coding):**
  - **Linux:** Read-only parsing of well-known public CA bundle files/directories (e.g., `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`) with strict path allow-lists, size caps, and `O_NOFOLLOW`.
  - **macOS:** Read-only public certificate metadata from System Roots / user-accessible Keychain metadata via documented read-only APIs (`security find-certificate -a -p` only if subprocess is strictly avoided or replaced with Python/CoreFoundation bindings — avoid shell invocation; evaluate `truststore`/ctypes Security.framework vs fixed-arg read-only invocation with no shell). **Never** read login keychain secrets or export private keys.
  - **Windows:** Read-only enumeration of `CERT_STORE` (`ROOT`, `CA`, `MY` public certs only — zero private key access/export) via `ssl.enum_certificates()` (Python stdlib on Windows!) or `crypt32` read-only APIs.
- **Privacy & safety:** Metadata only (fingerprint, validity, public key family/bits, signature hash); no subjects/SANs unless explicitly opted in; no private key access; no recursive home-directory crawling.
- **Planned files:** `src/crypto_guard/stores.py`, `tests/test_stores.py`.

### Phase 1D: Unified Cryptographic Inventory Model

- **Goal:** Normalise outputs from file, TLS, SSH, and local store collectors into a deduplicated, schema-versioned local inventory.
- **Normalized entities (separating assets, observations, findings, and relationships):**
  - `assets`: unique deterministic `asset_id` (e.g., hash of category + canonical algorithm/fingerprint properties, never raw secret material), `category` (`certificate`, `algorithm`, `protocol`, `host_key`), `algorithm`, `purpose`, `public_key_length`, `protocol`, `certificate_validity`, `pqc_classification` (`classical_quantum_vulnerable`, `hybrid_pqc`, `pqc`, `symmetric_quantum_resistant_review`, `unknown`).
  - `observations`: `observation_id`, `asset_id`, `source` (type + redacted/local scope identifier), `observed_at`, `evidence`, `confidence` (`observed`, `advertised`, `inferred`, `unknown`), `limitations`.
  - `findings`: `finding_id`, `rule_id`, `severity`, `asset_id`, `observation_id`, `detail`, `recommendation`, `standards_reference`.
  - `relationships`: directed links (`endpoint -> presents -> certificate`, `endpoint -> negotiates -> protocol`, `protocol -> advertises -> algorithm`, `certificate -> signed_by_algorithm -> algorithm`).
- **CycloneDX 1.6 readiness:** Field naming aligns conceptually with CycloneDX 1.6 `cryptographic-asset` / `cryptoProperties` for straightforward future mapping. **Explicitly NOT labeled CycloneDX CBOM compliant** until an official schema-validated exporter is built and tested in Milestone 2.
- **Planned files:** `src/crypto_guard/inventory.py`, `tests/test_inventory.py`.

### Phase 1E: Local Reporting

- **Goal:** Offline, portable, safe exports from the unified inventory.
- **Formats:**
  - **JSON:** Versioned unified inventory schema (`schema_version: "0.2-inventory"`).
  - **CSV:** Flattened inventory view with **CSV formula-injection neutralisation** (prefix values starting with `=`, `+`, `-`, `@`, tab, or CR when opened in spreadsheet tools).
  - **Standalone HTML:** Single self-contained file with inline CSS only; **zero external scripts, fonts, trackers, images, or CDN URLs**; strict `html.escape()` on every dynamic field and restrictive Content Security Policy `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">` to prevent HTML/XSS injection from untrusted discovery outputs.
- **Report sections:** Executive summary (counts, severity distribution, coverage caveat), technical findings with evidence, prioritised advisory recommendations, assessment coverage and explicit limitations.
- **Planned files:** `src/crypto_guard/reporting.py`, `tests/test_reporting.py`.

---

## 7. Cross-Cutting Testing, Security & Git Workflow

- **Compatibility matrix:** Python 3.11, 3.12, 3.13 across Windows, macOS, and Linux in GitHub Actions.
- **No external scanning in tests:** All network integration tests use controlled loopback fixtures and synthetic in-memory keys/certificates.
- **Supply-chain & licence checks:** Before adding any dependency, verify active maintenance, licence compatibility with Apache-2.0, transitive dependencies, and known CVEs.
- **Branching & commits:**
  - Do **not** push directly to `main`.
  - Implement each approved phase on a dedicated feature branch (e.g., `feat/phase-1a-ssh-discovery`).
  - Run full tests, security/privacy review, and doc updates before committing.
  - Present summary of changes and remaining limitations before moving to the next phase.
- **Explicit approval gate:** Coding for Phase 1A begins only after this plan is reviewed and approved.
