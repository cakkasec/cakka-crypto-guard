> Historical design notes. Implementation and release status are tracked in ROADMAP.md and CHANGELOG.md. These plans are retained for design traceability.

# Phase 1C design: Local public certificate discovery

**Status:** Revised draft for design review; no implementation approved by this document.  
**Date:** 2026-12-19  
**Baseline:** `82e5c578a96800cfb42a05078f1650d0b6f450ee` (PR #3 merged).  
**Design branch:** `docs/phase-1c-design` (draft PR #4).  
**Proposed first implementation branch:** `feat/phase-1c-local-certificates`.

## 1. Purpose and staged scope

Discover public X.509 certificate metadata in an operator-selected local directory, integrate it into the existing six-collection inventory and preserve the existing network and single-file collectors. Presence does not establish trust, deployment, active use, server identity, possession of a private key or organisation-wide completeness.

- **1C-A1:** Bounded directory discovery on supported POSIX runtimes (Linux and macOS). Zero new runtime dependencies. Windows and any POSIX runtime lacking required filesystem primitives must refuse the command safely before traversal.
- **1C-A2:** Windows directory adapter, conditional on a separate handle-based filesystem safety review and controlled Windows fixtures. No pathname-check fallback. This is needed before claiming cross-platform directory support.
- **1C-B:** Windows native public certificate store discovery, behind a separate API and permissions review.
- **1C-C:** macOS native public certificate store discovery, behind a separate API and permissions review.

The split in 1C-A is a proposed safety decision in response to PR #4's review. Approve 1C-A1 independently; do not implement A2/B/C under that approval. No automatic home-directory, disk, drive or system store search. No Linux distribution-specific trust-store presets in A1. No new dependencies without review.

## 2. CLI and data handling

```text
crypto-guard certificates-local DIRECTORY --authorized --confirm-local
  [--recursive] [--include-paths]
```

- `--authorized` confirms permission to read the selected directory; `--confirm-local` separately confirms that the operator understands the locality requirement, including mounted storage. Both are required before filesystem access. They are declarations, not technical proofs.
- Non-recursive by default. Recursion is opt-in. The selected tree must be controlled by the operator and not actively modified by untrusted processes. Do not select shared upload directories, sensitive key directories or untrusted mounts.
- `--include-paths` is opt-in and emits only validated relative entry paths under the chosen root. Never emit the root path itself, absolute paths, separately derived usernames, certificate subjects, issuers, SANs, serials, PEM/DER, passwords, private-key metadata or raw errors. Paths can contain sensitive names even when relative.
- Read-only opens, no elevation, credential prompts, decryption, secret extraction, network requests, trust changes, cache, telemetry, upload or automatic report file creation. Local reads may affect filesystem access-time metadata and OS side effects are outside the collector's control.
- On invalid arguments, unsupported runtime or unsafe/inaccessible root, fail via the existing sanitised CLI error path and non-zero status; do not fabricate a successful scan. Once root enumeration begins, output one bounded structured snapshot, including partial/error coverage where applicable. Keep existing CLI behaviour unchanged.

## 3. Filesystem safety

### 3.1 POSIX adapter (required for A1)

Check actual support for `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`, descriptor-relative `os.open` and `os.stat`, no-follow stat and descriptor-based `os.scandir` before traversal. Unsupported features are errors, never silently replaced with pathname-based operations. Python documents platform capability sets and directory-descriptor APIs.[1]

- Require a normal absolute POSIX root with no `..`, `.` or ambiguous leading double slash; reject NUL and cap root path bytes at 4,096 and components at 32. Do not silently call `resolve()` to follow symlinks. Open from the filesystem root one component at a time using `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` (plus close-on-exec where available), relative to the already opened directory descriptor. Reject symlinks anywhere in this path. The operator can explicitly supply the desired real directory instead.
- Establish the selected root's device and inode from `fstat`. Enumerate incrementally through `os.scandir(dir_fd)`; never create an unbounded directory listing. Keep a bounded stack of open directory handles for recursive DFS. Each child lookup uses a single basename relative to its live parent descriptor. Never concatenate a path and reopen it. Track visited directory identities `(st_dev, st_ino)`, exclude repeats and refuse cross-device descendants, including files. Directory depth means relative components below root; at depth four, do not descend further. Never traverse leading-dot files or directories.
- For candidate entries use a fresh no-follow `os.stat(name, dir_fd=parent_fd, follow_symlinks=False)`. Reject symlinks, non-regular files (including FIFOs, sockets and devices), hard-linked regular files (`st_nlink != 1`), duplicate directory identities and cross-device entries before opening. Compare pre-open metadata with the opened descriptor; a race or mismatch is a failed observation.
- Open candidate files relative to the held parent with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and close-on-exec where available. Immediately `fstat(fd)`, require `S_ISREG`, single link count, root device and the same device/inode/type as the pre-open check. Do not read anything from a non-regular descriptor. Never disable flags to retry.
- Before and after the bounded read, compare `st_dev`, `st_ino`, `st_size`, `st_mtime_ns`, `st_ctime_ns`, type and link count; compare a fresh no-follow parent-relative stat against the final descriptor. Any mismatch, disappearance or unexpected read length is `changed_during_read`, with no certificate evidence committed. Apply equivalent identity checks to opened directories and reject changed identities; report directory enumeration errors. Close all descriptors, including on exceptions and budget stops.
- Descriptor anchoring, no-follow opens and metadata comparisons reduce races but do not produce an atomic snapshot. Same-device bind mounts may not be distinguishable by device number. A directory can be renamed while its descriptor remains valid. Nonblocking flags cannot make every filesystem/device operation safe or time-bounded, and a malicious replacement before open may itself have OS effects. The threat model requires operator-controlled local storage; do not claim adversarial filesystem sandboxing or complete prevention of concurrent modification. Reject known remote filesystem paths/mounts where detectable, document detection limits and require `--confirm-local`.

### 3.2 Windows directory adapter (A2 design gate)

Use a separate, reviewed native handle strategy. Python directory-relative operations used by A1 are unavailable on Windows.[1] A pre/post `lstat` comparison alone cannot eliminate ancestor substitution.

A2 evaluation must cover:

- Accept only explicit local drive paths. Reject UNC and device/extended namespace prefixes (`\\server\share`, `\\.\`, `\\?\`), alternate data streams, relative traversal, mapped remote drives and ambiguous device names. Check local drive/volume type and fail on unknown classification; the operator declaration remains required.[2]
- Investigate `CreateFileW` with `OPEN_EXISTING`, minimum read access, `FILE_FLAG_OPEN_REPARSE_POINT`, and `FILE_FLAG_BACKUP_SEMANTICS` for directories; check attributes and identities on held handles, reject `FILE_ATTRIBUTE_REPARSE_POINT` regardless of tag (symlink, junction, mount, cloud placeholder), and reject `FILE_ATTRIBUTE_HIDDEN` and leading-dot names.[3][4]
- A no-follow flag on the final component is insufficient for the complete path. Demonstrate component-by-component handle anchoring or another reviewed equivalent that prevents following an ancestor switched to a reparse point. Validate opened file type (disk, regular file), volume/file identity, bounded size and before/after change indicators. Define sharing modes, error handling, handle cleanup and directory iteration without path reopening. Never rely solely on cached directory attributes or final path string comparisons.
- Provide a concrete API binding, official documentation for each selected call, and fixture proof for junctions, reparse points, parent/file replacement, hard links and network/volume boundaries. If these conditions cannot be met, leave A2 unsupported. Non-recursive mode is not exempt. Do not implement an A2 fallback in A1.

## 4. Resource bounds and import compatibility

The merged inventory currently limits each JSON input to `MAX_SNAPSHOT_BYTES = 2 MiB`, every JSON list/object to `MAX_COLLECTION_ITEMS = 1024`, nesting depth to 16, cumulative import to 16 MiB and graph collections to separately bounded totals. Retain all existing bounds. A1 emits exactly one compatible snapshot, with no chunking or limit increase.

| A1 limit | Value and accounting |
| --- | --- |
| Directory entries examined | 1,000, including directories, excluded entries and failures |
| Candidate open attempts | 500, including failed opens |
| Maximum recursive entry depth | 4 components below selected root; non-recursive depth 1 |
| Maximum accepted file size | 1 MiB; bounded read of at most 1 MiB + 1 byte to detect growth/oversize |
| Total bytes read | 32 MiB, including rejected content and any sentinel bytes |
| PEM certificates per file | 100, checked before any certificate parsing |
| Certificate parser invocations | 500 total, including duplicate certs and failed parses |
| Retained certificate occurrences | 500 total, not just unique fingerprints |
| Work budget | 30 seconds monotonic, checked before traversal steps, opening, reads, parsing and output staging |
| Serialized snapshot | 1,792 KiB (1,835,008 bytes), including exact CLI formatting and final newline |

Per-entry arrays max 100; top-level entries max 1,000. Findings max five known certificate rules per occurrence. Counts are integers, never bools or negative numbers. Limit path strings by serialized escaped length and all other strings by explicit schema bounds below.

Use the actual CLI JSON serializer (current `json.dumps(..., indent=2, ensure_ascii=True)` plus newline). Budget against its UTF-8 bytes before committing an entry; reserve space for bounded counters, final fields and a minimal terminal entry. If a candidate's complete certificate evidence would exceed the output cap, discard that entire entry's evidence and retain only `omitted_output_budget` with work counters and no path; stop with `output_limit`. Never truncate JSON or emit half a bundle. Validate the final serialized bytes with the same snapshot parser before emitting. Size violations inside direct-library imports must also be rejected under the new schema, not solely by the file reader. A snapshot within its own bounds can still exceed remaining aggregate inventory capacity when merged with other snapshots; keep existing atomic rejection.

Stop at the first exhausted global work limit, including when a limit prevents starting a candidate, and report partial coverage with no guessed count of unexamined entries. Before a read reserve the needed bounded bytes (including a sentinel); stop if this would exceed the cumulative cap. A single filesystem syscall, cryptographic parsing call or OS close can outlast the cooperative deadline; no wall-clock guarantee. Never raise caps to make a test pass.

## 5. Public certificate parsing

Implement a dedicated `parse_certificate_bundle(data)` helper in the local collector and preserve `core.parse_certificate()` as single-certificate only.

- Consider case-insensitive extensions `.pem`, `.crt`, `.cer`, `.der` on regular files. Other extensions are excluded. Content, not the extension, determines accepted encoding.
- Accept one complete DER X.509 certificate (reject trailing bytes or other objects) or a bounded sequence of PEM CERTIFICATE blocks separated only by ASCII whitespace. Strictly tokenize the entire bounded PEM input before invoking a certificate parser; reject unknown labels, headers, keys, malformed boundaries, non-whitespace outside blocks and bundles over 100. No permissive block extraction that ignores unrelated content.
- Reserve remaining per-scan certificate attempts for the whole bundle before parsing; if it cannot fit, report `not_attempted_budget` and stop. Reuse existing X.509 loaders and `core.certificate_inventory()` on each block, with one scan observation time.[5] Reject any invalid block or unsupported metadata atomically for that file; no partial success within a bundle. Count invocations even if later rejected.
- Never pass input to private-key, PKCS#12 or decryption loaders. An accidentally supplied secret file with an allowed extension may be read into bounded process memory before rejection; Python cannot guarantee secure memory erasure. Never retain or emit rejected bytes or raw error text. Document the distinction between no intentional secret extraction and no possible secret bytes in memory.

## 6. Proposed exact snapshot schema: 0.2-local-certificates

This is a new schema. Existing snapshots and collectors remain unchanged. Reject every unspecified field, duplicate key, contradictory count, invalid enum, excessive bound or invalid type. All listed fields are required unless expressly nullable. No arbitrary free-text findings or limitations. Timestamps are ISO 8601 UTC strings (explicit UTC offset, max 40 ASCII characters). Validate using bounded lengths and exact enums; no coercion.

| Object | Exact keys and constraints |
| --- | --- |
| top | `schema_version` = "0.2-local-certificates"; `tool_version` = current version (ASCII version token <= 32); `observed_at`; `source`; `status` = observed/partial/error; `observation_completeness` = selected_scope_enumerated/incomplete/failed; `authenticated` = false; `scope`; `coverage`; `entries` |
| source | `type` = "local_certificate_directory"; `scan_id` = fresh random 32 lowercase hex characters; `platform` = linux/macos in A1 |
| scope | `recursive`, `include_paths`, `local_confirmed` (true), all booleans. Hidden entries always excluded. |
| coverage | `stop_reason`, `entries_examined`, `candidate_open_attempts`, `bytes_read`, `certificate_parse_attempts`, `certificate_occurrences`, `outcome_counts` (exact keys are all outcome enums below, integer count including zeros) |
| entry | `entry_id` = integer 1..1,000, unique consecutive scan-local ordinal; `depth` = 1..4 and 1 if not recursive; `outcome`; `relative_path` (string or null); `candidate_open_attempted` (bool); `bytes_read` (int); `certificate_parse_attempts` (int); `certificates` (bounded array) |
| certificate occurrence | `certificate`, `findings`; array order is certificate block order (zero-based certificate index within entry) |
| certificate | Exactly the eight existing `_CERT_KEYS`: fingerprint_sha256 (64 lowercase hex), not_before and not_after (UTC timestamps), public_key_family (RSA/EC/DSA/Ed25519/Ed448/unknown), public_key_bits (null or 1..65536 with family consistency), signature_algorithm_oid (dotted decimal ASCII <= 128), signature_hash (null or ASCII algorithm token matching [A-Za-z0-9._+-]{1,64}), pqc_public_key_signal (classical_quantum_vulnerable or unknown, matching recognised key family). Require validity end >= start. Reuse intrinsic metadata and existing certificate validator; metadata outside this scope is rejected as unsupported, never truncated into a conflicting asset. |
| finding | Exactly `rule_id`, `severity`, `detail`, matching the five fixed rule/message/severity combinations emitted by the current `core.certificate_inventory()`: CERT_NOT_YET_VALID (high), CERT_EXPIRED (high), CERT_EXPIRING (medium), RSA_SHORT_KEY (high), LEGACY_CERT_HASH (high). At most one of each rule per occurrence. Reuse the existing finding validator and reject unrecognised values. Do not fabricate reference metadata. |

`relative_path` is null unless inclusion is requested and a safe relative path is available. Represent components separated by "/", reject empty, "." or ".." components, absolute/drive/UNC/device forms, NUL, control and surrogate characters. No backslash or colon in the portable output form. Maximum escaped JSON string size 512 bytes (including quotes). If unrepresentable or over limit, use null rather than altering the actual path. Never use a diagnostic path for opening a file. This field is for the raw local collector snapshot only; discard it on ingestion into inventory under both profiles.

**Entry outcomes** (complete enum):

- `observed` (one or more fully parsed certificates; no success evidence on any other outcome).
- `directory_opened` (directory opened/visited; no certificate evidence).
- Intentional exclusions: `excluded_extension`, `excluded_hidden`, `excluded_symlink_or_reparse`, `excluded_special_file`, `excluded_hardlink`, `excluded_cross_device`, `excluded_repeated_directory`, `excluded_nonrecursive`, `excluded_depth`.
- Incomplete/error: `invalid_format`, `metadata_unsupported`, `inaccessible`, `directory_enumeration_failed`, `changed_during_read`, `file_too_large`, `bundle_too_large`, `not_attempted_budget`, `omitted_output_budget`.

A visited directory whose enumeration fails must have its entry outcome changed to `directory_enumeration_failed` (reserve space for this change); an error enumerating the selected root is represented in `stop_reason`. Do not count unexamined entries. The entry record reflects actual work: open attempts include failed opens, bytes include rejected reads, and parse counts include failures. A successful entry requires `candidate_open_attempted=true`, positive bytes and parse count equal to its certificate list size. A non-file or excluded entry must have zero certificate evidence; reject incompatible work counters (e.g. intentional exclusions may have an open attempt after race detection but cannot have read/parsed data). A budget stop after work began uses the relevant outcome and actual counters; reserve room for terminal bookkeeping.

**Stop reasons:** `finished`, `entry_limit`, `file_limit`, `byte_limit`, `certificate_limit`, `time_limit`, `output_limit`, `root_enumeration_error`.

**Consistency:** `entries_examined == len(entries)`; each global work/occurrence count equals the sum of corresponding entry values; outcome counts match entries exactly; all per-entry/global caps hold and the output fits the serialized byte cap. Work counters for a failed or omitted bundle are retained even though no certificate evidence is emitted. Reject over-limit or contradictory claims atomically. Use `observed/selected_scope_enumerated` only when `stop_reason=finished` and all outcomes are observed, directory_opened or intentional exclusions. It means the explicitly restricted scan finished, not that every file was examined without exclusions. Any non-intentional failed entry or global stop makes `partial/incomplete`; a root enumeration failure before any entry is examined is `error/failed`. These rules also apply to empty scans. Never imply secure/compliant from zero findings. No inferred TLS/SSH/PQC key-establishment capability.

### Synthetic schema example (a completed, empty selected directory)

```json
{
  "schema_version": "0.2-local-certificates",
  "tool_version": "0.1.0.dev0",
  "observed_at": "2026-12-19T12:00:00+00:00",
  "source": {"type": "local_certificate_directory", "scan_id": "00000000000000000000000000000001", "platform": "linux"},
  "status": "observed",
  "observation_completeness": "selected_scope_enumerated",
  "authenticated": false,
  "scope": {"recursive": false, "include_paths": false, "local_confirmed": true},
  "coverage": {
    "stop_reason": "finished",
    "entries_examined": 0,
    "candidate_open_attempts": 0,
    "bytes_read": 0,
    "certificate_parse_attempts": 0,
    "certificate_occurrences": 0,
    "outcome_counts": {
      "observed": 0, "directory_opened": 0, "excluded_extension": 0,
      "excluded_hidden": 0, "excluded_symlink_or_reparse": 0,
      "excluded_special_file": 0, "excluded_hardlink": 0,
      "excluded_cross_device": 0, "excluded_repeated_directory": 0,
      "excluded_nonrecursive": 0, "excluded_depth": 0,
      "invalid_format": 0, "metadata_unsupported": 0, "inaccessible": 0,
      "directory_enumeration_failed": 0, "changed_during_read": 0,
      "file_too_large": 0, "bundle_too_large": 0,
      "not_attempted_budget": 0, "omitted_output_budget": 0
    }
  },
  "entries": []
}
```

The empty example is illustrative, not output of implemented code. For a synthetic successful entry, use the same envelope with this entry:

```json
{
  "entry_id": 1,
  "depth": 1,
  "outcome": "observed",
  "relative_path": null,
  "candidate_open_attempted": true,
  "bytes_read": 800,
  "certificate_parse_attempts": 1,
  "certificates": [
    {
      "certificate": {
        "fingerprint_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2028-01-01T00:00:00+00:00",
        "public_key_family": "RSA",
        "public_key_bits": 2048,
        "signature_algorithm_oid": "1.2.840.113549.1.1.11",
        "signature_hash": "sha256",
        "pqc_public_key_signal": "classical_quantum_vulnerable"
      },
      "findings": []
    }
  ]
}
```

Set coverage entries_examined=1, candidate_open_attempts=1, bytes_read=800, certificate_parse_attempts=1, certificate_occurrences=1 and outcome_counts.observed=1; all other outcome counts remain zero. For an invalid bundle with the same work counters, replace the outcome with invalid_format and certificates with [], set certificate_occurrences=0, set outcome_counts.invalid_format=1 and observed=0, and set status=partial / observation_completeness=incomplete. For a budget stop retain the actual work counts, use the matching stop_reason and make top-level coverage incomplete. Before coding, derive the remaining duplicate, root-error and budget fixtures from these shapes. All example metadata is synthetic.

## 7. Inventory identity, provenance and integrity

- Add the versioned schema to SUPPORTED_INPUT_SCHEMAS and the source/collector/completeness allowlists. Reuse existing atomic staging. Preserve all old schemas and graph caps.
- Generate an unpredictable scan_id once per invocation (e.g. secrets.token_hex(16)). Entry IDs are consecutive ordinals, not file or path hashes. No machine name, user name, root path or absolute location. A1 omits --source-label; explicit cross-scan linkage is deferred. Separate runs are distinct sources even if they find identical certs.
- Derive a deterministic source ID from source type, scan_id and a canonical evidence digest of the validated snapshot with optional paths removed (also exclude the include_paths toggle from evidence identity). Never hash relative or absolute paths into graph identities. An identical saved snapshot imported repeatedly from the same ingestion context is idempotent. Differing evidence with a reused scan ID stays separate rather than silently replacing observations. A scan ID/digest authenticates neither collector nor physical location.
- Add a scan summary observation, even for empty scans, carrying bounded scope/coverage evidence and the snapshot's status/completeness; derive fixed limitations from scope and outcome counters. Add an observation per certificate occurrence (entry_id, certificate index, SHA-256 fingerprint, source and observation time), and per incomplete/error entry (with no certificate). Intentional exclusions and visited directories remain in summary counts and raw snapshot; do not fabricate certificate observations for them. Use existing deterministic IDs with ingestion/evidence context; no optional paths enter graph identity or inventory. Expose one summary observation on add_record return.
- Deduplicate intrinsic certificate assets by full SHA-256 fingerprint; retain distinct observations for repeat certificates even within a bundle. Conflicting intrinsic metadata must reject the entire snapshot atomically. Findings attach only to the appropriate occurrence and asset using existing helpers.
- No inferred capabilities. For successful certificate occurrences, use `parsed_unverified` / `certificate_parsing` only on the existing trusted in-process path. Public add_record and offline JSON imports remain `imported_claim_unverified` / `imported_collector_claim`; independently_verified, authenticated and both reported identity/authentication indicators are false. Source presence is not trust validation.
- For each occurrence add `observed_by` and `contains_public_certificate`. The latter is a source-to-asset edge with `observation_id` referring to the occurrence, context usage_role "public_certificate_metadata" and the observation's verification status/context. Add a dedicated nullable `certificate_asset_id` observation field for the new collector (populated only for successful occurrences) for explicit binding. Keep `presents_certificate` for TLS, not directory discovery.
- Extend `verify_referential_integrity()`: contains_public_certificate requires a source of type local_certificate_directory, from_id equal to the occurrence observation's source_id, target existing certificate asset, observation collector local_certificates and certificate_asset_id equal to to_id. Require exactly one such edge per successful occurrence and none for summary/failure observations. Validate usage role and verification flags against the observation. Apply the same rules in both local and shareable graphs, rewriting certificate_asset_id along with all other IDs.
- The summary ensures budget-limited, failed and empty records retain coverage after ingestion. Use the existing coverage model with organisation_inventory_complete=false and no security conclusion. Add selected_scope_enumerated only as a scan-specific completeness enum; do not treat it as an organisation coverage claim.

## 8. Privacy and export

Build fresh shareable records via existing field/value allowlists. Permit only reviewed enum values for the new source, collector, completeness and usage role. The new relation and certificate_asset_id must survive consistent random graph-ID remapping. Drop scan_id, evidence digests, entry ordinals, optional paths, names, arbitrary text, certificate fingerprints, host/account identifiers and raw bytes. The local inventory also drops relative paths. If coverage counts are retained in a shareable summary, use only validated bounded integer counts and recognised enum labels; do not copy arbitrary evidence_summary. All six collections' IDs are randomised per export; original unchanged. Verify graph integrity after export. Counts, dates, key sizes and graph shape can still correlate infrastructure; shareable is not anonymous.

## 9. Native certificate store adapters (future B/C)

Windows: investigate a read-only public-certificate enumeration API for an explicitly selected user or machine store, with bounded counts and bytes, memory cleanup and permissions. Do not access private-key handles or perform revocation/network retrieval.

macOS: investigate an explicitly selected keychain's public certificate enumeration. Evaluate safe native bindings versus an absolute-path subprocess without a shell, bounded output/time and process cleanup. No broad keychain dump, unlock requests, key/password access or changes.

Validate official platform documentation and controlled native fixtures before selecting API or dependencies. Unsupported platforms fail clearly. Presence in a store does not imply active use, current trust or coverage of all application stores.

## 10. Implementation and acceptance gates

Proposed files: `src/crypto_guard/local_certificates.py`, `tests/test_local_certificates.py`, `tests/test_local_certificates_fs.py`, minimal CLI/inventory integration, README/PRIVACY/architecture/roadmap updates at implementation. Do not write collector code under this design PR.

Required tests (synthetic data and temporary operator-controlled local directories only; no real user stores):

1. DER/strict PEM, valid bundles, duplicate certificates, mixed key material, malformed/trailing data, bundle caps and atomic rejection. Preserve the existing single-file collector.
2. Required authorisation/locality flags before access, root/ancestor symlinks, root path rejection, hidden entries, loops, hard links, special files, cross-device detection, parent/file replacement and content-change races. Cover safe closure of every descriptor. Tests must verify unsupported runtime fails without traversal. POSIX fixtures run on Linux/macOS; Windows runs pure parser/schema tests and explicit unsupported command tests until A2 separately passes native fixture review.
3. Every work cap including failed/skipped input, oversized file, exact serialized byte budget with escaped paths, empty scan, incomplete directories, elapsed budget and one self-importable output with no changed inventory limits. Ensure the maximum retained payload is accepted by the existing import path after adapter support is added.
4. Adversarial JSON with malformed keys, IDs, field values, enum/coverage/counter contradictions and inconsistent evidence. Idempotent same-snapshot import, separate scans, duplicate cert occurrence preservation, atomic staged rollback on conflicting evidence or aggregate cap. Graph edge type, source and occurrence-to-asset binding, including shareable remap.
5. Sentinel privacy tests for paths, names, arbitrary strings and raw bytes. No collector network calls, filesystem writes, secret loaders or path echo in errors. Do not modify real stores.
6. Run full suite and the existing 9-job CI matrix (Windows/macOS/Linux × Python 3.11–3.13), with platform-specific coverage explicitly documented. A passing Windows suite for A1 does not certify Windows discovery.

**Approval required before implementation:** confirm POSIX-first staging, single-snapshot cap, explicit mount confirmation, strict bundle format, scan-local source identity and precise schema. A2, B and C require their own feasibility/security gates. No CBOM compliance or complete asset inventory claim.

## References for platform design

[1] Python 3.13 os documentation (descriptor-relative functions, support sets and scandir): https://docs.python.org/3.13/library/os.html  
[2] Microsoft, GetDriveTypeW: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew  
[3] Microsoft, CreateFileW (reparse handling and file/directory access): https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew  
[4] Microsoft, Reparse Points and File Operations: https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points-and-file-operations  
[5] cryptography X.509 reference: https://cryptography.io/en/latest/x509/reference/ 

The platform references support capability assessment. A2 native implementation and any claim of equivalent cross-platform race protection remain unverified and require separate review.
