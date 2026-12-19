# Roadmap

| Milestone | Work and acceptance gate |
| --- | --- |
| 0 Foundation | Charter, architecture, licence, privacy, contribution and disclosure process, reproducible tests. **Complete.** |
| 1 Discovery | One public X.509 file and TLS source (prototype); Phase 1A Stage 1 read-only SSH transport metadata discovery (**merged via PR #1**); Stage 2 SSH host-key inspection deferred pending separate design review. Phase 1B extended verified TLS (**merged via PR #3**, `82e5c57`). Phase 1C-A1 local public certificate file discovery on supported POSIX runtimes (**merged via PR #5**, `3679b56`; design approved in PR #4); 1C-A2 Windows directory adapter and 1C-B/1C-C native Windows/macOS stores require separate feasibility and security gates. Controlled fixtures for failure and success; no secret extraction. |
| 2 Inventory | Phase 1D Unified Cryptographic Inventory Model `0.2-inventory` (**merged via PR #2** — full-length SHA-256 IDs, atomic conflict checks, allowlisted `shareable` export, untrusted import boundaries); Phase 1E-Lite CSV/offline HTML reports (next after developer alpha); future CycloneDX 1.6 CBOM export validated against the official versioned schema. Test report rendering without leaking sensitive information. |
| 3 PQC | Classify algorithm roles and dependencies, confidence and missing evidence, prioritisation and migration planning. Review rules against current NIST guidance and validate against known configurations. |
| 4 Internal pilot | Written scope for Cakka-owned infrastructure, local processing, manual validation, incident procedure, false-positive/negative analysis, dependency review. |
| 5A Developer alpha | Alpha.1 source release published. Alpha.2 launch-hardening candidate under review. Versioned release, tested installation, synthetic inventory and clear limits. |
| 5B Public beta | Cross-platform tests, accessibility/usability review, bilingual EN/MM quick-start, security review, release notes, signed/checksummed packages where feasible. |
| 6 Services | Optional paid scoped assessments and training. Customer due diligence, service terms, privacy/retention agreement, methodology and clear limits before engaging. |

Prioritise one milestone at a time. No deadlines are promised. A GUI or hosted dashboard is outside the first release.
