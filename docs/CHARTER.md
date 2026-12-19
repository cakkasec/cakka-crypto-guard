# Project charter v1.0

**Project:** Cakka Crypto Guard
**Sponsor and maintainer:** Cakka Security
**Initiated:** 19 December 2026
**Model:** Apache-2.0 open-source software with optional paid professional services
**Target users:** IT/security practitioners in Myanmar, Southeast Asia and worldwide, including smaller businesses and civil society organisations.

## Purpose

Help organisations discover where cryptography is used, record evidence, identify immediate weaknesses and prepare for cryptographic change. Enable accessible self-assessment without sending sensitive infrastructure data to a service provider.

## Principles

- Every core discovery, assessment and export feature will be free to use.
- No required account, licence server, telemetry, cloud dashboard or external AI.
- Explicit, documented authorisation and narrow scan scope. No exploitation, credential collection or secret extraction.
- Metadata-only observations; no collection or export of private or symmetric key material.
- Describe coverage limits, uncertainty, source, time and tool version. A missing finding is not evidence that an asset is secure.
- Keep outputs local by default. Customers control disclosure and retention.
- Use maintained cryptographic libraries and standards, not bespoke primitives.
- English documentation first, followed by reviewed Myanmar-language documentation.

## Scope of the initial prototype

One public certificate file and one authorised TLS endpoint at a time; JSON results; expiry and selected public-key/signature observations. This is a learning and engineering milestone, not a production-ready professional scanner.

## Measures of success

1. Reproducible unit and controlled integration tests with known expected observations.
2. No secret key data in output, diagnostics, logs, test fixtures or tracked files.
3. Explicit reporting of failed or incomplete observations.
4. Validated CBOM interoperability before claiming standards compliance.
5. Controlled pilots with consenting organisations after security review and documented methodology.
6. Independent feedback from small IT teams on usability and value.

## Sustainability and governance

Free self-service use and best-effort public community support. Paid services may include installation and onboarding, authorised organisation-wide assessments, manual verification, management reporting, remediation assistance, training and monitoring support. Fees are based on agreed scope and expertise, not access to core software. No pricing, support SLA, audit assurance or legal compliance claim is established by this charter.

Before customer engagement: check relevant regulations, customer/human-rights due diligence, contractual scope, operational safety, report ownership, transfer and deletion procedures. Do not require publication of client inventories.

Academic research use is a separate activity requiring institutional review, consent where appropriate, and permission to use data.
