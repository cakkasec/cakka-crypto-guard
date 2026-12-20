# Use cases

Cakka Crypto Guard is a local-first cryptographic asset discovery toolkit. It helps IT and security teams build an evidence-based inventory of public X.509 certificates and cryptographic metadata from explicitly authorised TLS and SSH endpoints.

It is currently a developer preview. Use it for controlled pilots and baseline discovery, not as a comprehensive cryptographic audit, compliance attestation, validated CBOM generator or proof of quantum readiness.

## Before any real pilot

- Obtain written authorisation for every endpoint, certificate store and local directory in scope.
- Start with synthetic examples, then a small pilot such as 5–10 important services.
- Review the source code and follow your organisation's software approval, data-handling and change-management rules.
- Save JSON reports only in an approved, access-controlled location.
- Do not commit real reports, certificates, private keys or infrastructure details to GitHub.
- Treat the shareable profile as potentially sensitive. It removes direct identifiers, but it is not guaranteed anonymous.

## 1. Public-sector or government technology security manager

### Problem

Architecture documents may say that services use modern TLS and managed certificates, but the deployed estate can drift. Different agencies, vendors and legacy systems may use different certificate issuers, key types, TLS versions, cipher suites and SSH algorithms. Leadership may ask, “How strong is our cryptography, and what must change before post-quantum migration?”

### Pilot

Select a representative set of authorised services:

- public citizen-facing portals;
- internal APIs;
- administrative interfaces;
- SSH bastions or managed servers;
- public certificates from an approved certificate inventory.

Run authorised TLS, extended TLS, SSH and certificate checks, then merge the JSON snapshots into a local inventory.

### What to review

- certificate expiry, signature algorithm and public-key type/size (certificate issuer, subject and SAN details are intentionally excluded from current collector output, so review those separately from an approved source if needed);
- TLS versions and cipher suites actually observed;
- SSH advertised key-exchange, host-key, encryption and MAC algorithms (advertised host-key algorithms only; actual host keys are not verified);
- inconsistent configurations between similar services;
- certificates or endpoints with no clear owner;
- classical RSA, ECDSA and Ed25519 exposure that needs post-quantum migration planning;
- vendor systems that may be difficult or slow to upgrade.

### Decision it supports

Create a register linking each service to its owner, criticality, data lifetime, certificate expiry, observed cryptography, vendor dependency and migration difficulty. Prioritise internet-facing services, long-lived sensitive data, expiring certificates, weak configurations and long vendor upgrade cycles.

### Limit

A pilot result describes only the observed scope. It does not assess source code, private keys, HSMs/KMS, databases, application cryptography or data-at-rest encryption.

## 2. Company IT security manager preparing for post-quantum migration

### Problem

The organisation knows post-quantum migration is coming but does not know where classical public-key cryptography is deployed, which services depend on it, or which vendors control the upgrade path.

### Pilot

Inventory the company's most important customer portals, VPN or identity endpoints where TLS is exposed, mail/API services, SSH administration paths and public certificates.

### What to review

- where RSA, ECDSA or Ed25519 certificates are used, and which SSH host-key algorithms are advertised (SSH reports advertised host-key algorithms only; actual host keys are not verified);
- TLS versions and cipher suites observed, noting that TLS alpha.2 cannot yet determine whether negotiated key establishment is classical or post-quantum, so that determination must come from another approved source for now;
- certificate lifetimes and renewal automation;
- services with unknown ownership or no migration owner;
- differences between production, staging and vendor-hosted environments.

### Decision it supports

Build a migration backlog ordered by exposure, data lifetime, business criticality and replaceability. Use the inventory in vendor discussions: ask each supplier what algorithms are supported today, what hybrid/PQC roadmap exists, and what customer action will be required.

## 3. Certificate expiry and ownership clean-up

### Problem

Expired or forgotten certificates cause outages. Security teams may also discover certificates issued to old domains, former vendors or services nobody owns.

### Pilot

Inspect approved public certificate files and, on Linux/macOS, an explicitly selected local directory of public certificates. Compare the results with authorised TLS endpoints.

### What to review

- expiry dates and renewal windows;
- signature algorithm (certificate issuer, subject and SAN details are intentionally excluded from current collector output);
- key type and size;
- certificates that no longer match the service on the evidence collected, noting that SAN details are intentionally excluded from current collector output and must be checked separately from an approved source if needed;
- duplicate, orphaned or unexpected certificates;
- mismatch between the certificate on disk and the certificate actually served by TLS on collected expiry, key and signature evidence.

### Decision it supports

Assign an owner and renewal method for every certificate, remove obsolete certificates through normal change control, and schedule repeat checks before expiry.

## 4. Civil-society organisation with a small IT team

### Problem

A small NGO or civil-society organisation may rely on a website host, email provider, VPN, cloud services and a few servers, without a dedicated cryptographic inventory platform or specialist staff.

### Pilot

Check the public website, donation or case-management portal, mail-related TLS endpoints where authorised, and any SSH-administered server. Keep reports local and access-controlled because infrastructure details may be sensitive.

### What to review

- whether certificates are valid and renewed on time;
- whether TLS and SSH configurations look modern and consistent;
- which provider controls each service;
- what would break if a certificate, domain or vendor account were lost;
- which systems need provider questions or professional help.

### Decision it supports

Produce a short action list: renew, reconfigure, ask the provider, replace the service, or accept and monitor the risk. The shareable profile can support a safer discussion with a trusted adviser after human review, but it must not be treated as anonymous.

## 5. Consultant, MSP or internal audit team

### Problem

A consultant needs repeatable evidence across client or business-unit services without uploading sensitive infrastructure data to a vendor cloud.

### Pilot

Agree scope and authorisation in writing. Run the same bounded checks for each in-scope service, keep the local inventory under the client's data-handling rules, and use the shareable profile only when a minimised export is explicitly approved.

### What to review

- baseline differences between environments or business units;
- repeated weak patterns, such as legacy TLS, old SSH algorithms or manual certificate renewal;
- evidence gaps where ownership or scope is unclear;
- remediation progress by repeating the same checks after change.

### Decision it supports

Turn findings into a prioritised remediation plan with owners and dates. Crypto Guard provides discovery evidence; professional judgement is still required for risk rating, compliance interpretation and remediation design.

## 6. Change verification after remediation

### Problem

A team upgrades a load balancer, renews certificates or hardens SSH, but needs evidence that the deployed service actually changed.

### Pilot

Capture an authorised baseline before the change and repeat the same checks afterwards.

### What to review

- certificate expiry, key and signature changes (certificate issuer, subject and SAN details are intentionally excluded from current collector output, so issuer changes are not shown);
- TLS version/cipher changes;
- SSH advertised algorithm changes;
- unexpected differences between nodes or regions.

### Decision it supports

Close the change only when the observed deployed cryptography matches the intended configuration, or record the remaining gap as a follow-up risk.

## 7. Training and tabletop exercise

### Problem

Cryptographic inventory and post-quantum migration are new topics for many IT teams. Training with real infrastructure data can be unnecessary and risky.

### Pilot

Use the synthetic examples and offline quick-start. Ask participants to interpret the inventory, identify expiry/ownership/algorithm questions, and draft a migration priority list.

### Decision it supports

Teach the workflow safely before any real pilot: scope, authorisation, evidence collection, data handling, interpretation and limitations.

## Example workflow

Install from the versioned release and try synthetic examples first. Then, for explicitly authorised targets only:

```bash
crypto-guard certificate /path/to/public-certificate.crt > reports/cert.json
crypto-guard tls service.example.org --port 443 --authorized > reports/tls.json
crypto-guard tls-extended service.example.org --port 443 --probe-versions --probe-ciphers --authorized > reports/tls-extended.json
crypto-guard ssh host.example.org --port 22 --authorized > reports/ssh.json
crypto-guard inventory reports/cert.json reports/tls.json reports/ssh.json --profile local > reports/inventory-local.json
```

Create the reports directory yourself first and store outputs in an approved, access-controlled location.

## What Crypto Guard does not do

- It does not scan source-code repositories or application crypto libraries.
- It does not inspect private keys, HSMs/KMS, databases or data-at-rest encryption.
- Certificate issuer, subject and SAN details are intentionally excluded from current collector output.
- TLS discovery observes selected endpoints and does not enumerate every protocol, cipher, chain or key-establishment option. TLS alpha.2 cannot yet determine whether negotiated key establishment is classical or post-quantum.
- SSH Stage 1 reports advertised algorithms only, without authentication or host-key verification. SSH reports advertised host-key algorithms only; actual host keys are not verified.
- Imported JSON remains an imported claim, not independently verified evidence.
- Results do not certify security, compliance or quantum readiness.

## Feedback we want

If you try a pilot, please share sanitised feedback through GitHub Issues: what worked, what was confusing, which output fields were missing, and whether HTML management reporting, inventory diff, CBOM export, SARIF/code-scanning import or CMDB integration would help. Do not attach real inventories, certificates, keys or sensitive infrastructure details.
