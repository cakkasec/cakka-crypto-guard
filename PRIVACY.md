# Privacy and data handling

The prototype has no telemetry, account, cloud storage or AI integration. Its only tool-initiated network operations are explicitly requested TLS or SSH (Stage 1) observations (DNS and TCP/TLS/SSH traffic may be visible to network operators and the target). Installation and package management may independently use network access.

Do not pass private-key files, secrets, credentials or sensitive configuration files. The file collector accepts only a single public certificate. The SSH collector performs no authentication and never requests or handles credentials or private keys; raw server software banners are omitted by default unless `--include-banner` is explicitly supplied. An incorrectly supplied file may be read into process memory before rejection; raw content is never emitted by the collector. No directories are traversed. The tool does not read key stores or request private keys.

Output is a local JSON stream containing selected certificate metadata, endpoint (including `source.connected_address`, the resolved peer IP for SSH observations), certificate fingerprint, observation time and findings. Those details can still reveal infrastructure information. Protect stdout capture and redirected files, avoid public issue attachments, agree on retention and delete reports when no longer needed. No automatic upload or persistent storage is implemented.

Before sharing a report with Cakka Security or another party, review and redact it and agree on a secure channel, purpose, access and deletion. Professional engagements require their own documented data handling terms.
