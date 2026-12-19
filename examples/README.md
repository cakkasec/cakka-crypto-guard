# Synthetic examples

These are invented, non-operational fixtures for the developer preview. The fingerprint and scan identifier are illustrative values. There are no actual certificates, keys, hostnames or organisation identifiers.

- [synthetic-local-certificates.json](synthetic-local-certificates.json): one illustrative local certificate snapshot.
- [synthetic-inventory.json](synthetic-inventory.json): the corresponding local inventory produced by the CLI.

From the repository root after installing:

```bash
crypto-guard inventory examples/synthetic-local-certificates.json --profile local
crypto-guard inventory examples/synthetic-local-certificates.json --profile shareable
```

The generated inventory timestamp may differ from the example. The shareable profile randomises IDs each time. Imported evidence remains unverified. These examples demonstrate the data structure only and do not assess a real system.
