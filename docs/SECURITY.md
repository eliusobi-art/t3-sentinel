# Security notes

## What Sentinel stores

* **Ledger**: DID, action, resource, data class, decision, obligations, pseudonym, timestamp, hash chain, signature.
* **Traction log**: DID, counters, timestamps.
* **Never stored**: raw personal data, raw secrets, API keys, card numbers, raw subject identifiers.

Subjects are stored as `psn_<hmac-sha256[:16]>`. With the pseudonymisation key (kept at 0600 in `.sentinel/signing.key`) the mapping can be re-derived for a legitimate audit; without it, it cannot.

## Redaction

The filter targets emails, phone numbers, card numbers, IBANs, API keys and bearer tokens, IP addresses and US national ids. It is a best-effort filter, not a DLP product: the policy is what guarantees the data class, redaction is the second line of defence.

## Cryptography

* Audit chain: `sha256(canonical_json(entry))`, each entry carrying the previous entry's hash.
* Signatures: Ed25519 (`cryptography`), one signing key per workspace, file mode 0600.
* Pseudonyms: HMAC-SHA256 with the same workspace key.

## Network

Sentinel itself never phones home. Only the optional Terminal 3 bridge talks to a cluster, and only when the operator configured it.

## Honest limits

* Redaction can miss an unusual identifier format.
* The signing key is stored next to the ledger; production deployments should move it to a secret manager.
* The guardrail protects what agents pass through it. Data that never reaches Sentinel is out of scope.
