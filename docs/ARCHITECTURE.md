# Architecture

```
        +-------------------------+        +----------------------+
        |  agent (MCP client)     |        |  Terminal 3 cluster  |
        |  did:t3n:agent-xxxx     |        |  DID / delegation    |
        +------------+------------+        |  sealed vault / usage|
                     |  tools/call         +----------+-----------+
                     v                                |
        +-------------------------+                   |
        |  sentinel MCP server    |  delegation check  |
        |  (mcpserver.py)         |-------------------+
        +------------+------------+
                     |
      +--------------+---------------+-------------------+
      |              |               |                   |
  Policy         Ledger         Redactor           Traction
  (core.py)      (ledger.py)    (core.py)          (traction.py)
      |              |               |                   |
      +--------------+---------------+-------------------+
                     |
              JSONL files + Ed25519 signed receipts
```

## Request flow

1. An agent calls `sentinel_authorize` with its DID and role.
2. Sentinel evaluates the policy. No matching rule → **deny**.
3. If allowed, the decision carries obligations. The caller must honour them (redact, route to the vault, ask a human).
4. The action is appended to the ledger: canonical JSON → `sha256` chain → Ed25519 signature.
5. The call is counted for traction (unique DID, calls, credits).

## Trust model

* **Deny by default.** A policy without a matching rule denies the request.
* **Least privilege.** Data classes (`public`, `internal`, `pii`, `secret`) and scopes bound what an agent may touch.
* **Separation of duties.** `researcher` reads non-personal data; only `curator` may ask the sealed vault; only `owner` may touch `secret`.
* **Verifiable history.** Every entry is signed and chained, so tampering is detectable after the fact.
* **No false assurance.** If the Terminal 3 SDK or the credentials are missing, the bridge reports `not_configured` instead of approving anything.

## Data flow for personal data

```
agent  --{{user.passport_no}}-->  sealed vault (T3N enclave)  -->  processed result
```

The agent never holds the raw value, so the model context cannot leak it. Sentinel's part is to make that the *only* allowed path: a `pii` read outside a `vault_request` obligation is denied by the policy.
