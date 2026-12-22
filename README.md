# Sentinel

**A trust, governance and privacy guardrail for AI agents — built for the Terminal 3 Agent Developer Platform.**

Sentinel sits between an agent and the data it touches. Before every action it asks three questions:

1. **Who is asking?** — the agent's Terminal 3 DID and the delegation grant behind it.
2. **Is this allowed?** — a least-privilege policy: action, data class, scope. No rule, no action.
3. **What may be written down?** — personal data and secrets are redacted, subjects are stored as pseudonyms, and every decision lands in a tamper-evident, signed ledger.

It also answers the question the Terminal 3 grant is graded on: **how many unique DIDs are actually using this, and how many credits did they consume?**

---

## Why Terminal 3

Terminal 3 gives every agent a decentralised identifier with hard scoped permissions (`did:t3n:agent-7f3a`), a delegation grant that can be checked against the cluster, a private data vault that executes inside a sealed enclave, and a signed usage report for credits. Sentinel uses exactly those primitives:

| Primitive | Used by Sentinel for |
|---|---|
| Agent DID (`did:t3n:agent-*`) | the identity that every request is evaluated against |
| Delegation grant (`checkDelegation`) | confirming the agent may act *for that owner* before it does |
| Private Data Vault | the only sanctioned path for `pii`/`secret` data classes — the raw value never reaches the model |
| Usage / credits | the traction metric the grant is gauged on |

The T3 specific calls live in a small Node bridge ([t3/gateway.mjs](t3/gateway.mjs)) that uses the official SDK (`@terminal3/t3n-sdk` 5.49.0, `@terminal3/t3n-client` 0.11.0). Everything else is pure Python with no third party runtime dependency beyond `PyYAML` and `cryptography`.

---

## What it does

**Govern** — `policy.yaml` binds agents to actions, data classes and scopes. A request that matches no rule is **denied**. Decisions carry *obligations* (`redact_before_log`, `vault_request`, `human_review`, `never_store_raw`) that the caller must honour.

**Protect** — `sentinel scrub` removes emails, phone numbers, cards, IBANs, API keys, bearer tokens, IPs and national ids before text ever enters a model context. Subjects in the audit trail are stored as HMAC pseudonyms: correlatable, not reversible.

**Verify** — every action is appended to a hash-chained ledger (`sha256(prev_hash + canonical entry)`) and signed with Ed25519. Edit one byte and `sentinel verify` fails; the demo shows it happening.

**Measure** — `sentinel traction` reports unique DIDs, calls and platform credits consumed, exactly the metric the grant is gauged on, ready to be published as a dashboard.

---

## Quick start

```bash
pip install -r requirements.txt

python3 -m sentinel.cli --dir .sentinel init     # workspace, policy, Ed25519 signing key
python3 -m sentinel.cli --dir .sentinel demo     # the full scenario (7 steps)
python3 -m pytest -q                            # 33 tests
```

Individual commands:

```bash
# who may read what?
python3 -m sentinel.cli authorize --did did:t3n:agent-49e9b2a2 --role researcher \
    --action read --resource docs/orders/2026-12-22 --data-class pii
# -> DENY  data class 'pii' not permitted (allowed: ['internal', 'public'])

# clean a text before it reaches the model
python3 -m sentinel.cli scrub --text "maria.lopez@example.com, +34 600 123 456, card 4111 1111 1111 1111"

# record and verify
python3 -m sentinel.cli record --did did:t3n:agent-49e9b2a2 --action read --resource docs --data-class public
python3 -m sentinel.cli verify
python3 -m sentinel.cli report
python3 -m sentinel.cli traction --export dashboard.json
```

---

## Use it as an MCP server

Any agent that speaks MCP can call the guardrail before touching sensitive data:

```bash
python3 -m sentinel.cli --dir .sentinel mcp
```

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sentinel_authorize","arguments":{
  "did":"did:t3n:agent-49e9b2a2","role":"researcher","action":"read","data_class":"pii"}}}
```

Tools: `sentinel_scrub`, `sentinel_authorize`, `sentinel_attest` (signed receipt), `sentinel_traction`.
Every call is authorized against the policy, written to the ledger and counted for traction.

Client config:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "python3",
      "args": ["-m", "sentinel.cli", "--dir", "/absolute/path/.sentinel", "mcp"],
      "env": {"SENTINEL_COLOR": "0"}
    }
  }
}
```

---

## Enable the live Terminal 3 path

```bash
npm install @terminal3/t3n-sdk @terminal3/t3n-client
export T3_NODE_MODULES=$PWD/node_modules
export T3_ENV=sandbox            # sandbox | testnet | production
python3 -m sentinel.cli t3 status
```

Without the SDK or without credentials the bridge answers `not_configured`. **Sentinel never fabricates a Terminal 3 verdict**: a missing dependency is reported as a missing dependency, not as "allowed".

---

## Repository layout

```
sentinel/
  core.py        policy engine, redaction, pseudonyms
  ledger.py      hash-chained, Ed25519 signed audit trail
  identity.py    DIDs, roles, scopes, delegation grants
  traction.py    unique DIDs, calls, credits consumed
  t3.py          Python side of the Terminal 3 bridge
  mcpserver.py   MCP server (JSON-RPC 2.0 over stdio)
  cli.py         command line interface
  demo.py        the scripted end-to-end scenario
t3/gateway.mjs   Node bridge on the official Terminal 3 SDK
tests/           33 tests: policy, redaction, ledger, identity, traction, MCP, CLI
docs/            architecture, security notes, the DoraHacks submission text
demo/            the demo video and the script that generates it
```

---

## Demo

The video in [demo/sentinel-demo.mp4](demo/sentinel-demo.mp4) is a real screen recording of the code in this repository: the policy denying a personal-data read, the scrubber removing an email, a phone, a card, an API key and an IP, the curator asking the sealed vault for the one value the model must never see, three signed ledger entries, and the chain breaking the moment somebody edits the ledger by hand.

Regenerate it with `python3 demo/make_video.py` (needs `pillow` and `ffmpeg`).

---

## Honest scope

* What runs today, tested, in this repository: policy engine, redaction, pseudonyms, signed hash-chained ledger, MCP server, CLI, traction accounting, the demo.
* What needs Terminal 3 credentials: live delegation checks, sealed-vault calls, platform credit reporting. The code path exists and uses the official SDK, but it has not been run against a live tenant in this submission.
* Roadmap: publishing the guardrail as a WASM contract on the Terminal 3 contract registry so it can be dispatched through the T3 MCP funnel, and a public traction dashboard fed by `sentinel traction`.

## License

MIT — see [LICENSE](LICENSE).
