# DoraHacks submission — Terminal 3 Build+Scale Agent Micro Grant

Everything the judge needs, ready to paste. Deadline: **2026-12-24 15:59 UTC**.

## Title

Sentinel — the trust, governance and privacy guardrail for AI agents

## One line

An MCP guardrail that checks every agent action against a least-privilege policy, redacts personal data, writes a signed tamper-evident audit trail, and reports the credits consumed per unique DID.

## Description (paste into DoraHacks)

Sentinel is a guardrail that other agents call before they touch sensitive data. It answers three questions on every request: who is asking (Terminal 3 DID + delegation grant), is this allowed (least-privilege policy over action, data class and scope), and what may be written down (redaction, pseudonyms, signed hash-chained ledger).

It is built on the Terminal 3 Agent Developer Platform. Agents are identified by their Terminal 3 DID, the delegation grant behind them is checked with the delegation check API, personal data only ever reaches a sealed vault (placeholder values such as `{{user.passport_no}}`, the raw value stays in the enclave), and platform usage is read from the signed usage report so the traction metric is the platform's, not ours.

What is already working in this repository, with tests: the policy engine (deny by default, no rule no action), the redaction filter for emails, phones, cards, IBANs, API keys, bearer tokens, IPs and national ids, HMAC pseudonyms for audit subjects, an Ed25519 signed hash-chained audit ledger that detects a single-byte edit, an MCP server exposing four tools, a CLI, and traction accounting per unique DID.

Every agent can install it as an MCP server in one config block, which is how the unique-DID count grows: each new agent DID that calls the guardrail is a new counted DID and new consumed credits, visible in `sentinel traction` and exportable as a public dashboard.

## Links

* Repository: `https://github.com/eliusobi-art/t3-sentinel`
* Demo video: `https://github.com/eliusobi-art/t3-sentinel/blob/main/demo/sentinel-demo.mp4` (download the raw file from `raw.githubusercontent.com`)
* Live demo script: `demo/make_video.py`
* Traction dashboard generator: `demo/dashboard.py`

## Tech stack

Python 3.11 (stdlib + PyYAML + cryptography) for the guardrail, Node.js for the Terminal 3 bridge (`@terminal3/t3n-sdk` 5.49.0, `@terminal3/t3n-client` 0.11.0), MCP over stdio, JSON-RPC 2.0.

## Why it fits the tags

* **governance** — policies in versioned YAML, obligations attached to every decision, deny by default.
* **trust** — delegation grants checked against the Terminal 3 cluster, Ed25519 signed receipts, verifiable ledger.
* **security** — secrets and personal data never enter a model context; no telemetry, no outbound calls.
* **privacy** — pseudonymous subjects, data minimisation, sealed vault as the only path for `pii`/`secret`.
* **agent / agentic** — an MCP server other agents call, not an app a human operates.
