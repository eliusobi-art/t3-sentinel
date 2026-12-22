"""Minimal MCP server (JSON-RPC 2.0 over stdio).

Other agents call these tools before touching sensitive data. Every call is
authorized against the policy, written to the tamper-evident ledger and
counted for the traction metric.

No third party dependency: MCP's stdio transport is line delimited JSON, so
the whole server is a couple of hundred lines of standard library.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List

from .core import Policy, pseudonym, redact
from .ledger import Ledger
from .traction import TractionTracker

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "sentinel_scrub",
        "description": "Redact personal data and secrets from a text before it enters a model context.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "text to clean"}},
            "required": ["text"],
        },
    },
    {
        "name": "sentinel_authorize",
        "description": "Check whether an agent may perform an action on a resource and data class.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "did": {"type": "string"},
                "role": {"type": "string"},
                "action": {"type": "string"},
                "resource": {"type": "string"},
                "data_class": {"type": "string", "enum": ["public", "internal", "pii", "secret"]},
                "scope": {"type": "string"},
            },
            "required": ["did", "role", "action"],
        },
    },
    {
        "name": "sentinel_attest",
        "description": "Append a signed, hash-chained receipt of an agent action to the audit ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "did": {"type": "string"},
                "action": {"type": "string"},
                "resource": {"type": "string"},
                "data_class": {"type": "string"},
                "decision": {"type": "string", "enum": ["allow", "deny"]},
                "subject": {"type": "string", "description": "identifier; stored only as a pseudonym"},
                "credits": {"type": "number", "description": "platform credits consumed by this call"},
            },
            "required": ["did", "action"],
        },
    },
    {
        "name": "sentinel_traction",
        "description": "Return the traction metrics: unique DIDs, calls and credits consumed.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class SentinelServer:
    def __init__(self, workspace):
        self.ws = workspace

    def policy(self) -> Policy:
        return self.ws.policy()

    def handle_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if name == "sentinel_scrub":
            cleaned, findings = redact(str(arguments.get("text", "")))
            return {"redacted": cleaned, "findings": findings}
        if name == "sentinel_authorize":
            decision = self.policy().authorize(
                {"did": arguments.get("did", ""), "role": arguments.get("role", "")},
                arguments.get("action", ""),
                resource=arguments.get("resource", ""),
                data_class=arguments.get("data_class"),
                scope=arguments.get("scope", ""),
            )
            self._track(arguments.get("did", ""), decision.allowed, arguments.get("credits", 0.0))
            return decision.to_dict()
        if name == "sentinel_attest":
            ledger: Ledger = self.ws.ledger()
            entry = ledger.append(
                actor_did=arguments.get("did", ""),
                action=arguments.get("action", ""),
                resource=arguments.get("resource", ""),
                data_class=arguments.get("data_class", "internal"),
                decision=arguments.get("decision", "allow"),
                subject=pseudonym(arguments.get("subject", ""), self.ws.key())
                if arguments.get("subject")
                else "",
                meta={"via": "mcp"},
            )
            credits = float(arguments.get("credits", 0.0) or 0.0)
            self._track(arguments.get("did", ""), entry.decision == "allow", credits)
            return {"receipt": entry.hash, "seq": entry.seq, "prev_hash": entry.prev_hash}
        if name == "sentinel_traction":
            return self.ws.traction().snapshot()
        raise ValueError(f"unknown tool: {name}")

    def _track(self, did: str, allowed: bool, credits: float = 0.0) -> None:
        if not did:
            return
        tracker: TractionTracker = self.ws.traction()
        tracker.record(did, allowed=allowed, credits=credits, estimated_units=1.0)

    def dispatch(self, request: Dict[str, Any]) -> Dict[str, Any]:
        method = request.get("method")
        request_id = request.get("id")
        try:
            if method == "initialize":
                result: Dict[str, Any] = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sentinel", "version": "0.1.0"},
                }
            elif method in ("tools/list", "listTools"):
                result = {"tools": TOOLS}
            elif method in ("tools/call", "callTool"):
                params = request.get("params", {})
                payload = self.handle_tool(params.get("name", ""), params.get("arguments", {}))
                result = {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                    "isError": False,
                }
            elif method == "ping":
                result = {}
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": f"method not found: {method}"},
                }
        except Exception as exc:  # pragma: no cover - defensive
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32603, "message": str(exc)},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


def serve(workspace) -> int:
    server = SentinelServer(workspace)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = server.dispatch(request)
        if response.get("id") is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0
