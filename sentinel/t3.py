"""Bridge to the official Terminal 3 Developer Platform.

The Terminal 3 Agent Developer Kit is a Node/TypeScript SDK
(`@terminal3/t3n-sdk` + `@terminal3/t3n-client`). Sentinel is written in
Python, so the T3 specific calls live in a tiny Node bridge
(`t3/gateway.mjs`) and this module shells out to it.

The bridge talks to the documented client API:

    discoverWhoami()                  -> who the session is
    discoverCheckDelegation(params)   -> delegation grant verdict
    discoverListContracts(params)     -> contracts the tenant may call
    invoke(request)                   -> call a contract (e.g. a sealed vault)
    NODE_URLS / Environment           -> cluster endpoints (sandbox|testnet|production)

Nothing here is required for the local guardrail to work: without the SDK or
without credentials the bridge reports `not_configured` instead of pretending
to have checked anything. Sentinel never fabricates a T3 verdict.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, Dict, List, Optional

BRIDGE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "t3", "gateway.mjs")
DEFAULT_ENVIRONMENT = "sandbox"


class T3Gateway:
    """Thin, honest wrapper around the Terminal 3 Node SDK."""

    def __init__(self, environment: Optional[str] = None, node_modules: Optional[str] = None):
        self.environment = environment or os.environ.get("T3_ENV", DEFAULT_ENVIRONMENT)
        self.node_modules = node_modules or os.environ.get("T3_NODE_MODULES", "")

    # -- availability -----------------------------------------------------
    def node_binary(self) -> Optional[str]:
        return shutil.which("node")

    def sdk_present(self) -> bool:
        if not self.node_modules:
            return False
        return os.path.isdir(os.path.join(self.node_modules, "@terminal3"))

    def status(self) -> Dict[str, Any]:
        node = self.node_binary()
        return {
            "bridge": BRIDGE_PATH,
            "bridge_present": os.path.exists(BRIDGE_PATH),
            "node": node or "",
            "node_modules": self.node_modules,
            "sdk_present": self.sdk_present(),
            "environment": self.environment,
            "configured": bool(node) and self.sdk_present(),
            "hint": (
                "npm install @terminal3/t3n-sdk @terminal3/t3n-client "
                "&& export T3_NODE_MODULES=$PWD/node_modules"
            ),
        }

    # -- calls ------------------------------------------------------------
    def _call(self, op: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self.node_binary():
            return {"status": "not_configured", "reason": "node is not installed", "op": op}
        if not os.path.exists(BRIDGE_PATH):
            return {"status": "not_configured", "reason": f"missing bridge {BRIDGE_PATH}", "op": op}
        request = {"op": op, "environment": self.environment}
        request.update(payload or {})
        env = dict(os.environ)
        if self.node_modules:
            env["T3_NODE_MODULES"] = self.node_modules
        try:
            proc = subprocess.run(
                [self.node_binary(), BRIDGE_PATH],
                input=json.dumps(request),
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return {"status": "error", "reason": "timeout talking to the T3 cluster", "op": op}
        if proc.returncode != 0:
            return {
                "status": "error",
                "reason": (proc.stderr or proc.stdout or "bridge failed").strip()[:500],
                "op": op,
            }
        try:
            return json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception:
            return {"status": "error", "reason": "unreadable bridge output", "raw": proc.stdout[:500]}

    def whoami(self) -> Dict[str, Any]:
        return self._call("whoami")

    def check_delegation(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._call("check_delegation", {"params": params})

    def list_contracts(self, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._call("list_contracts", {"params": params or {}})

    def invoke_contract(self, request: Dict[str, Any]) -> Dict[str, Any]:
        return self._call("invoke", {"request": request})

    def credits(self) -> Dict[str, Any]:
        return self._call("credits")
