"""Traction metrics: unique DIDs, calls and credits consumed.

The Terminal 3 grant is gauged on "credits consumed across unique DIDs" plus
a submitted user dashboard. Sentinel therefore tracks, per agent DID, how many
times it called the guardrail and how many platform credits were consumed on
its behalf, and can export that as a dashboard payload.

Credits reported by the platform are used when available; otherwise the local
counter records `estimated_units` and says so explicitly, so a dashboard
never presents simulated numbers as platform data.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class AgentUsage:
    did: str
    calls: int = 0
    allowed: int = 0
    denied: int = 0
    credits: float = 0.0
    estimated_units: float = 0.0
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)


class TractionTracker:
    def __init__(self, path: str):
        self.path = path
        self._agents: Dict[str, AgentUsage] = {}
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                usage = AgentUsage(
                    did=raw["did"],
                    calls=raw.get("calls", 0),
                    allowed=raw.get("allowed", 0),
                    denied=raw.get("denied", 0),
                    credits=raw.get("credits", 0.0),
                    estimated_units=raw.get("estimated_units", 0.0),
                    first_seen=raw.get("first_seen", time.time()),
                    last_seen=raw.get("last_seen", time.time()),
                )
                self._agents[usage.did] = usage

    def record(
        self,
        did: str,
        allowed: bool,
        credits: float = 0.0,
        estimated_units: float = 0.0,
    ) -> AgentUsage:
        usage = self._agents.get(did)
        if usage is None:
            usage = AgentUsage(did=did)
            self._agents[did] = usage
        usage.calls += 1
        usage.allowed += 1 if allowed else 0
        usage.denied += 0 if allowed else 1
        usage.credits += credits
        usage.estimated_units += estimated_units
        usage.last_seen = time.time()
        self._persist(usage)
        return usage

    def _persist(self, usage: AgentUsage) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        payload = {
            "did": usage.did,
            "calls": usage.calls,
            "allowed": usage.allowed,
            "denied": usage.denied,
            "credits": usage.credits,
            "estimated_units": usage.estimated_units,
            "first_seen": usage.first_seen,
            "last_seen": usage.last_seen,
        }
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")

    def snapshot(self) -> Dict[str, Any]:
        agents = sorted(self._agents.values(), key=lambda item: item.did)
        return {
            "unique_dids": len(agents),
            "total_calls": sum(a.calls for a in agents),
            "allowed_calls": sum(a.allowed for a in agents),
            "denied_calls": sum(a.denied for a in agents),
            "platform_credits": round(sum(a.credits for a in agents), 6),
            "estimated_units": round(sum(a.estimated_units for a in agents), 6),
            "agents": [
                {
                    "did": a.did,
                    "calls": a.calls,
                    "allowed": a.allowed,
                    "denied": a.denied,
                    "credits": round(a.credits, 6),
                    "estimated_units": round(a.estimated_units, 6),
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                }
                for a in agents
            ],
        }
