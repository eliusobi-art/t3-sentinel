"""Sentinel - a trust, governance and privacy guardrail for AI agents.

Built for the Terminal 3 Build+Scale Agent Micro Grant.

Public API:
    from sentinel import Policy, Ledger, Issue...
"""

from .core import Decision, Policy, PolicyError, canonical_json, pseudonym, redact, sha256_hex
from .identity import AgentIdentity, IdentityRegistry, issue_local_identity
from .ledger import Ledger, LedgerEntry
from .traction import AgentUsage, TractionTracker

__version__ = "0.1.0"

__all__ = [
    "AgentIdentity",
    "AgentUsage",
    "Decision",
    "IdentityRegistry",
    "Ledger",
    "LedgerEntry",
    "Policy",
    "PolicyError",
    "TractionTracker",
    "canonical_json",
    "issue_local_identity",
    "pseudonym",
    "redact",
    "sha256_hex",
]
