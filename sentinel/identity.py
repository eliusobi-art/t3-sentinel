"""Agent identity: DIDs, roles, scopes and delegation grants.

Terminal 3 gives every agent a decentralised identifier with hard scoped
permissions (documented as `did:t3n:agent-7f3a`). Sentinel mirrors that
model locally so the guardrail is testable offline, and delegates to the
real Terminal 3 gateway when credentials are configured.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .core import canonical_json, sha256_hex

try:  # pragma: no cover
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    HAVE_ED25519 = True
except Exception:  # pragma: no cover
    HAVE_ED25519 = False


@dataclass
class AgentIdentity:
    """Who is acting, what they may do and who delegated that power."""

    did: str
    role: str
    public_key: str = ""
    scopes: List[str] = field(default_factory=list)
    delegated_by: str = ""
    source: str = "local"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def did_from_public_key(public_key: bytes, prefix: str = "did:t3n:agent") -> str:
    """Deterministic DID derived from an Ed25519 public key."""
    return f"{prefix}-{sha256_hex(public_key)[:8]}"


def issue_local_identity(
    role: str = "analyst",
    scopes: Optional[List[str]] = None,
    seed: Optional[bytes] = None,
    delegated_by: str = "did:t3n:owner-local",
) -> AgentIdentity:
    """Create a local agent identity with a deterministic DID.

    The key pair is derived from `seed` so demos and tests are reproducible.
    """
    if HAVE_ED25519:
        material = seed or os.urandom(32)
        private = Ed25519PrivateKey.from_private_bytes(material[:32].ljust(32, b"\0"))
        public_raw = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        public_hex = public_raw.hex()
        did = did_from_public_key(public_raw)
    else:  # pragma: no cover - fallback keeps the tool usable without crypto
        material = seed or os.urandom(32)
        public_hex = hashlib.sha256(material).hexdigest()
        did = did_from_public_key(bytes.fromhex(public_hex))
    return AgentIdentity(
        did=did,
        role=role,
        public_key=public_hex,
        scopes=list(scopes or []),
        delegated_by=delegated_by,
        source="local",
    )


def verify_signed_request(identity: AgentIdentity, payload: Dict[str, Any], signature: str) -> bool:
    """Verify that a request was signed by the holder of the agent key."""
    if not (HAVE_ED25519 and identity.public_key and signature):
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(identity.public_key))
        key.verify(bytes.fromhex(signature), canonical_json(payload).encode("utf-8"))
        return True
    except Exception:
        return False


class IdentityRegistry:
    """Registry of known agents and the scopes they hold."""

    def __init__(self) -> None:
        self._agents: Dict[str, AgentIdentity] = {}

    def register(self, identity: AgentIdentity) -> AgentIdentity:
        self._agents[identity.did] = identity
        return identity

    def resolve(self, did: str) -> Optional[AgentIdentity]:
        return self._agents.get(did)

    def all(self) -> List[AgentIdentity]:
        return sorted(self._agents.values(), key=lambda item: item.did)
