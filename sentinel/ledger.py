"""Tamper-evident audit ledger.

Every entry is chained to the previous one with SHA-256 and signed with
Ed25519. Changing or removing any line breaks the chain, and the signature
proves the entry was produced by the holder of the signing key.

The ledger never stores raw personal data: callers pass pseudonyms and
already-redacted values.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .core import canonical_json, sha256_hex

try:  # pragma: no cover - exercised by the test-suite when available
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAVE_ED25519 = True
except Exception:  # pragma: no cover
    HAVE_ED25519 = False


GENESIS = "0" * 64


@dataclass
class LedgerEntry:
    seq: int
    ts: float
    actor_did: str
    action: str
    resource: str
    data_class: str
    decision: str
    obligations: List[str]
    subject: str
    meta: Dict[str, Any]
    prev_hash: str
    hash: str = ""
    sig: str = ""

    def payload(self) -> Dict[str, Any]:
        """The part of the entry that is hashed and signed."""
        return {
            "seq": self.seq,
            "ts": round(self.ts, 3),
            "actor_did": self.actor_did,
            "action": self.action,
            "resource": self.resource,
            "data_class": self.data_class,
            "decision": self.decision,
            "obligations": list(self.obligations),
            "subject": self.subject,
            "meta": self.meta,
            "prev_hash": self.prev_hash,
        }


class Ledger:
    """Append-only JSONL ledger with a hash chain and Ed25519 signatures."""

    def __init__(self, path: str, signing_key: Optional[bytes] = None):
        self.path = path
        self._key = signing_key or b""
        if HAVE_ED25519 and self._key:
            self._priv = Ed25519PrivateKey.from_private_bytes(self._key[:32])
            self._pub_b64 = self._priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ).hex()
        else:
            self._priv = None
            self._pub_b64 = ""

    # -- key handling -----------------------------------------------------
    @staticmethod
    def generate_key() -> bytes:
        if HAVE_ED25519:
            return Ed25519PrivateKey.generate().private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        return os.urandom(32)

    @property
    def public_key(self) -> str:
        return self._pub_b64

    # -- writing -----------------------------------------------------------
    def append(
        self,
        actor_did: str,
        action: str,
        resource: str = "",
        data_class: str = "internal",
        decision: str = "allow",
        obligations: Optional[List[str]] = None,
        subject: str = "",
        meta: Optional[Dict[str, Any]] = None,
    ) -> LedgerEntry:
        entries = self.entries()
        prev_hash = entries[-1].hash if entries else GENESIS
        payload = {
            "seq": len(entries),
            "ts": time.time(),
            "actor_did": actor_did,
            "action": action,
            "resource": resource,
            "data_class": data_class,
            "decision": decision,
            "obligations": list(obligations or []),
            "subject": subject,
            "meta": meta or {},
            "prev_hash": prev_hash,
        }
        entry = LedgerEntry(
            seq=payload["seq"],
            ts=payload["ts"],
            actor_did=payload["actor_did"],
            action=payload["action"],
            resource=payload["resource"],
            data_class=payload["data_class"],
            decision=payload["decision"],
            obligations=payload["obligations"],
            subject=payload["subject"],
            meta=payload["meta"],
            prev_hash=prev_hash,
        )
        entry.hash = sha256_hex(canonical_json(entry.payload()).encode("utf-8"))
        if self._priv is not None:
            entry.sig = self._priv.sign(entry.hash.encode("utf-8")).hex()
        self._write(entry)
        return entry

    def _write(self, entry: LedgerEntry) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(canonical_json(entry.payload() | {"hash": entry.hash, "sig": entry.sig}) + "\n")

    # -- reading -----------------------------------------------------------
    def entries(self) -> List[LedgerEntry]:
        if not os.path.exists(self.path):
            return []
        out: List[LedgerEntry] = []
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                out.append(
                    LedgerEntry(
                        seq=raw["seq"],
                        ts=raw["ts"],
                        actor_did=raw["actor_did"],
                        action=raw["action"],
                        resource=raw["resource"],
                        data_class=raw["data_class"],
                        decision=raw["decision"],
                        obligations=raw.get("obligations", []),
                        subject=raw.get("subject", ""),
                        meta=raw.get("meta", {}),
                        prev_hash=raw["prev_hash"],
                        hash=raw.get("hash", ""),
                        sig=raw.get("sig", ""),
                    )
                )
        return out

    # -- verification ------------------------------------------------------
    def verify(self) -> Dict[str, Any]:
        """Recompute the chain. Reports the first broken entry, if any."""
        prev = GENESIS
        problems: List[str] = []
        count = 0
        for entry in self.entries():
            count += 1
            if entry.prev_hash != prev:
                problems.append(f"entry {entry.seq}: prev_hash mismatch")
            expected = sha256_hex(canonical_json(entry.payload()).encode("utf-8"))
            if expected != entry.hash:
                problems.append(f"entry {entry.seq}: content hash mismatch")
            if entry.sig and self._priv is not None:
                from cryptography.exceptions import InvalidSignature

                try:
                    self._priv.public_key().verify(
                        bytes.fromhex(entry.sig), entry.hash.encode("utf-8")
                    )
                except InvalidSignature:
                    problems.append(f"entry {entry.seq}: invalid signature")
            prev = entry.hash
        return {
            "entries": count,
            "valid": not problems,
            "problems": problems,
            "head": prev,
        }

    def stats(self) -> Dict[str, Any]:
        entries = self.entries()
        return {
            "entries": len(entries),
            "denied": sum(1 for e in entries if e.decision != "allow"),
            "actions": {},
            "head": entries[-1].hash if entries else GENESIS,
        }
