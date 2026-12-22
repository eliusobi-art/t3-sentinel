"""Policy engine, privacy redaction and identity pseudonyms for Sentinel.

Pure standard library on purpose: the guardrail has to run wherever the agent
runs, including a phone, without installing anything.

Data classes (from most to least sensitive):
    public  -> safe to log as-is
    internal-> business data, no raw personal identifiers
    pii     -> personal data, needs redaction or a sealed vault
    secret  -> credentials, keys, tokens: never stored, never logged
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

DATA_CLASSES = ("public", "internal", "pii", "secret")
CLASS_RANK = {name: index for index, name in enumerate(DATA_CLASSES)}


class PolicyError(ValueError):
    """Raised when a policy file cannot be understood."""


# ---------------------------------------------------------------- redaction --

_REDACTIONS: Tuple[Tuple[str, str, "re.Pattern[str]"], ...] = (
    ("email", "[REDACTED:email]", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("api_key", "[REDACTED:api_key]", re.compile(r"(?i)\b(?:sk|pk|api|key|token|secret)[-_][A-Za-z0-9_\-]{12,}\b")),
    ("bearer", "[REDACTED:bearer]", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}")),
    ("iban", "[REDACTED:iban]", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")),
    ("card", "[REDACTED:card]", re.compile(r"\b(?:\d[ -]?){12,18}\d\b")),
    ("phone", "[REDACTED:phone]", re.compile(r"(?<!\d)\+?\d[\d ()-]{8,14}\d(?!\d)")),
    ("ip", "[REDACTED:ip]", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("ssn", "[REDACTED:ssn]", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)


def redact(text: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Replace sensitive substrings with typed placeholders.

    Returns the cleaned text and one finding per redaction, so the caller can
    prove *what* was removed without ever storing the original value.
    """
    if not text:
        return "", []
    findings: List[Dict[str, Any]] = []
    out = text
    for kind, placeholder, pattern in _REDACTIONS:
        hits = 0

        def _sub(match: "re.Match[str]", kind: str = kind) -> str:
            nonlocal hits
            hits += 1
            return placeholder

        out = pattern.sub(_sub, out)
        if hits:
            findings.append({"type": kind, "count": hits})
    return out, findings


def pseudonym(value: str, key: bytes) -> str:
    """Stable, non-reversible pseudonym for an identifier.

    The audit trail stores pseudonyms instead of raw identities: you can still
    correlate events of the same subject, but you cannot recover the subject.
    """
    if not value:
        return ""
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return "psn_" + digest[:16]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(payload: Any) -> str:
    """Deterministic JSON: same input -> same bytes -> same hash."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ------------------------------------------------------------------- policy --


@dataclass
class Decision:
    allowed: bool
    reason: str
    obligations: List[str] = field(default_factory=list)
    policy_version: str = "0"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "obligations": list(self.obligations),
            "policy_version": self.policy_version,
        }


@dataclass
class Policy:
    """Least-privilege rules evaluated before an agent touches data.

    A rule binds an agent identity (DID or role) to the actions it may run,
    the data classes it may touch, the scopes it needs and the obligations
    (redaction, sealed vault, human approval) that travel with the decision.
    """

    version: str
    rules: List[Dict[str, Any]]
    default_data_class: str = "internal"

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "Policy":
        if not isinstance(payload, dict):
            raise PolicyError("policy must be a mapping")
        version = str(payload.get("version", "0"))
        rules = payload.get("rules")
        if not isinstance(rules, list) or not rules:
            raise PolicyError("policy needs a non-empty 'rules' list")
        for rule in rules:
            if not isinstance(rule, dict):
                raise PolicyError("each rule must be a mapping")
            if not rule.get("actions"):
                raise PolicyError("each rule needs at least one action")
            for action in rule["actions"]:
                if action not in _KNOWN_ACTIONS:
                    raise PolicyError(f"unknown action: {action}")
            for data_class in rule.get("data_classes", []):
                if data_class not in DATA_CLASSES:
                    raise PolicyError(f"unknown data class: {data_class}")
        default_class = payload.get("default_data_class", "internal")
        if default_class not in DATA_CLASSES:
            raise PolicyError(f"unknown default data class: {default_class}")
        return cls(version=version, rules=rules, default_data_class=default_class)

    @classmethod
    def from_yaml(cls, text: str) -> "Policy":
        import yaml  # PyYAML, listed in requirements.txt

        return cls.from_dict(yaml.safe_load(text))

    def matching(self, identity: Dict[str, Any], action: str) -> List[Dict[str, Any]]:
        did = identity.get("did", "")
        role = identity.get("role", "")
        matched = []
        for rule in self.rules:
            agents = rule.get("agents", [])
            hit = any(
                fnmatch.fnmatch(did, pattern)
                or fnmatch.fnmatch(role, pattern)
                or pattern == "*"
                for pattern in agents
            )
            if hit and action in rule.get("actions", []):
                matched.append(rule)
        return matched

    def authorize(
        self,
        identity: Dict[str, Any],
        action: str,
        resource: str = "",
        data_class: Optional[str] = None,
        scope: str = "",
    ) -> Decision:
        """Evaluate one request. Deny by default: no rule, no action."""
        if action not in _KNOWN_ACTIONS:
            return Decision(False, f"unknown action '{action}'", policy_version=self.version)
        matched = self.matching(identity, action)
        if not matched:
            return Decision(
                False,
                f"no rule grants '{action}' to {identity.get('did', 'unknown')}",
                policy_version=self.version,
            )
        obligations: List[str] = []
        allowed_classes = set()
        allowed_scopes = set()
        reason = ""
        for rule in matched:
            allowed_classes.update(rule.get("data_classes", []))
            allowed_scopes.update(rule.get("scopes", []))
            obligations.extend(rule.get("obligations", []))
            reason = rule.get("reason", reason)
        requested_class = data_class or self.default_data_class
        if requested_class not in DATA_CLASSES:
            return Decision(False, f"unknown data class '{requested_class}'", policy_version=self.version)
        if allowed_classes and requested_class not in allowed_classes:
            return Decision(
                False,
                f"data class '{requested_class}' not permitted (allowed: {sorted(allowed_classes)})",
                obligations=sorted(set(obligations)),
                policy_version=self.version,
            )
        if scope and allowed_scopes and scope not in allowed_scopes:
            return Decision(
                False,
                f"scope '{scope}' not granted (allowed: {sorted(allowed_scopes)})",
                obligations=sorted(set(obligations)),
                policy_version=self.version,
            )
        if requested_class == "secret":
            obligations.append("never_store_raw")
        if requested_class in ("pii", "secret"):
            obligations.append("redact_before_log")
        return Decision(
            True,
            reason or f"allowed by policy v{self.version}",
            obligations=sorted(set(obligations)),
            policy_version=self.version,
        )


_KNOWN_ACTIONS = {
    "read",
    "write",
    "scrub",
    "search",
    "vault_request",
    "export",
    "attest",
    "call_agent",
}
