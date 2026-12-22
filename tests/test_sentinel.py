"""Test-suite for Sentinel. Run with: python3 -m pytest -q"""

from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel import Policy, Ledger, TractionTracker, issue_local_identity, pseudonym, redact
from sentinel.core import PolicyError
from sentinel.mcpserver import SentinelServer
from sentinel.cli import Workspace, main

POLICY = """
version: "1.0"
default_data_class: internal
rules:
  - agents: [researcher, "did:t3n:agent-*"]
    actions: [read, search, scrub, attest]
    data_classes: [public, internal]
    scopes: [docs, web]
    obligations: [redact_before_log]
  - agents: [curator]
    actions: [vault_request, scrub, attest]
    data_classes: [public, internal, pii]
    scopes: [vault]
    obligations: [redact_before_log, vault_request]
  - agents: ["*"]
    actions: [scrub, attest]
    data_classes: [public]
"""


@pytest.fixture()
def policy():
    return Policy.from_yaml(POLICY)


class TestRedaction:
    def test_removes_personal_data(self):
        text = "write to maria.lopez@example.com about +34 600 123 456"
        cleaned, findings = redact(text)
        assert "maria.lopez@example.com" not in cleaned
        assert "600 123 456" not in cleaned
        assert {f["type"] for f in findings} == {"email", "phone"}

    def test_removes_secrets(self):
        cleaned, findings = redact("token api_key_sk_9fJ2kLmQ1zX8 and card 4111 1111 1111 1111")
        assert "sk_9fJ2kLmQ1zX8" not in cleaned
        assert "4111 1111 1111 1111" not in cleaned
        assert {f["type"] for f in findings} >= {"api_key", "card"}

    def test_keeps_harmless_text(self):
        text = "The sprint board has 12 open issues and 3 blocked reviews."
        cleaned, findings = redact(text)
        assert cleaned == text
        assert findings == []

    def test_empty_input(self):
        assert redact("") == ("", [])


class TestPseudonym:
    def test_stable_and_not_reversible(self):
        value = "maria.lopez@example.com"
        first = pseudonym(value, b"key")
        assert first == pseudonym(value, b"key")
        assert value not in first
        assert first != pseudonym(value, b"other-key")


class TestPolicy:
    def test_allows_granted_action(self, policy):
        decision = policy.authorize({"did": "did:t3n:agent-ab12", "role": "researcher"}, "read", data_class="public")
        assert decision.allowed
        assert "redact_before_log" in decision.obligations

    def test_denies_by_default(self, policy):
        decision = policy.authorize({"did": "did:t3n:agent-zzzz", "role": "unknown"}, "write")
        assert not decision.allowed
        assert "no rule grants" in decision.reason

    def test_denies_data_class_above_grant(self, policy):
        decision = policy.authorize({"did": "d", "role": "researcher"}, "read", data_class="secret")
        assert not decision.allowed
        assert "not permitted" in decision.reason

    def test_denies_scope_outside_grant(self, policy):
        decision = policy.authorize({"did": "d", "role": "researcher"}, "read", data_class="public", scope="vault")
        assert not decision.allowed
        assert "scope" in decision.reason

    def test_wildcard_did_pattern(self, policy):
        decision = policy.authorize({"did": "did:t3n:agent-whatever", "role": "worker"}, "read", data_class="public")
        assert decision.allowed

    def test_curator_may_use_vault(self, policy):
        decision = policy.authorize({"did": "d", "role": "curator"}, "vault_request", data_class="pii", scope="vault")
        assert decision.allowed
        assert "vault_request" in decision.obligations

    def test_secret_class_forces_never_store(self, policy):
        permissive = Policy.from_yaml(POLICY.replace("actions: [read, search, scrub, attest]", "actions: [read, search, scrub, attest, write]").replace("data_classes: [public, internal]", "data_classes: [public, internal, secret]"))
        decision = permissive.authorize({"did": "d", "role": "researcher"}, "write", data_class="secret")
        assert decision.allowed
        assert "never_store_raw" in decision.obligations

    def test_unknown_action_denied(self, policy):
        assert not policy.authorize({"did": "d", "role": "researcher"}, "rm_rf").allowed

    def test_invalid_policy_rejected(self):
        with pytest.raises(PolicyError):
            Policy.from_dict({"version": "1", "rules": []})
        with pytest.raises(PolicyError):
            Policy.from_dict({"version": "1", "rules": [{"actions": ["fly"]}]})


class TestLedger:
    def test_chain_verifies(self, tmp_path):
        ledger = Ledger(str(tmp_path / "ledger.jsonl"), Ledger.generate_key())
        ledger.append("did:t3n:agent-a", "read", "docs", "public", "allow")
        ledger.append("did:t3n:agent-b", "scrub", "docs", "pii", "allow")
        result = ledger.verify()
        assert result["valid"]
        assert result["entries"] == 2

    def test_tampering_is_detected(self, tmp_path):
        path = str(tmp_path / "ledger.jsonl")
        ledger = Ledger(path, Ledger.generate_key())
        ledger.append("did:t3n:agent-a", "read", "docs", "public", "allow")
        ledger.append("did:t3n:agent-b", "scrub", "docs", "pii", "allow")
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        lines[0] = lines[0].replace('"action":"read"', '"action":"writ"')
        with open(path, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        result = Ledger(path, Ledger.generate_key()).verify()
        assert not result["valid"]
        assert result["problems"]

    def test_entries_are_signed(self, tmp_path):
        ledger = Ledger(str(tmp_path / "ledger.jsonl"), Ledger.generate_key())
        entry = ledger.append("did:t3n:agent-a", "read", "docs", "public", "allow")
        assert entry.sig
        assert len(entry.hash) == 64

    def test_subject_is_stored_as_pseudonym(self, tmp_path):
        ledger = Ledger(str(tmp_path / "ledger.jsonl"), Ledger.generate_key())
        entry = ledger.append("did:t3n:agent-a", "read", "docs", "pii", "allow", subject=pseudonym("maria@example.com", b"k"))
        assert "maria@example.com" not in json.dumps(entry.payload())


class TestIdentity:
    def test_did_is_deterministic(self):
        first = issue_local_identity(role="researcher", seed=b"abc")
        second = issue_local_identity(role="researcher", seed=b"abc")
        assert first.did == second.did
        assert first.did.startswith("did:t3n:agent-")

    def test_different_seeds_different_dids(self):
        assert issue_local_identity(seed=b"a").did != issue_local_identity(seed=b"b").did


class TestTraction:
    def test_counts_unique_dids(self, tmp_path):
        tracker = TractionTracker(str(tmp_path / "traction.jsonl"))
        tracker.record("did:t3n:agent-a", allowed=True, estimated_units=1)
        tracker.record("did:t3n:agent-a", allowed=False, estimated_units=1)
        tracker.record("did:t3n:agent-b", allowed=True, credits=2.5, estimated_units=1)
        snap = tracker.snapshot()
        assert snap["unique_dids"] == 2
        assert snap["total_calls"] == 3
        assert snap["platform_credits"] == 2.5

    def test_persists_across_instances(self, tmp_path):
        path = str(tmp_path / "traction.jsonl")
        TractionTracker(path).record("did:t3n:agent-a", allowed=True)
        assert TractionTracker(path).snapshot()["unique_dids"] == 1


class TestMCP:
    @pytest.fixture()
    def server(self, tmp_path):
        ws = Workspace(str(tmp_path / ".sentinel"))
        os.makedirs(ws.dir, exist_ok=True)
        with open(os.path.join(os.path.dirname(__file__), "..", "sentinel", "policy.yaml"), encoding="utf-8") as handle:
            with open(ws.policy_path, "w", encoding="utf-8") as out:
                out.write(handle.read())
        return SentinelServer(ws)

    def test_initialize(self, server):
        response = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert response["result"]["serverInfo"]["name"] == "sentinel"

    def test_tools_list(self, server):
        response = server.dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [tool["name"] for tool in response["result"]["tools"]]
        assert "sentinel_scrub" in names
        assert "sentinel_authorize" in names
        assert "sentinel_attest" in names

    def test_scrub_tool(self, server):
        response = server.dispatch({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "sentinel_scrub", "arguments": {"text": "mail me at a@b.com"}},
        })
        payload = response["result"]["structuredContent"]
        assert "a@b.com" not in payload["redacted"]

    def test_authorize_tool(self, server):
        response = server.dispatch({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "sentinel_authorize", "arguments": {
                "did": "did:t3n:agent-x", "role": "researcher", "action": "read", "data_class": "public"}},
        })
        assert response["result"]["structuredContent"]["allowed"] is True

    def test_attest_tool_writes_receipt(self, server):
        response = server.dispatch({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "sentinel_attest", "arguments": {
                "did": "did:t3n:agent-x", "action": "scrub", "subject": "a@b.com"}},
        })
        assert response["result"]["structuredContent"]["receipt"]
        assert server.ws.ledger().verify()["valid"]

    def test_traction_tool(self, server):
        server.dispatch({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "sentinel_attest", "arguments": {"did": "did:t3n:agent-x", "action": "scrub"}},
        })
        response = server.dispatch({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "sentinel_traction", "arguments": {}},
        })
        assert response["result"]["structuredContent"]["unique_dids"] == 1


class TestCLI:
    def test_init_creates_workspace(self, tmp_path, capsys):
        assert main(["--dir", str(tmp_path / ".sentinel"), "init"]) == 0
        assert os.path.exists(tmp_path / ".sentinel" / "policy.yaml")
        assert os.path.exists(tmp_path / ".sentinel" / "signing.key")

    def test_authorize_exit_codes(self, tmp_path):
        main(["--dir", str(tmp_path / ".sentinel"), "init"])
        allowed = main(["--dir", str(tmp_path / ".sentinel"), "--json", "authorize",
                        "--did", "did:t3n:agent-a", "--role", "researcher", "--action", "read",
                        "--data-class", "public"])
        denied = main(["--dir", str(tmp_path / ".sentinel"), "--json", "authorize",
                       "--did", "did:t3n:agent-a", "--role", "researcher", "--action", "read",
                       "--data-class", "secret"])
        assert allowed == 0
        assert denied == 2

    def test_record_verify_report_flow(self, tmp_path):
        base = ["--dir", str(tmp_path / ".sentinel")]
        main(base + ["init"])
        main(base + ["record", "--did", "did:t3n:agent-a", "--action", "read",
                     "--resource", "docs", "--data-class", "public", "--subject", "a@b.com"])
        assert main(base + ["verify"]) == 0
        assert main(base + ["report"]) == 0
        assert main(base + ["traction"]) == 0
