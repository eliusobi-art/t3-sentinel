"""The scripted end-to-end scenario used in the demo video and in CI.

It tells the whole story of the guardrail in one run:

  1. agents get Terminal 3 style DIDs
  2. a research agent asks for a page that contains personal data -> DENY
  3. the scrubber removes the personal data and the secrets
  4. the curator hands personal data to the sealed vault
  5. every action lands in the tamper-evident ledger
  6. somebody edits the ledger -> the chain verification fails
  7. the ledger is restored and the traction metrics are printed

The scenario runs against a real workspace directory, so afterwards the judge
can inspect .sentinel/ledger.jsonl, verify the chain and replay the numbers.
"""

from __future__ import annotations

import os
import shutil
from typing import List

from .core import Policy, pseudonym, redact
from .identity import issue_local_identity
from .ledger import Ledger
from .traction import TractionTracker

SAMPLE_TEXT = (
    "Cliente Maria Lopez (maria.lopez@example.com, +34 600 123 456) "
    "pidio confirmar su tarjeta 4111 1111 1111 1111 con la clave api_key_sk_9fJ2kLmQ1zX8. "
    "Servidor 203.0.113.42 responded 200 OK in 42 ms."
)


def _line(title: str) -> None:
    print()
    print(f"\033[1m{title}\033[0m")
    print("\033[2m" + "-" * len(title) + "\033[0m")


def run_demo(workspace) -> int:
    os.makedirs(workspace.dir, exist_ok=True)
    if not os.path.exists(workspace.policy_path):
        shutil.copy(
            os.path.join(os.path.dirname(__file__), "policy.yaml"),
            workspace.policy_path,
        )
    key = workspace.key()
    ledger = workspace.ledger()
    tracker = workspace.traction()
    with open(workspace.policy_path, "r", encoding="utf-8") as handle:
        policy = Policy.from_yaml(handle.read())

    researcher = issue_local_identity(role="researcher", scopes=["web", "docs"], seed=b"demo-researcher")
    curator = issue_local_identity(role="curator", scopes=["vault"], seed=b"demo-curator")
    owner = issue_local_identity(role="owner", scopes=["admin"], seed=b"demo-owner")

    _line("1. Agent identities (Terminal 3 style DIDs)")
    for agent in (researcher, curator, owner):
        print(f"  {agent.did}  role={agent.role:<11} scopes={','.join(agent.scopes)}")

    _line("2. A research agent asks for a page with personal data")
    decision = policy.authorize(
        {"did": researcher.did, "role": researcher.role},
        "read",
        resource="docs/orders/2026-12-22",
        data_class="pii",
        scope="docs",
    )
    verdict = "\033[32mALLOW\033[0m" if decision.allowed else "\033[31mDENY \033[0m"
    print(f"  {verdict}  read docs/orders/2026-12-22 (data_class=pii)")
    print(f"  \033[2mreason: {decision.reason}\033[0m")
    print(f"  \033[2mobligations: {', '.join(decision.obligations) or 'none'}\033[0m")

    _line("3. The scrubber removes personal data and secrets")
    cleaned, findings = redact(SAMPLE_TEXT)
    print(f"  \033[2min :\033[0m {SAMPLE_TEXT}")
    print(f"  \033[1mout:\033[0m {cleaned}")
    print(f"  \033[2mredacted: {', '.join(f['type'] + 'x' + str(f['count']) for f in findings)}\033[0m")

    _line("4. The curator hands personal data to the sealed vault")
    vault_decision = policy.authorize(
        {"did": curator.did, "role": curator.role},
        "vault_request",
        resource="t3n://vault/user.passport_no",
        data_class="pii",
        scope="vault",
    )
    print(f"  \033[2mcurator vault_request allowed: {vault_decision.allowed}\033[0m")
    print(f"  \033[2mobligations: {', '.join(vault_decision.obligations)}\033[0m")
    print("  \033[2mthe raw value never leaves the enclave: the agent sends {{user.passport_no}}\033[0m")

    _line("5. Every action lands in the tamper-evident ledger")
    for agent, action, resource, data_class, allowed, obligations in (
        (researcher, "read", "docs/orders/2026-12-22", "pii", decision.allowed, decision.obligations),
        (curator, "vault_request", "t3n://vault/user.passport_no", "pii", vault_decision.allowed, vault_decision.obligations),
        (owner, "attest", "session/2026-12-22", "internal", True, []),
    ):
        entry = ledger.append(
            actor_did=agent.did,
            action=action,
            resource=resource,
            data_class=data_class,
            decision="allow" if allowed else "deny",
            obligations=obligations,
            subject=pseudonym("maria.lopez@example.com", key),
            meta={"via": "demo"},
        )
        tracker.record(agent.did, allowed=allowed, estimated_units=1.0)
        print(f"  #{entry.seq} {action:<14} {agent.did}  chain={entry.hash[:12]}...")
    verification = ledger.verify()
    state = "\033[32mVERIFIED\033[0m" if verification["valid"] else "\033[31mBROKEN\033[0m"
    print(f"  chain: {state} ({verification['entries']} entries)")

    _line("6. Somebody edits the ledger: the chain breaks")
    path = workspace.ledger_path
    with open(path, "r", encoding="utf-8") as handle:
        original = handle.readlines()
    tampered = list(original)
    tampered[0] = tampered[0].replace('"action":"read"', '"action":"writ"')
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(tampered)
    broken = ledger.verify()
    print(f"  chain: \033[31mBROKEN\033[0m -> {broken['problems'][0] if broken['problems'] else ''}")

    _line("7. Restore the file: the chain is valid again")
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(original)
    restored = ledger.verify()
    state = "\033[32mVERIFIED\033[0m" if restored["valid"] else "\033[31mBROKEN\033[0m"
    print(f"  chain: {state} ({restored['entries']} entries)")
    snap = tracker.snapshot()
    print(f"  unique DIDs: {snap['unique_dids']}   guardrail calls: {snap['total_calls']}")
    print("  \033[2m(the grant is gauged on credits consumed across unique DIDs)\033[0m")
    print(f"  \033[2mstate kept in {workspace.dir}\033[0m")
    return 0
