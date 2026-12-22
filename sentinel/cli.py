"""Command line interface for Sentinel.

Every command prints a compact, human readable result. The JSON variants
(`--json`) are what the MCP server and the CI checks consume.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

from .core import Policy, PolicyError, pseudonym, redact
from .identity import issue_local_identity
from .ledger import Ledger
from .traction import TractionTracker

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"


def _use_color() -> bool:
    return sys.stdout.isatty() or os.environ.get("SENTINEL_COLOR") == "1"


def c(text: str, color: str) -> str:
    return f"{color}{text}{RESET}" if _use_color() else text


class Workspace:
    """Local state directory (.sentinel by default)."""

    def __init__(self, directory: str):
        self.dir = os.path.abspath(directory)
        self.policy_path = os.path.join(self.dir, "policy.yaml")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.traction_path = os.path.join(self.dir, "traction.jsonl")
        self.key_path = os.path.join(self.dir, "signing.key")

    def exists(self) -> bool:
        return os.path.exists(self.policy_path)

    def policy(self) -> Policy:
        with open(self.policy_path, "r", encoding="utf-8") as handle:
            return Policy.from_yaml(handle.read())

    def key(self) -> bytes:
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as handle:
                return handle.read()
        key = Ledger.generate_key()
        os.makedirs(self.dir, exist_ok=True)
        with open(self.key_path, "wb") as handle:
            handle.write(key)
        os.chmod(self.key_path, 0o600)
        return key

    def ledger(self) -> Ledger:
        return Ledger(self.ledger_path, self.key())

    def traction(self) -> TractionTracker:
        return TractionTracker(self.traction_path)


def cmd_init(args: argparse.Namespace) -> int:
    ws = Workspace(args.dir)
    os.makedirs(ws.dir, exist_ok=True)
    default_policy = os.path.join(os.path.dirname(__file__), "policy.yaml")
    if not os.path.exists(ws.policy_path):
        with open(default_policy, "r", encoding="utf-8") as src:
            with open(ws.policy_path, "w", encoding="utf-8") as dst:
                dst.write(src.read())
    key = ws.key()
    print(c("workspace ready", GREEN) + c(f"  {ws.dir}", DIM))
    print(c("signing key", DIM) + f"  {ws.key_path} (ed25519, 0600)")
    print(c("audit ledger", DIM) + f"  {ws.ledger_path}")
    print(c("traction log", DIM) + f"  {ws.traction_path}")
    return 0


def cmd_authorize(args: argparse.Namespace) -> int:
    ws = Workspace(args.dir)
    policy = ws.policy()
    identity = {"did": args.did, "role": args.role}
    decision = policy.authorize(
        identity,
        args.action,
        resource=args.resource or "",
        data_class=args.data_class,
        scope=args.scope or "",
    )
    if args.json:
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 2
    verdict = c("ALLOW", GREEN) if decision.allowed else c("DENY", RED)
    print(f"{verdict}  {args.role} {args.did} :: {args.action} {args.resource or ''}".rstrip())
    print(c(f"  reason: {decision.reason}", DIM))
    print(c(f"  policy v{decision.policy_version} | obligations: {', '.join(decision.obligations) or 'none'}", DIM))
    return 0 if decision.allowed else 2


def cmd_scrub(args: argparse.Namespace) -> int:
    text = sys.stdin.read() if args.stdin else args.text
    cleaned, findings = redact(text or "")
    if args.json:
        print(json.dumps({"redacted": cleaned, "findings": findings}, indent=2))
        return 0
    print(cleaned)
    if findings:
        print(c("  redacted: " + ", ".join(f"{f['type']}x{f['count']}" for f in findings), YELLOW))
    else:
        print(c("  nothing sensitive detected", DIM))
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    ws = Workspace(args.dir)
    ledger = ws.ledger()
    entry = ledger.append(
        actor_did=args.did,
        action=args.action,
        resource=args.resource or "",
        data_class=args.data_class,
        decision=args.decision,
        obligations=args.obligation or [],
        subject=pseudonym(args.subject, ws.key()) if args.subject else "",
        meta=json.loads(args.meta) if args.meta else {},
    )
    tracker = ws.traction()
    tracker.record(args.did, allowed=args.decision == "allow", estimated_units=args.units)
    if args.json:
        print(json.dumps(entry.payload() | {"hash": entry.hash}, indent=2))
        return 0
    print(c("entry", GREEN) + f"  #{entry.seq} {entry.action} {entry.resource or ''}".rstrip())
    print(c("  chain", DIM) + f"  {entry.hash[:16]}...  prev {entry.prev_hash[:16]}...")
    print(c("  actor", DIM) + f"  {entry.actor_did}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    ws = Workspace(args.dir)
    result = ws.ledger().verify()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        verdict = c("CHAIN OK", GREEN) if result["valid"] else c("CHAIN BROKEN", RED)
        print(f"{verdict}  {result['entries']} entries")
        for problem in result["problems"]:
            print(c("  " + problem, RED))
    return 0 if result["valid"] else 3


def cmd_report(args: argparse.Namespace) -> int:
    ws = Workspace(args.dir)
    ledger = ws.ledger()
    entries = ledger.entries()
    actions: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    denied = 0
    for entry in entries:
        actions[entry.action] = actions.get(entry.action, 0) + 1
        classes[entry.data_class] = classes.get(entry.data_class, 0) + 1
        if entry.decision != "allow":
            denied += 1
    snap = ws.traction().snapshot()
    payload = {
        "entries": len(entries),
        "denied": denied,
        "actions": actions,
        "data_classes": classes,
        "unique_dids": snap["unique_dids"],
        "total_calls": snap["total_calls"],
        "chain": ledger.verify(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(c("SENTINEL REPORT", BOLD))
    print(f"  audit entries      {payload['entries']}")
    print(f"  denied requests    {payload['denied']}")
    print(f"  unique agent DIDs  {payload['unique_dids']}")
    print(f"  guardrail calls    {payload['total_calls']}")
    print(c("  actions:", DIM) + "  " + ", ".join(f"{k}={v}" for k, v in sorted(actions.items())))
    print(c("  data classes:", DIM) + "  " + ", ".join(f"{k}={v}" for k, v in sorted(classes.items())))
    verdict = c("chain verified", GREEN) if payload["chain"]["valid"] else c("chain BROKEN", RED)
    print(f"  {verdict}")
    return 0


def cmd_traction(args: argparse.Namespace) -> int:
    ws = Workspace(args.dir)
    snap = ws.traction().snapshot()
    if args.export:
        with open(args.export, "w", encoding="utf-8") as handle:
            json.dump(snap, handle, indent=2)
    if args.json:
        print(json.dumps(snap, indent=2))
        return 0
    print(c("TRACTION", BOLD) + c("  (metric used by the Terminal 3 grant)", DIM))
    print(f"  unique DIDs        {snap['unique_dids']}")
    print(f"  guardrail calls    {snap['total_calls']}")
    print(f"  platform credits   {snap['platform_credits']}")
    for agent in snap["agents"]:
        print(f"    {agent['did']}  calls={agent['calls']} allowed={agent['allowed']} denied={agent['denied']}")
    return 0


def cmd_identity(args: argparse.Namespace) -> int:
    identity = issue_local_identity(role=args.role, scopes=args.scope or [])
    print(json.dumps(identity.to_dict(), indent=2) if args.json else
          f"{identity.did}  role={identity.role}  scopes={','.join(identity.scopes)}")
    return 0


def cmd_t3(args: argparse.Namespace) -> int:
    """Talk to the Terminal 3 cluster through the official Node SDK."""
    from .t3 import T3Gateway

    gateway = T3Gateway(environment=args.environment)
    if args.t3_command == "status":
        result = gateway.status()
    elif args.t3_command == "whoami":
        result = gateway.whoami()
    elif args.t3_command == "check-delegation":
        result = gateway.check_delegation(json.loads(args.params or "{}"))
    elif args.t3_command == "contracts":
        result = gateway.list_contracts()
    else:
        result = gateway.credits()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(result, indent=2))
    if args.t3_command == "status":
        return 0
    if result.get("status") not in ("ok", "not_configured"):
        return 6
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcpserver import serve

    return serve(Workspace(args.dir))


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    return run_demo(Workspace(args.dir))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Trust, governance and privacy guardrail for AI agents (Terminal 3 micro grant).",
    )
    parser.add_argument("--dir", default=".sentinel", help="state directory (default: .sentinel)")
    parser.add_argument("--json", action="store_true", help="machine readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create the workspace, policy, keys and logs")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("authorize", help="evaluate a request against the policy")
    p.add_argument("--did", required=True)
    p.add_argument("--role", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--resource", default="")
    p.add_argument("--data-class", default=None, dest="data_class")
    p.add_argument("--scope", default="")
    p.set_defaults(func=cmd_authorize)

    p = sub.add_parser("scrub", help="redact personal data and secrets from text")
    p.add_argument("--text", default="")
    p.add_argument("--stdin", action="store_true")
    p.set_defaults(func=cmd_scrub)

    p = sub.add_parser("record", help="append an entry to the tamper-evident ledger")
    p.add_argument("--did", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--resource", default="")
    p.add_argument("--data-class", default="internal", dest="data_class")
    p.add_argument("--decision", default="allow", choices=["allow", "deny"])
    p.add_argument("--subject", default="")
    p.add_argument("--obligation", action="append", default=[])
    p.add_argument("--units", type=float, default=1.0)
    p.add_argument("--meta", default="")
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("verify", help="verify the hash chain and signatures")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("report", help="summary of the guardrail state")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("traction", help="unique DIDs, calls and credits consumed")
    p.add_argument("--export", default="")
    p.set_defaults(func=cmd_traction)

    p = sub.add_parser("identity", help="mint a local agent identity (DID)")
    p.add_argument("--role", default="researcher")
    p.add_argument("--scope", action="append", default=[])
    p.set_defaults(func=cmd_identity)

    p = sub.add_parser("t3", help="query the Terminal 3 cluster (status, whoami, check-delegation, contracts, credits)")
    p.add_argument("t3_command", choices=["status", "whoami", "check-delegation", "contracts", "credits"])
    p.add_argument("--environment", default=None, help="sandbox | testnet | production")
    p.add_argument("--params", default="", help="JSON parameters for check-delegation")
    p.set_defaults(func=cmd_t3)

    p = sub.add_parser("mcp", help="run the MCP server on stdio")
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("demo", help="run the scripted end-to-end scenario")
    p.set_defaults(func=cmd_demo)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PolicyError as exc:
        print(c("policy error: " + str(exc), RED), file=sys.stderr)
        return 4
    except FileNotFoundError:
        print(c("no workspace here - run 'sentinel init' first", RED), file=sys.stderr)
        return 5


if __name__ == "__main__":
    raise SystemExit(main())
