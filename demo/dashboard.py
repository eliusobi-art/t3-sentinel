#!/usr/bin/env python3
"""Build a static traction dashboard from a Sentinel workspace.

The Terminal 3 grant is gauged on "credits consumed across unique DIDs" plus
a submitted user dashboard. This script turns a Sentinel workspace into a
single self-contained HTML file (no external assets, works offline, safe to
publish) that a judge can open.

    python3 demo/dashboard.py --dir .sentinel --out dashboard/index.html
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel.traction import TractionTracker

TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel - traction dashboard</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin:0; padding:40px; background:#0b0f14; color:#dee4eb;
         font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
  h1 {{ font-size:26px; margin:0 0 4px; }}
  p.sub {{ color:#7b8a99; margin:0 0 28px; }}
  .cards {{ display:flex; gap:18px; flex-wrap:wrap; margin-bottom:32px; }}
  .card {{ background:#121922; border:1px solid #1e2833; border-radius:12px; padding:20px 24px; min-width:170px; }}
  .card .n {{ font-size:34px; font-weight:700; color:#3ddc84; }}
  .card .l {{ color:#7b8a99; font-size:13px; text-transform:uppercase; letter-spacing:.06em; }}
  table {{ border-collapse:collapse; width:100%; max-width:860px; }}
  th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #1e2833; font-size:14px; }}
  th {{ color:#7b8a99; font-weight:600; text-transform:uppercase; font-size:11px; letter-spacing:.08em; }}
  td.did {{ font-family:ui-monospace,Menlo,Consolas,monospace; color:#56d4dd; }}
  footer {{ margin-top:36px; color:#5c6875; font-size:12px; }}
</style>
</head>
<body>
  <h1>Sentinel - traction dashboard</h1>
  <p class="sub">Unique agent DIDs served by the guardrail, and the credits consumed on their behalf.</p>
  <div class="cards">
    <div class="card"><div class="n">{unique_dids}</div><div class="l">unique DIDs</div></div>
    <div class="card"><div class="n">{total_calls}</div><div class="l">guardrail calls</div></div>
    <div class="card"><div class="n">{allowed}</div><div class="l">allowed</div></div>
    <div class="card"><div class="n">{denied}</div><div class="l">denied</div></div>
    <div class="card"><div class="n">{credits}</div><div class="l">platform credits</div></div>
  </div>
  <table>
    <tr><th>agent DID</th><th>calls</th><th>allowed</th><th>denied</th><th>credits</th><th>last seen</th></tr>
    {rows}
  </table>
  <footer>Generated {generated} from the Sentinel audit trail. Numbers come from the workspace ledger, not from a mock.</footer>
</body>
</html>
"""


def build(workspace: str, out: str) -> str:
    tracker = TractionTracker(os.path.join(workspace, "traction.jsonl"))
    snapshot = tracker.snapshot()
    rows = []
    for agent in snapshot["agents"]:
        rows.append(
            "<tr><td class=\"did\">{did}</td><td>{calls}</td><td>{allowed}</td>"
            "<td>{denied}</td><td>{credits}</td><td>{last}</td></tr>".format(
                did=agent["did"],
                calls=agent["calls"],
                allowed=agent["allowed"],
                denied=agent["denied"],
                credits=agent["credits"],
                last=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(agent["last_seen"])),
            )
        )
    html = TEMPLATE.format(
        unique_dids=snapshot["unique_dids"],
        total_calls=snapshot["total_calls"],
        allowed=snapshot["allowed_calls"],
        denied=snapshot["denied_calls"],
        credits=snapshot["platform_credits"],
        rows="\n".join(rows) or "<tr><td colspan=\"6\">no traffic yet</td></tr>",
        generated=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
    )
    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(html)
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default=".sentinel")
    parser.add_argument("--out", default="dashboard/index.html")
    args = parser.parse_args()
    path = build(args.dir, args.out)
    print(f"dashboard written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
