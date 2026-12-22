#!/usr/bin/env node
/**
 * Sentinel <-> Terminal 3 bridge.
 *
 * Reads one JSON request on stdin, writes one JSON response on stdout.
 * Uses the official Terminal 3 Agent Developer Kit:
 *   @terminal3/t3n-sdk      (5.49.0)
 *   @terminal3/t3n-client  (0.11.0)
 *
 * Requests:
 *   {"op":"status"}
 *   {"op":"whoami"}
 *   {"op":"check_delegation","params":{...}}
 *   {"op":"list_contracts","params":{...}}
 *   {"op":"invoke","request":{...}}
 *   {"op":"credits"}
 *
 * When the SDK or the credentials are missing the bridge answers
 * {"status":"not_configured", ...} - it never invents a verdict.
 */

import { createRequire } from "node:module";
import path from "node:path";
import process from "node:process";

const require = createRequire(import.meta.url);

function loadClient() {
  const roots = [];
  if (process.env.T3_NODE_MODULES) roots.push(process.env.T3_NODE_MODULES);
  roots.push(path.join(process.cwd(), "node_modules"));
  roots.push(path.join(process.cwd(), "..", "node_modules"));
  for (const root of roots) {
    try {
      return require(path.join(root, "@terminal3", "t3n-client"));
    } catch {
      /* try next root */
    }
  }
  return null;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

async function main() {
  let request = {};
  try {
    const raw = (await readStdin()).trim();
    if (raw) request = JSON.parse(raw);
  } catch (error) {
    process.stdout.write(JSON.stringify({ status: "error", reason: String(error) }) + "\n");
    return;
  }

  const op = request.op || "status";
  const environment = request.environment || process.env.T3_ENV || "sandbox";
  const client = loadClient();

  if (!client) {
    process.stdout.write(
      JSON.stringify({
        status: "not_configured",
        op,
        reason: "@terminal3/t3n-client is not installed",
        hint: "npm install @terminal3/t3n-client @terminal3/t3n-sdk && export T3_NODE_MODULES=$PWD/node_modules",
      }) + "\n"
    );
    return;
  }

  if (op === "status") {
    process.stdout.write(
      JSON.stringify({
        status: "ok",
        environment,
        node_urls: client.NODE_URLS || null,
        exports: Object.keys(client).filter((key) => key.startsWith("discover") || key === "invoke"),
      }) + "\n"
    );
    return;
  }

  try {
    if (op === "whoami") {
      const result = await client.discoverWhoami({ environment });
      process.stdout.write(JSON.stringify({ status: "ok", op, result }) + "\n");
      return;
    }
    if (op === "check_delegation") {
      const result = await client.discoverCheckDelegation({
        ...(request.params || {}),
        environment,
      });
      process.stdout.write(JSON.stringify({ status: "ok", op, result }) + "\n");
      return;
    }
    if (op === "list_contracts") {
      const result = await client.discoverListContracts({
        ...(request.params || {}),
        environment,
      });
      process.stdout.write(JSON.stringify({ status: "ok", op, result }) + "\n");
      return;
    }
    if (op === "invoke") {
      const result = await client.invoke({ ...(request.request || {}), environment });
      const parsed = client.parseContractResponse ? client.parseContractResponse(result) : result;
      process.stdout.write(JSON.stringify({ status: "ok", op, result: parsed }) + "\n");
      return;
    }
    process.stdout.write(JSON.stringify({ status: "error", op, reason: "unknown op" }) + "\n");
  } catch (error) {
    process.stdout.write(
      JSON.stringify({
        status: "error",
        op,
        reason: String(error && error.message ? error.message : error),
      }) + "\n"
    );
  }
}

main();
