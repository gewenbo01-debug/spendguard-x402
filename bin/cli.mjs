#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditSpendPayload,
  generateSpendFixtures,
  getSampleHardenPlan,
  getSampleSpendAudit,
  hardenSpendPolicy,
} from "../src/spendEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "eip3009_unbounded_ttl");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleSpendAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditSpendPayload(text);
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    if (
      low !== "spend-policy.json" &&
      low !== "wallet-policy.json" &&
      low !== "x402.json" &&
      low !== "eip3009.json" &&
      low !== "approve.json" &&
      !(low.endsWith(".json") && (low.includes("spend") || low.includes("budget")))
    ) {
      continue;
    }
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    const txt = fs.readFileSync(full, "utf8");
    results.push({ file: name, ...auditSpendPayload(txt) });
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("eip3009_unbounded_ttl"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(hardenSpendPolicy(text), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateSpendFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`SpendGuard x402 CLI (https://spendguard.psyverse.fun)
Usage:
  spendguard-x402 --stdio
  spendguard-x402 --audit <spend-policy.json|0x-calldata>
  spendguard-x402 --audit --sample [--scenario eip3009_unbounded_ttl]
  spendguard-x402 --scan-dir .
  spendguard-x402 --harden <spend-policy.json>
  spendguard-x402 --fixtures [all|eip3009_unbounded_ttl|...]`);
}
