import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { routeRequest } from "../src/router.js";
import {
  auditCalldata,
  auditSpendPayload,
  generateSpendFixtures,
  getSampleSpendAudit,
  hardenSpendPolicy,
  validateSpendInput,
} from "../src/spendEngine.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Deterministic engine checks across EIP-3009, MaxUint256, retry loops, Permit2 & hardened baseline
const ttlAudit = getSampleSpendAudit("eip3009_unbounded_ttl");
assert.equal(ttlAudit.verdict, "BLOCK");
assert.ok(ttlAudit.findings.some((f) => f.ruleId === "SPEND-02"));
assert.ok(ttlAudit.findings.some((f) => f.ruleId === "SPEND-06"));
assert.ok(ttlAudit.findings.some((f) => f.ruleId === "SPEND-07"));

const maxApprove = getSampleSpendAudit("erc20_max_uint_approve");
assert.equal(maxApprove.verdict, "BLOCK");
assert.ok(maxApprove.findings.some((f) => f.ruleId === "SPEND-01"));
assert.ok(maxApprove.findings.some((f) => f.ruleId === "SPEND-03"));

const loopAudit = getSampleSpendAudit("agent_loop_unbounded_policy");
assert.equal(loopAudit.verdict, "BLOCK");
assert.ok(loopAudit.findings.some((f) => f.ruleId === "SPEND-04"));
assert.ok(loopAudit.findings.some((f) => f.ruleId === "SPEND-05"));
assert.ok(loopAudit.findings.some((f) => f.ruleId === "SPEND-09"));

const permit2Audit = getSampleSpendAudit("permit2_infinite_expiry");
assert.equal(permit2Audit.verdict, "BLOCK");
assert.ok(permit2Audit.findings.some((f) => f.ruleId === "SPEND-01"));
assert.ok(permit2Audit.findings.some((f) => f.ruleId === "SPEND-07"));

const cleanAudit = getSampleSpendAudit("spendguard_hardened_baseline");
assert.equal(cleanAudit.verdict, "ALLOW");
assert.equal(cleanAudit.riskScore, 0);
assert.equal(cleanAudit.readinessScore, 100);

const directCalldata = auditCalldata(
  "0x095ea7b30000000000000000000000004020000000000000000000000000000000000402ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
);
assert.equal(directCalldata.verdict, "BLOCK");
assert.ok(directCalldata.findings.some((f) => f.ruleId === "SPEND-01"));

const hardened = hardenSpendPolicy({ maxRetriesPerUrl: 12, allowedPayTo: ["*"] });
assert.equal(hardened.postAudit.verdict, "ALLOW");
assert.equal(hardened.postAudit.readinessScore, 100);
assert.ok(hardened.hardenedCalldata.startsWith("0x095ea7b3"));
assert.ok(!hardened.hardenedCalldata.endsWith("ffffffffffffffff"));

const fixtures = generateSpendFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 5);

assert.ok(validateSpendInput({ url: "http://169.254.169.254/latest/meta-data" }));
assert.ok(validateSpendInput({ repo: "http://127.0.0.1/a/b" }));
assert.equal(validateSpendInput({ repo: "gewenbo01-debug/spendguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt verification
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "e".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x" + "0".repeat(24) + "240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19_000_000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/auth",
    "/api/sample/calldata",
    "/api/sample/harden",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/eip3009-validbefore-nonce-x402-guardrails",
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed`);
  }

  for (const p of [
    "/api/spend/audit-auth",
    "/api/spend/audit-calldata",
    "/api/spend/harden-policy",
    "/api/spend/fixtures",
  ]) {
    const r = await fetch(`${base}${p}`, { method: p.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `${p} expected 402`);
    const hdr = r.headers.get("payment-required");
    assert.ok(hdr && hdr.length <= 8192, `${p} PAYMENT-REQUIRED header missing or > 8KB (${hdr?.length})`);
  }

  const previewRes = await fetch(`${base}/api/preview`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      calldata:
        "0x095ea7b30000000000000000000000004020000000000000000000000000000000000402ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    }),
  }).then((r) => r.json());
  assert.equal(previewRes.verdict, "BLOCK");
  assert.ok(previewRes.findings.some((f) => f.ruleId === "SPEND-01"));

  const mcpRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpRes.result.tools.length, 4);
  for (const t of mcpRes.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.inputSchema.additionalProperties, false);
  }
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke check
const cliRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], { encoding: "utf8" });
assert.equal(cliRes.status, 0);
assert.equal(JSON.parse(cliRes.stdout).verdict, "BLOCK");

const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRes.status, 0);
assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

console.log("SpendGuard x402 verification passed (all checks OK).");
