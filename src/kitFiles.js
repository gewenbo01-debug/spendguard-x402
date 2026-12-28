import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BASE_USDC_ADDRESS, PAY_TO_ADDRESS } from "./config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_SRC = fs.readFileSync(path.join(__dirname, "spendEngine.js"), "utf8");

export function buildSampleKitFiles() {
  return [
    {
      name: "README.txt",
      content: [
        "SpendGuard x402 Free Sample Kit",
        "Portal: https://spendguard.psyverse.fun",
        "Full 6-file MIT Spend Policy & x402 Circuit-Breaker Kit ($19 USDC/USDT or PayPal): https://spendguard.psyverse.fun/#kit",
        "Bundle All 90 Kits ($59): https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
    {
      name: "spendguard-policy.hardened.json",
      content: JSON.stringify(
        {
          schema: "spendguard-policy/v1",
          chainId: 8453,
          network: "eip155:8453",
          asset: BASE_USDC_ADDRESS,
          facilitatorUrl: "https://facilitator.payai.network",
          maxPerTxUsd: 0.25,
          dailyCapUsd: 5.0,
          humanApprovalThresholdUsd: 5.0,
          maxTimeoutSeconds: 300,
          maxRetriesPerUrl: 1,
          cooldownMs: 60000,
          allowUnlimitedApprove: false,
          allowedPayTo: [PAY_TO_ADDRESS],
          allowedDomains: ["spendguard.psyverse.fun"],
          enforceIdempotency: true,
          auditLog: true,
        },
        null,
        2
      ),
    },
  ];
}

export function buildSpendGuardKitFiles() {
  const samplePolicy = buildSampleKitFiles()[1].content;
  return [
    {
      name: "README.md",
      content: [
        "# SpendGuard Wallet & x402 Policy Kit v1.0 (MIT)",
        "",
        "Zero-dependency deterministic EIP-3009 authorization, ERC-20 allowance calldata & HTTP 402 retry-loop circuit-breaker kit.",
        "- Live Service: https://spendguard.psyverse.fun",
        "- All 90 Kits ($59): https://sovereign-ai.psyverse.fun",
        "",
        "## Quickstart",
        "```bash",
        "node -e 'import(\"./spendEngine.js\").then(m => console.log(m.auditSpendPayload(require(\"fs\").readFileSync(\"spendguard-policy.hardened.json\",\"utf8\"))))'",
        "```",
      ].join("\n"),
    },
    {
      name: "spendEngine.js",
      content: ENGINE_SRC,
    },
    {
      name: "wrapX402Fetch.js",
      content: [
        "// Zero-dependency x402 fetch circuit breaker & rolling 24h USD budget guard (MIT)",
        "export function createX402SpendGuard({ maxPerTxUsd = 0.25, dailyCapUsd = 5.0, maxRetriesPerUrl = 1, cooldownMs = 60000, allowedDomains = [] } = {}) {",
        "  let spent24h = 0;",
        "  let windowStart = Date.now();",
        "  const urlFailures = new Map();",
        "  return async function guardedPay({ url, amountUsd, payTo, allowedPayTo = [], signAndFetch }) {",
        "    const now = Date.now();",
        "    if (now - windowStart >= 86400000) { spent24h = 0; windowStart = now; }",
        "    const host = new URL(url).hostname;",
        "    if (allowedDomains.length && !allowedDomains.includes(host)) throw new Error(`Blocked untrusted domain: ${host}`);",
        "    if (allowedPayTo.length && !allowedPayTo.includes(payTo)) throw new Error(`Blocked payTo: ${payTo}`);",
        "    if (amountUsd > maxPerTxUsd) throw new Error(`Amount $${amountUsd} exceeds maxPerTxUsd $${maxPerTxUsd}`);",
        "    if (spent24h + amountUsd > dailyCapUsd) throw new Error(`Daily USD cap $${dailyCapUsd} exhausted`);",
        "    const prev = urlFailures.get(url) || { count: 0, until: 0 };",
        "    if (now < prev.until) throw new Error(`Circuit breaker open for ${url}`);",
        "    if (prev.count >= maxRetriesPerUrl) { urlFailures.set(url, { count: 0, until: now + cooldownMs }); throw new Error(`Retry cap (${maxRetriesPerUrl}) tripped`); }",
        "    const res = await signAndFetch();",
        "    if (res.status === 402) { urlFailures.set(url, { count: prev.count + 1, until: 0 }); return res; }",
        "    if (res.ok) { spent24h += amountUsd; urlFailures.delete(url); }",
        "    return res;",
        "  };",
        "}",
      ].join("\n"),
    },
    {
      name: "spendguard-policy.hardened.json",
      content: samplePolicy,
    },
    {
      name: "eip3009-bounded-template.json",
      content: JSON.stringify(
        {
          network: "eip155:8453",
          asset: BASE_USDC_ADDRESS,
          scheme: "exact",
          maxTimeoutSeconds: 300,
          notes: "Always populate validBefore = Math.floor(Date.now()/1000) + 300 and nonce = 0x + crypto.randomBytes(32).toString('hex').",
        },
        null,
        2
      ),
    },
    {
      name: "spendguard-ci.yml",
      content: [
        "name: SpendGuard Policy Gate",
        "on: [pull_request, push]",
        "jobs:",
        "  spend-audit:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - uses: actions/setup-node@v4",
        "        with: { node-version: 20 }",
        "      - run: npx -y github:gewenbo01-debug/spendguard-x402 --scan-dir .",
      ].join("\n"),
    },
  ];
}
