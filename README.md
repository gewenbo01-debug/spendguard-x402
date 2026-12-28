# SpendGuard x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-spendguard-x402-9c5b1811/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-spendguard-x402-9c5b1811)

Deterministic sub-5ms **AI Agent Wallet, x402 Budget, EIP-3009 Authorization, ERC-20 Allowance & Retry-Loop Policy Firewall** via x402 (`$0.002–$0.003` Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Links

- **Live:** [spendguard.psyverse.fun](https://spendguard.psyverse.fun)
- **MCP Endpoint:** `https://spendguard.psyverse.fun/mcp`
- **Glama Connector:** [glama.ai/mcp/connectors/io.github.gewenbo01-debug/spendguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/spendguard-x402)
- **All-90-Kit Bundle ($59):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Settlement Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)

## What It Catches (<5ms Deterministic Engine)

1. **SPEND-01 (Critical):** Unlimited ERC-20 `approve(MAX_UINT256)` (`0x095ea7b3...ffff`) or `setApprovalForAll(op, true)` (`0xa22cb465`).
2. **SPEND-02 (Critical):** Missing or excessive EIP-3009 `validBefore` TTL (`> 900s` or `0`) in x402 `PAYMENT-SIGNATURE` payloads.
3. **SPEND-03 (Critical):** Missing `maxPerTxUsd` or `dailyCapUsd` ceilings in autonomous agent wallet configs.
4. **SPEND-04 (High):** Unrestricted `payTo` recipients or missing `allowedPayTo` / `allowedDomains` allowlist.
5. **SPEND-05 (High):** Missing `maxRetries` / circuit-breaker loop caps on HTTP `402` client retries.
6. **SPEND-06 (High):** Plain `http://` facilitator URLs or unpinned `chainId` / `asset` / `verifyingContract`.
7. **SPEND-07 (High):** Weak/sequential EIP-3009 `nonce` or Permit2 long expiration (`> 30d`).
8. **SPEND-08 (Medium):** Single-transaction amount exceeding `maxPerTxUsd` or `$5.00` autonomous threshold.
9. **SPEND-09 (Medium):** Inline hex key or mnemonic string colocated inside spend policy JSON/env config.
10. **SPEND-10 (Low):** Missing `idempotencyKey`, `auditLog`, or `humanApprovalThresholdUsd` treasury controls.

## CLI & Local MCP Usage

```bash
# Audit sample vulnerable EIP-3009 + policy payload locally (zero network)
npx -y github:gewenbo01-debug/spendguard-x402 --audit --sample

# Generate hardened spendguard-policy.json + bounded approve calldata
npx -y github:gewenbo01-debug/spendguard-x402 --harden --sample

# Scan a directory of wallet/policy/x402 JSON files
npx -y github:gewenbo01-debug/spendguard-x402 --scan-dir .

# Run as local stdio MCP server for Claude Code / Cursor
npx -y github:gewenbo01-debug/spendguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC · `eip155:8453`)

- `POST /api/spend/audit-auth` (`$0.002` Base USDC)
- `POST /api/spend/audit-calldata` (`$0.002` Base USDC)
- `POST /api/spend/harden-policy` (`$0.003` Base USDC)
- `GET /api/spend/fixtures` (`$0.002` Base USDC)
