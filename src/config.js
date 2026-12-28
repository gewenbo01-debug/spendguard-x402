export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/spendguard-x402";
export const SERVICE_NAME = "SpendGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://spendguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/spendguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/spendguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/spendguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "spendguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditAuthUsd: 0.002,
  auditAuthAtomic: "2000",
  auditCalldataUsd: 0.002,
  auditCalldataAtomic: "2000",
  hardenPolicyUsd: 0.003,
  hardenPolicyAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "auth", scenario: "eip3009_unbounded_ttl", label: "EIP-3009 Long TTL + Weak Nonce + HTTP Facilitator (BLOCK)" },
  { mode: "calldata", scenario: "erc20_max_uint_approve", label: "ERC-20 MAX_UINT256 Approve + Missing Spend Caps (BLOCK)" },
  { mode: "auth", scenario: "agent_loop_unbounded_policy", label: "Agent Wallet Policy Without Daily Cap or Circuit Breaker (BLOCK)" },
  { mode: "calldata", scenario: "permit2_infinite_expiry", label: "Permit2 Infinite Expiry + Open PayTo Allowlist (BLOCK)" },
  { mode: "auth", scenario: "spendguard_hardened_baseline", label: "Hardened Base USDC x402 Policy + 300s TTL (ALLOW)" },
  { mode: "harden", scenario: "eip3009_unbounded_ttl", label: "Auto-Harden Agent Wallet Policy & Calldata to Safe Caps" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 EIP-3009 / ERC-20 / Agent Policy Fixtures" },
];

export const SPENDGUARD_GUIDES = [
  {
    slug: "eip3009-validbefore-nonce-x402-guardrails",
    title: "Stop Replayable EIP-3009 Authorizations & Long validBefore Windows in x402 Agents",
    description:
      "Deterministic x402 PAYMENT-SIGNATURE and EIP-3009 transferWithAuthorization auditor catching long validBefore deadlines, weak nonces, and HTTP facilitators in <5ms.",
    summary:
      "Issuing an EIP-3009 transferWithAuthorization with a 30-day validBefore timestamp or sequential nonce exposes autonomous AI agent wallets to delayed settlement and replay across facilitators.",
    competitor: "Manual JSON inspection in agent logs",
    competitorRule:
      "Ad-hoc console logging catches broken JSON syntax after settlement, not 30-day validBefore windows, weak nonces, or unpinned chainId fields before signing.",
    pitfalls: [
      "Setting validBefore to 0 or weeks ahead lets a captured authorization remain redeemable long after the tool call ended.",
      "Using sequential integer nonces instead of 32-byte random hex makes cross-session correlation and collision trivial.",
      "Calling an http:// facilitator endpoint exposes 402 payment requirements to in-transit payTo address replacement.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic rule engine", "Manual log review post-tx"],
      ["Coverage", "EIP-3009 TTL, nonce entropy, chain pinning, HTTPS facilitator", "Syntax check only"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$250+/mo custody SaaS"],
    ],
    faqs: [
      {
        q: "What is a safe validBefore window for x402 EIP-3009 authorizations?",
        a: "Keep validBefore within 120 to 300 seconds of signing time (and never above 900 seconds) so unused authorizations expire rapidly.",
      },
      {
        q: "Why must EIP-3009 nonces be 32-byte random hex strings?",
        a: "EIP-3009 tracks nonces as bytes32 flags rather than sequential counters, so 32-byte CSPRNG hex prevents collisions across concurrent agent workers.",
      },
      {
        q: "Does SpendGuard enforce chainId and verifyingContract pinning?",
        a: "Yes. SPEND-06 blocks EIP-3009 or x402 payloads that omit explicit network/chainId or asset contract addresses.",
      },
      {
        q: "Can SpendGuard auto-generate a bounded EIP-3009 template?",
        a: "Yes. Call POST /api/spend/harden-policy or run spendguard-x402 --harden to emit a 300-second TTL template and safe policy JSON.",
      },
      {
        q: "Does SpendGuard ever custody private keys or submit transactions?",
        a: "No. SpendGuard is a pure deterministic read-only policy firewall that never touches private keys or broadcasts transactions.",
      },
    ],
  },
  {
    slug: "prevent-erc20-max-uint256-approvals-in-ai-agents",
    title: "Block ERC-20 approve(MAX_UINT256) & Permit2 Infinite Allowances Before Signing",
    description:
      "Pre-sign calldata firewall detecting 0x095ea7b3 MaxUint256 approvals, setApprovalForAll(true), and unbounded Permit2 expirations in <5ms.",
    summary:
      "LLMs and DeFi helper libraries frequently default to approve(spender, 2^256 - 1), exposing the agent wallet's entire USDC balance if the target router is ever upgraded or compromised.",
    competitor: "Block explorer decoding after approval confirms",
    competitorRule:
      "Reading Etherscan after an approval transaction is mined cannot revoke an unlimited allowance before an attacker drains funds in the next block.",
    pitfalls: [
      "Sending calldata starting with 0x095ea7b3 ending in ffffffffffffffff grants unlimited ERC-20 spend.",
      "Calling setApprovalForAll(operator, true) (0xa22cb465) exposes every NFT or ERC-1155 position in the wallet.",
      "Setting Permit2 expiration timestamps years in the future bypasses short-lived session guarantees.",
    ],
    rows: [
      ["Pre-Sign Block", "Instant 0x095ea7b3 / 0xa22cb465 calldata decode", "Post-tx explorer check"],
      ["Remediation", "Emits exact-amount approve() calldata automatically", "Manual ABI encoding"],
      ["Cost", "$0.002 Base USDC or free --audit CLI", "$150+/mo policy engine"],
    ],
    faqs: [
      {
        q: "How does SpendGuard detect unlimited ERC-20 approvals?",
        a: "Rule SPEND-01 decodes 0x095ea7b3 approve() and 0x39509351 increaseAllowance() calldata and flags amounts >= 2^128 or explicit MAX_UINT256 patterns.",
      },
      {
        q: "What replacement calldata does SpendGuard generate?",
        a: "POST /api/spend/harden-policy computes exact-amount 0x095ea7b3 calldata bounded to the declared USD transfer cap in 6-decimal USDC units.",
      },
      {
        q: "Does SpendGuard also audit Permit2 and setApprovalForAll?",
        a: "Yes. Both 0xa22cb465 setApprovalForAll(..., true) and Permit2 expirations exceeding 30 days are flagged deterministically.",
      },
      {
        q: "Can I run calldata audits offline in CI or pre-sign hooks?",
        a: "Yes. Use npx -y github:gewenbo01-debug/spendguard-x402 --audit payload.json with zero external network calls.",
      },
      {
        q: "Which stablecoin decimals are supported for exact-amount caps?",
        a: "USDC and USDT 6-decimal atomic units are built in across Base, Arbitrum, Polygon, Optimism, and Ethereum.",
      },
    ],
  },
  {
    slug: "stop-recursive-402-retry-loops-agent-circuit-breaker",
    title: "Stop Recursive HTTP 402 Retry Loops With Deterministic Agent Budget & Circuit Breakers",
    description:
      "Audit agent wallet policies for maxPerTxUsd, dailyCapUsd, maxRetries, cooldownMs, and payTo allowlists before autonomous micro-payments go live.",
    summary:
      "An autonomous agent stuck in a retry loop against a flaky or adversarial HTTP 402 endpoint can burn through an entire daily USDC budget in seconds unless hard retry and circuit-breaker limits exist.",
    competitor: "Unbounded fetch() retry wrappers",
    competitorRule:
      "Standard HTTP retry middleware treats 402 Payment Required like a transient 503 error, silently re-signing fresh payments on every backoff attempt.",
    pitfalls: [
      "Retrying HTTP 402 responses automatically after signing a payment causes double-charging on misconfigured servers.",
      "Omitting dailyCapUsd and maxPerTxUsd turns a single prompt injection into total wallet depletion.",
      "Allowing wildcard allowedPayTo: ['*'] permits redirected 402 challenges to pay arbitrary third-party addresses.",
    ],
    rows: [
      ["Loop Protection", "Checks maxRetries <= 1 & 60s circuit breaker", "Generic HTTP backoff"],
      ["Budget Enforcement", "Per-tx USD + rolling 24h cap + payTo allowlist", "Unbounded hot wallet"],
      ["Integration", "Node/TS middleware + MCP + GitHub Action in $19 kit", "Custom custody rewrite"],
    ],
    faqs: [
      {
        q: "Why should an x402 client cap HTTP 402 payment retries to 1?",
        a: "Once a signed PAYMENT-SIGNATURE fails verification or returns 402 again, retrying blindly risks duplicate settlement or recursive spend loops.",
      },
      {
        q: "What defaults does SpendGuard recommend for autonomous agents?",
        a: "Default to maxPerTxUsd: 0.25, dailyCapUsd: 5.00, maxTimeoutSeconds: 300, maxRetriesPerUrl: 1, and explicit allowedPayTo addresses.",
      },
      {
        q: "Does SpendGuard verify recipient payTo allowlists?",
        a: "Yes. SPEND-04 checks whether allowedPayTo or allowedDomains is defined and blocks wildcard '*' recipients.",
      },
      {
        q: "How does the $19 self-hosted kit enforce circuit breakers in Node.js?",
        a: "The kit includes a zero-dependency wrapX402Fetch() guard that tracks rolling 60-second call counts and 24-hour USD spend before signing.",
      },
      {
        q: "Can agents check their own policy before calling paid tools?",
        a: "Yes. Connect any MCP client to https://spendguard.psyverse.fun/mcp and call audit_spend_policy.",
      },
    ],
  },
  {
    slug: "agent-wallet-key-isolation-and-treasury-audit-trails",
    title: "Enforce Key Isolation, Idempotency & Treasury Audit Logs in Autonomous Payment Agents",
    description:
      "Catch inline private keys inside spend policies and missing idempotency or human-approval thresholds before deploying agent treasuries.",
    summary:
      "Mixing hot private keys into the same JSON or .env file as agent spend limits defeats separation of duties and leaves teams without verifiable reconciliation logs.",
    competitor: "Raw .env hot wallets with no policy file",
    competitorRule:
      "Storing raw hex signer keys alongside client config gives every prompt-injected script unrestricted signing authority with zero audit trail.",
    pitfalls: [
      "Co-locating 64-hex private keys or 12-word mnemonics inside spend-policy configs exposes total custody.",
      "Skipping idempotencyKey fields prevents accounting reconciliation across Base USDC micro-transactions.",
      "Missing humanApprovalThresholdUsd allows large one-off transfers without human confirmation.",
    ],
    rows: [
      ["Key Hygiene", "Flags inline hex keys & mnemonics immediately", "Manual .env grep"],
      ["Auditability", "Checks idempotencyKey, auditLog & approval thresholds", "Missing tx metadata"],
      ["Availability", "Web, x402 API, MCP & zero-network CLI", "Enterprise-only KMS"],
    ],
    faqs: [
      {
        q: "What does SPEND-09 flag in agent configuration files?",
        a: "SPEND-09 detects raw 64-character hex private keys, PRIVATE_KEY assignments, and mnemonic patterns inside spend policy documents.",
      },
      {
        q: "Does SpendGuard upload my config files when I use the CLI?",
        a: "No. Running spendguard-x402 --audit or --scan-dir executes 100% locally with zero outbound network requests.",
      },
      {
        q: "What treasury fields does SPEND-10 verify?",
        a: "SPEND-10 checks for auditLog/receiptRetention enabled, idempotencyKey enforcement, and humanApprovalThresholdUsd.",
      },
      {
        q: "How can I embed a SpendGuard verification badge in my repo?",
        a: "Link to https://spendguard.psyverse.fun/badge.svg?scenario=spendguard_hardened_baseline and /report.",
      },
      {
        q: "Can I pay once to self-host the entire engine?",
        a: "Yes. Verify a $19 USDC/USDT transfer on Base, Arbitrum, Polygon, Ethereum, or Optimism to unlock the 6-file MIT kit ZIP.",
      },
    ],
  },
  {
    slug: "x402-spend-policy-ci-gate-github-actions",
    title: "Add a Deterministic x402 Spend-Policy Gate to GitHub Actions & Claude Code Hooks",
    description:
      "Prevent pull requests from introducing unlimited ERC-20 approvals, missing daily caps, or HTTP facilitators into AI agent codebases.",
    summary:
      "A single careless PR bumping maxRetries or switching an x402 facilitator URL to http:// can slip past unit tests; a deterministic CI gate blocks risky wallet config diffs in milliseconds.",
    competitor: "Manual code review on wallet PRs",
    competitorRule:
      "Human reviewers rarely decode raw hex calldata like 0x095ea7b3...ffffffff or inspect EIP-3009 validBefore math during fast AI coding sprints.",
    pitfalls: [
      "AI coding assistants frequently copy-paste MaxUint256 approval snippets from outdated DeFi tutorials.",
      "Testnet http://localhost facilitator URLs accidentally ship into production environment configs.",
      "Missing CI exit-code checks allow BLOCK-level spend policies to merge unchallenged.",
    ],
    rows: [
      ["CI Speed", "< 50ms cold Node 20 check", "Manual PR review"],
      ["Exit Code", "Non-zero exit 1 on BLOCK verdict", "Advisory comments only"],
      ["Self-Host Bundle", "$19 single kit or $59 for all 90 Psyverse kits", "Per-seat SaaS licenses"],
    ],
    faqs: [
      {
        q: "How do I run SpendGuard in GitHub Actions?",
        a: "Run npx -y github:gewenbo01-debug/spendguard-x402 --scan-dir . which exits 1 whenever any policy or calldata file returns BLOCK.",
      },
      {
        q: "What file names does --scan-dir inspect automatically?",
        a: "It inspects spend-policy.json, wallet-policy.json, x402.json, eip3009.json, approve.json, and *spend* / *budget* JSON configs.",
      },
      {
        q: "Does SpendGuard work with Claude Code and Cursor via MCP?",
        a: "Yes. Use either the hosted Streamable HTTP endpoint https://spendguard.psyverse.fun/mcp or local --stdio mode.",
      },
      {
        q: "What does the $59 Sovereign AI Bundle include?",
        a: "One $59+ USDC/USDT verification on sovereign-ai.psyverse.fun unlocks all 90 Psyverse MIT self-hosted kits instead of $1,910 individually.",
      },
      {
        q: "How are x402 micro-payments settled?",
        a: "Every paid endpoint uses native x402 v2 EIP-3009 USDC settlement on Base Mainnet (eip155:8453) with zero API keys.",
      },
    ],
  },
];
