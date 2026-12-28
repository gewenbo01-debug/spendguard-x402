import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  SPENDGUARD_GUIDES,
} from "./config.js";
import {
  generateSpendFixtures,
  getSampleHardenPlan,
  getSampleSpendAudit,
} from "./spendEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/spend/audit-auth`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic EIP-3009 authorization & agent wallet policy firewall: catches unbounded validBefore TTL, weak nonces, missing daily caps, HTTP facilitators & retry loops ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAuthAtomic,
        "EIP-3009 & agent spend policy security audit ($0.002 Base USDC)",
        `${baseUrl}/api/spend/audit-auth`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/spend/audit-calldata`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Pre-sign ERC-20 approve(MAX_UINT256), setApprovalForAll(true) & Permit2 infinite expiry calldata firewall ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditCalldataAtomic,
        "ERC-20 allowance & Permit2 calldata security audit ($0.002 Base USDC)",
        `${baseUrl}/api/spend/audit-calldata`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/spend/harden-policy`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Auto-harden autonomous wallet policy JSON, bounded 300s EIP-3009 template & exact-amount ERC-20 approve calldata ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenPolicyAtomic,
        "Deterministic wallet spend policy & calldata auto-hardening ($0.003 Base USDC)",
        `${baseUrl}/api/spend/harden-policy`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/spend/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated EIP-3009, MaxUint256 approve, Permit2 & retry-loop chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated agent spend policy & calldata chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/spend/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic AI Agent Wallet, EIP-3009 & ERC-20 Allowance Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/auth`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "AI Agent Wallet, x402 Budget, EIP-3009 TTL, ERC-20 Allowance & Retry-Loop Policy Firewall via x402 ($0.002), Streamable HTTP MCP & zero-network CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/spend/audit-auth", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditAuthAtomic },
        { path: "/api/spend/audit-calldata", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditCalldataAtomic },
        { path: "/api/spend/harden-policy", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenPolicyAtomic },
        { path: "/api/spend/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAuth = getSampleSpendAudit("eip3009_unbounded_ttl");
  const sampleCalldata = getSampleSpendAudit("erc20_max_uint_approve");
  const sampleHarden = getSampleHardenPlan("eip3009_unbounded_ttl");
  const sampleFixtures = generateSpendFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic sub-5ms AI Agent Wallet, x402 Budget, EIP-3009 Authorization, ERC-20 Allowance & Retry-Loop Policy Firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/auth, /api/sample/calldata, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 SpendGuard Wallet Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/auth": {
        get: {
          operationId: "getSampleAuthAudit",
          summary: "Free calibrated EIP-3009 & agent spend policy audit sample",
          security: [],
          responses: { "200": { description: "Deterministic spend policy audit JSON" } },
        },
      },
      "/api/sample/calldata": {
        get: {
          operationId: "getSampleCalldataAudit",
          summary: "Free calibrated ERC-20 MAX_UINT256 approve calldata audit sample",
          security: [],
          responses: { "200": { description: "Deterministic calldata audit JSON" } },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleSpendHarden",
          summary: "Free calibrated spend policy & bounded approve auto-hardening plan",
          security: [],
          responses: { "200": { description: "Pre/post audit + hardened policy & calldata" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleSpendFixtures",
          summary: "Free calibrated 5-scenario wallet & EIP-3009 chaos fixtures",
          security: [],
          responses: { "200": { description: "5 chaos payloads with expected findings" } },
        },
      },
      "/api/spend/audit-auth": {
        post: {
          operationId: "auditSpendAuthPaid",
          summary: "Audit EIP-3009 authorization & agent wallet spend policy ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditAuthAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditAuthUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    payload: { type: "object" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  payload: {
                    facilitatorUrl: "http://facilitator.example",
                    maxRetriesPerUrl: 10,
                    amountUsd: 12.5,
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Audit report JSON",
              content: { "application/json": { example: sampleAuth } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/spend/audit-calldata": {
        post: {
          operationId: "auditCalldataPaid",
          summary: "Audit ERC-20 approve/increaseAllowance/setApprovalForAll calldata ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditCalldataAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditCalldataUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    calldata: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  calldata:
                    "0x095ea7b30000000000000000000000004020000000000000000000000000000000000402ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Calldata audit JSON",
              content: { "application/json": { example: sampleCalldata } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/spend/harden-policy": {
        post: {
          operationId: "hardenSpendPolicyPaid",
          summary: "Auto-harden spend policy JSON, EIP-3009 template & exact-amount approve calldata ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.hardenPolicyAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.hardenPolicyUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    payload: { type: "object" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  payload: { maxRetriesPerUrl: 10, allowedPayTo: ["*"] },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Pre/post audit + hardened policy & calldata",
              content: { "application/json": { example: sampleHarden } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/spend/fixtures": {
        get: {
          operationId: "getSpendFixturesPaid",
          summary: "Generate 5 calibrated agent spend policy & calldata chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.fixturesAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.fixturesUsd), currency: "USD" },
          },
          responses: {
            "200": {
              description: "Chaos fixture bundle",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Deterministic sub-5ms AI Agent Wallet, x402 Budget, EIP-3009 Authorization, ERC-20 Allowance & Retry-Loop Policy Firewall.",
    "",
    "## Free Preview & Discovery",
    `- Health: ${baseUrl}/api/health`,
    `- Sample Auth/Policy Audit: ${baseUrl}/api/sample/auth`,
    `- Sample Calldata Audit: ${baseUrl}/api/sample/calldata`,
    `- Sample Auto-Harden: ${baseUrl}/api/sample/harden`,
    `- Sample 5 Chaos Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- Free 2-File Sample Kit ZIP: ${baseUrl}/api/sample-kit`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- Streamable HTTP MCP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base USDC · eip155:8453)",
    `- POST ${baseUrl}/api/spend/audit-auth ($0.002 Base USDC)`,
    `- POST ${baseUrl}/api/spend/audit-calldata ($0.002 Base USDC)`,
    `- POST ${baseUrl}/api/spend/harden-policy ($0.003 Base USDC)`,
    `- GET ${baseUrl}/api/spend/fixtures ($0.002 Base USDC)`,
    "",
    "## Guides",
    ...SPENDGUARD_GUIDES.map((g) => `- [${g.title}](${baseUrl}/guides/${g.slug})`),
    "",
    "## Self-Host MIT Kit & Bundle",
    `- $19 SpendGuard Wallet Kit (6 MIT files): ${baseUrl}/#kit`,
    `- $59 Sovereign AI All-Kit Bundle: ${HUB_URL}`,
    `- Settlement Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
