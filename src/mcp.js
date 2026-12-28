import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditCalldata,
  auditSpendPayload,
  getSampleHardenPlan,
  getSampleSpendAudit,
  hardenSpendPolicy,
  validateSpendInput,
} from "./spendEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_spend_policy",
    description:
      "Deterministic EIP-3009 authorization and agent wallet spend policy firewall: detects long validBefore TTL, weak nonces, missing daily caps, unbounded HTTP 402 retry loops, and plaintext facilitators.",
    annotations: {
      title: "Agent Spend & EIP-3009 Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        payload: {
          type: "string",
          maxLength: 262144,
          description: "Raw JSON string of EIP-3009 authorization or agent wallet budget policy",
        },
        sample: {
          type: "boolean",
          description: "Return calibrated EIP-3009 long-TTL and weak-nonce sample audit",
        },
      },
    },
  },
  {
    name: "audit_erc20_calldata",
    description:
      "Pre-sign hex calldata firewall for ERC-20 approve, increaseAllowance, setApprovalForAll, and Permit2 expirations: blocks MAX_UINT256 allowances before signing.",
    annotations: {
      title: "ERC-20 Allowance Calldata Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        calldata: {
          type: "string",
          maxLength: 65536,
          description: "0x-prefixed hex calldata string (e.g. 0x095ea7b3...)",
        },
        sample: {
          type: "boolean",
          description: "Return calibrated MAX_UINT256 approve() sample audit",
        },
      },
    },
  },
  {
    name: "harden_spend_policy",
    description:
      "Audit an agent wallet policy and emit a hardened spendguard-policy JSON, 300s EIP-3009 authorization template, and exact-amount ERC-20 approve calldata.",
    annotations: {
      title: "Spend Policy Auto-Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        payload: {
          type: "string",
          maxLength: 262144,
          description: "Raw JSON string of existing wallet policy or EIP-3009 config",
        },
        sample: {
          type: "boolean",
          description: "Return calibrated auto-hardening plan sample",
        },
      },
    },
  },
  {
    name: "get_spendguard_health",
    description: "Check SpendGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "SpendGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_spendguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                runtime: "pure-node-zero-dep",
                pricingUsd: PRICING,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_spend_policy") {
      const err = validateSpendInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/spend/audit-auth",
        amountAtomic: PRICING.auditAuthAtomic,
        description: "EIP-3009 & agent spend policy security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !args.payload
            ? getSampleSpendAudit("eip3009_unbounded_ttl")
            : auditSpendPayload(args.payload),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_erc20_calldata") {
      const err = validateSpendInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/spend/audit-calldata",
        amountAtomic: PRICING.auditCalldataAtomic,
        description: "ERC-20 allowance & Permit2 calldata security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !args.calldata
            ? getSampleSpendAudit("erc20_max_uint_approve")
            : auditCalldata(args.calldata),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_spend_policy") {
      const err = validateSpendInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/spend/harden-policy",
        amountAtomic: PRICING.hardenPolicyAtomic,
        description: "Deterministic wallet spend policy & calldata auto-hardening ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.payload
            ? getSampleHardenPlan("eip3009_unbounded_ttl")
            : hardenSpendPolicy(args.payload),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
