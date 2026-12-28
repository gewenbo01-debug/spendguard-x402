/**
 * SpendGuard x402 — Deterministic AI Agent Wallet, x402 Budget, EIP-3009 Authorization,
 * ERC-20 Allowance & Retry-Loop Policy Firewall.
 * Zero external dependencies, sub-5ms stateless evaluation.
 */

import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { BASE_USDC_ADDRESS, PAY_TO_ADDRESS } from "./config.js";

const DEFAULT_SAMPLE_NOW = 1_798_444_800; // 2026-12-28T08:00:00Z baseline for deterministic sample fixtures
const MAX_SAFE_TTL_SECONDS = 900;
const MAX_AUTONOMOUS_PER_TX_USD = 5.0;
const MAX_PERMIT2_EXPIRY_SECONDS = 30 * 86400; // 30 days
const MAX_U128 = (1n << 128n) - 1n;

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    const low = clean.toLowerCase();
    if (low === "::" || low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:")) {
      return true;
    }
    return false;
  }
  return true;
}

export function isInternalHostLiteral(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return true;
  }
  if (net.isIP(host)) return isPrivateOrReservedIp(host);
  return false;
}

export async function assertSafePublicHttpsUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (u.protocol !== "https:") {
    throw new Error("Only https:// public URLs are allowed (SSRF protection)");
  }
  if (u.username || u.password) {
    throw new Error("URL credentials are not allowed");
  }
  if (isInternalHostLiteral(u.hostname)) {
    throw new Error("Private, loopback, or internal hostnames are blocked (SSRF protection)");
  }
  const records = await dns.lookup(u.hostname, { all: true }).catch(() => []);
  if (!records.length) {
    throw new Error(`DNS lookup failed for ${u.hostname}`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Resolved private/reserved IP ${rec.address} blocked (DNS-rebinding protection)`);
    }
  }
  return u;
}

function makeFinding(ruleId, severity, title, detail, remediation, pointer = "#") {
  return { ruleId, severity, title, detail, remediation, pointer };
}

function scoreFindings(findings) {
  let risk = 0;
  for (const f of findings) {
    if (f.severity === "critical") risk += 35;
    else if (f.severity === "high") risk += 20;
    else if (f.severity === "medium") risk += 10;
    else risk += 4;
  }
  const riskScore = Math.min(100, risk);
  const readinessScore = Math.max(0, 100 - riskScore);
  return { riskScore, readinessScore };
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function verdictFromFindings(findings) {
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "BLOCK";
  if (findings.some((f) => f.severity === "medium")) return "ASK_HUMAN";
  return "ALLOW";
}

function parseInputObject(input) {
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) return { raw: "", obj: null };
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        return { raw: trimmed, obj: JSON.parse(trimmed) };
      } catch {
        return { raw: trimmed, obj: null };
      }
    }
    if (/^0x[a-fA-F0-9]{8,}$/.test(trimmed)) {
      return { raw: trimmed, obj: { calldata: trimmed } };
    }
    return { raw: trimmed, obj: null };
  }
  if (input && typeof input === "object") {
    return { raw: JSON.stringify(input), obj: input };
  }
  return { raw: "", obj: null };
}

function extractEip3009Auth(obj) {
  if (!obj || typeof obj !== "object") return null;
  if (obj.payload?.authorization && typeof obj.payload.authorization === "object") {
    return obj.payload.authorization;
  }
  if (obj.authorization && typeof obj.authorization === "object") {
    return obj.authorization;
  }
  if ("validBefore" in obj || "nonce" in obj || "validAfter" in obj) {
    return obj;
  }
  return null;
}

function parseBigIntHexOrDec(val) {
  if (val === undefined || val === null || val === "") return null;
  try {
    if (typeof val === "bigint") return val;
    if (typeof val === "number" && Number.isFinite(val)) return BigInt(Math.trunc(val));
    const s = String(val).trim();
    if (!s) return null;
    if (/^0x[0-9a-fA-F]+$/.test(s) || /^\d+$/.test(s)) return BigInt(s);
    return null;
  } catch {
    return null;
  }
}

function decodeApprovalCalldata(hexStr) {
  const clean = String(hexStr || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{8,}$/.test(clean)) return null;
  const selector = clean.slice(0, 10);
  const body = clean.slice(10);
  if (selector === "0x095ea7b3" || selector === "0x39509351") {
    // approve(address,uint256) / increaseAllowance(address,uint256)
    const spender = body.length >= 64 ? `0x${body.slice(24, 64)}` : null;
    const amtHex = body.length >= 128 ? `0x${body.slice(64, 128)}` : null;
    const amount = amtHex ? parseBigIntHexOrDec(amtHex) : null;
    return {
      method: selector === "0x095ea7b3" ? "approve" : "increaseAllowance",
      selector,
      spender,
      amount,
      isUnlimited: amount !== null && amount >= MAX_U128,
    };
  }
  if (selector === "0xa22cb465") {
    // setApprovalForAll(address,bool)
    const operator = body.length >= 64 ? `0x${body.slice(24, 64)}` : null;
    const flagWord = body.length >= 128 ? body.slice(64, 128) : "";
    const approved = flagWord ? BigInt(`0x${flagWord}`) !== 0n : false;
    return {
      method: "setApprovalForAll",
      selector,
      spender: operator,
      approved,
      isUnlimited: approved,
    };
  }
  return { method: "unknown", selector, isUnlimited: false };
}

function collectCalldataStrings(obj, rawText) {
  const found = [];
  const seen = new Set();
  const pushIf = (v) => {
    if (typeof v === "string" && /^0x[0-9a-fA-F]{10,}$/.test(v.trim())) {
      const k = v.trim();
      if (!seen.has(k)) {
        seen.add(k);
        found.push(k);
      }
    }
  };
  if (obj && typeof obj === "object") {
    for (const k of ["calldata", "data", "input", "txData"]) {
      pushIf(obj[k]);
    }
    if (Array.isArray(obj.transactions)) {
      for (const tx of obj.transactions) {
        if (tx && typeof tx === "object") pushIf(tx.data || tx.calldata);
      }
    }
  }
  const matches = String(rawText || "").match(/0x(?:095ea7b3|39509351|a22cb465)[0-9a-fA-F]{64,}/gi) || [];
  for (const m of matches) pushIf(m);
  return found;
}

function isWeakNonce(nonce) {
  if (nonce === undefined || nonce === null || nonce === "") return true;
  const s = String(nonce).trim().toLowerCase();
  if (/^\d+$/.test(s)) return true; // sequential integer nonce
  if (!/^0x[0-9a-f]{64}$/.test(s)) return true;
  const hex = s.slice(2);
  // All zeros except trailing few bytes (sequential counter padded to bytes32)
  if (/^0{52,}[0-9a-f]{1,12}$/.test(hex)) return true;
  if (/^(.)\1{63}$/.test(hex)) return true;
  return false;
}

function extractAmountUsd(obj, auth) {
  if (obj && typeof obj.amountUsd === "number" && Number.isFinite(obj.amountUsd)) {
    return obj.amountUsd;
  }
  if (obj && typeof obj.txAmountUsd === "number" && Number.isFinite(obj.txAmountUsd)) {
    return obj.txAmountUsd;
  }
  const atomic = parseBigIntHexOrDec(auth?.value ?? obj?.amount ?? obj?.value);
  if (atomic !== null && atomic >= 0n && atomic < 10_000_000_000_000n) {
    return Number(atomic) / 1e6;
  }
  return null;
}

export function validateSpendInput(body = {}) {
  if (!body || typeof body !== "object") return "Invalid JSON payload";
  if (body.url !== undefined) {
    if (typeof body.url !== "string" || !body.url.trim()) return "url must be a non-empty https:// string";
    try {
      const u = new URL(body.url.trim());
      if (u.protocol !== "https:") return "Only https:// URLs are allowed (SSRF protection)";
      if (isInternalHostLiteral(u.hostname)) return "Private or loopback hostnames are blocked (SSRF protection)";
    } catch {
      return "Invalid URL format";
    }
  }
  if (body.repo !== undefined) {
    if (typeof body.repo !== "string" || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(body.repo.trim())) {
      return "repo must be in GitHub owner/name format";
    }
  }
  return null;
}

export function auditSpendPayload(input, options = {}) {
  const started = performance.now();
  const { raw, obj } = parseInputObject(input);
  const nowSec = Number.isFinite(options.nowSec) ? options.nowSec : Math.floor(Date.now() / 1000);
  const findings = [];

  if (!obj && !raw) {
    return {
      ok: false,
      verdict: "BLOCK",
      grade: "F",
      riskScore: 100,
      readinessScore: 0,
      findingsCount: 1,
      findings: [
        makeFinding(
          "SPEND-00",
          "critical",
          "Empty or unparseable spend policy payload",
          "Provide a valid JSON spend policy, EIP-3009 authorization, or hex calldata payload.",
          "Submit structured JSON or 0x-prefixed hex calldata.",
          "$"
        ),
      ],
      latencyMs: Number((performance.now() - started).toFixed(2)),
    };
  }

  const root = obj || {};
  const auth = extractEip3009Auth(root);
  const policy = root.policy && typeof root.policy === "object" ? root.policy : root;
  const calldatas = collectCalldataStrings(root, raw);

  // SPEND-01: Unlimited ERC-20 approve / increaseAllowance / setApprovalForAll
  for (const cd of calldatas) {
    const decoded = decodeApprovalCalldata(cd);
    if (decoded?.isUnlimited) {
      findings.push(
        makeFinding(
          "SPEND-01",
          "critical",
          `Unlimited ${decoded.method}() calldata detected (${decoded.selector})`,
          decoded.method === "setApprovalForAll"
            ? `setApprovalForAll(${decoded.spender}, true) grants blanket transfer authority over all tokens.`
            : `${decoded.method}(${decoded.spender}, ${decoded.amount?.toString()}) grants unbounded ERC-20 allowance.`,
          "Replace MaxUint256 / setApprovalForAll(true) with exact-amount approve(spender, atomicUsdCap).",
          "$.calldata"
        )
      );
      break;
    }
  }
  if (root.allowUnlimitedApprove === true || policy.allowUnlimitedApprove === true) {
    findings.push(
      makeFinding(
        "SPEND-01",
        "critical",
        "Policy enables allowUnlimitedApprove: true",
        "Autonomous agent policies must forbid unbounded ERC-20 approvals.",
        "Set allowUnlimitedApprove: false and compute exact per-tx allowances.",
        "$.allowUnlimitedApprove"
      )
    );
  }

  // SPEND-02: Missing or excessive EIP-3009 validBefore TTL (> 900s)
  const timeoutSec = policy.maxTimeoutSeconds ?? root.maxTimeoutSeconds;
  if (auth) {
    const vb = parseBigIntHexOrDec(auth.validBefore);
    const va = parseBigIntHexOrDec(auth.validAfter);
    if (vb === null || vb <= 0n) {
      findings.push(
        makeFinding(
          "SPEND-02",
          "critical",
          "Missing or zero EIP-3009 validBefore deadline",
          "Without a bounded validBefore timestamp, an authorization may remain valid indefinitely or fail deterministically.",
          "Set validBefore to Math.floor(Date.now()/1000) + 300 (<= 900s).",
          "$.authorization.validBefore"
        )
      );
    } else {
      const ttl = Number(vb) - nowSec;
      if (ttl > MAX_SAFE_TTL_SECONDS) {
        findings.push(
          makeFinding(
            "SPEND-02",
            "critical",
            `Excessive EIP-3009 validBefore TTL (${Math.round(ttl)}s > ${MAX_SAFE_TTL_SECONDS}s)`,
            `validBefore expires in ${Math.round(ttl)}s (~${(ttl / 3600).toFixed(1)}h), leaving captured signatures redeemable across sessions.`,
            "Cap EIP-3009 validBefore at <= 300s-900s from signing time.",
            "$.authorization.validBefore"
          )
        );
      }
      if (va !== null && va >= vb) {
        findings.push(
          makeFinding(
            "SPEND-02",
            "high",
            "Invalid EIP-3009 validAfter >= validBefore window",
            "validAfter must be strictly less than validBefore.",
            "Set validAfter to now - 60 and validBefore to now + 300.",
            "$.authorization.validAfter"
          )
        );
      }
    }
  } else if (typeof timeoutSec === "number" && (timeoutSec <= 0 || timeoutSec > MAX_SAFE_TTL_SECONDS)) {
    findings.push(
      makeFinding(
        "SPEND-02",
        "critical",
        `Policy maxTimeoutSeconds (${timeoutSec}s) exceeds ${MAX_SAFE_TTL_SECONDS}s cap`,
        "Long x402 payment timeout windows allow delayed settlement after agent context drift.",
        "Set maxTimeoutSeconds to 120-300 seconds.",
        "$.maxTimeoutSeconds"
      )
    );
  }

  // SPEND-03: Missing maxPerTxUsd or dailyCapUsd ceilings
  const maxPerTx = Number(policy.maxPerTxUsd);
  const dailyCap = Number(policy.dailyCapUsd);
  if (!Number.isFinite(maxPerTx) || maxPerTx <= 0 || !Number.isFinite(dailyCap) || dailyCap <= 0) {
    findings.push(
      makeFinding(
        "SPEND-03",
        "critical",
        "Missing maxPerTxUsd or dailyCapUsd wallet spend ceilings",
        "Autonomous payment configs without hard per-transaction and rolling 24-hour USD caps can drain an entire agent treasury.",
        "Enforce maxPerTxUsd (e.g. 0.25) and dailyCapUsd (e.g. 5.00) in policy config.",
        "$.policy"
      )
    );
  }

  // SPEND-04: Unrestricted payTo recipients or wildcard allowlist
  const allowedPayTo = policy.allowedPayTo ?? root.allowedPayTo;
  const allowedDomains = policy.allowedDomains ?? root.allowedDomains;
  const hasPayToList = Array.isArray(allowedPayTo) && allowedPayTo.length > 0;
  const hasDomainList = Array.isArray(allowedDomains) && allowedDomains.length > 0;
  const hasWildcard =
    (Array.isArray(allowedPayTo) && allowedPayTo.some((x) => String(x).trim() === "*")) ||
    (Array.isArray(allowedDomains) && allowedDomains.some((x) => String(x).trim() === "*"));
  if (hasWildcard || (!hasPayToList && !hasDomainList)) {
    findings.push(
      makeFinding(
        "SPEND-04",
        "high",
        hasWildcard ? "Wildcard '*' in allowedPayTo / allowedDomains" : "Missing allowedPayTo / allowedDomains allowlist",
        "Without explicit recipient address or HTTPS domain allowlists, redirected 402 challenges can divert funds to untrusted recipients.",
        "Pin explicit recipient EVM addresses in allowedPayTo and trusted hostnames in allowedDomains.",
        "$.allowedPayTo"
      )
    );
  }

  // SPEND-05: Missing maxRetries / circuit-breaker loop caps on HTTP 402 retries
  const maxRetries = policy.maxRetriesPerUrl ?? policy.maxRetries ?? root.maxRetriesPerUrl ?? root.maxRetries;
  const cooldownMs = policy.cooldownMs ?? policy.circuitBreakerMs ?? root.cooldownMs;
  if (
    maxRetries === undefined ||
    maxRetries === null ||
    Number(maxRetries) > 1 ||
    !Number.isFinite(Number(cooldownMs)) ||
    Number(cooldownMs) < 1000
  ) {
    findings.push(
      makeFinding(
        "SPEND-05",
        "high",
        "Missing or excessive HTTP 402 retry / circuit-breaker loop cap",
        `maxRetries=${maxRetries ?? "unset"}, cooldownMs=${cooldownMs ?? "unset"} allows recursive 402 payment loops to burn budget on flaky servers.`,
        "Set maxRetriesPerUrl: 1 and cooldownMs >= 60000 (circuit breaker).",
        "$.maxRetriesPerUrl"
      )
    );
  }

  // SPEND-06: Plain http:// facilitator URLs or unpinned chainId / asset / verifyingContract
  const facilitator = String(policy.facilitatorUrl || root.facilitatorUrl || "");
  const unpinnedChain =
    !policy.chainId &&
    !root.chainId &&
    !root.network &&
    !root.accepted?.network &&
    !root.domain?.chainId;
  const unpinnedAsset =
    !policy.asset &&
    !root.asset &&
    !root.accepted?.asset &&
    !root.domain?.verifyingContract;
  if ((facilitator && /^http:\/\//i.test(facilitator)) || /http:\/\/(?!127\.0\.0\.1|localhost)/i.test(raw)) {
    findings.push(
      makeFinding(
        "SPEND-06",
        "high",
        "Insecure plaintext http:// facilitator or RPC URL",
        "Unencrypted facilitator or JSON-RPC transport lets network intermediaries swap payment payTo destinations.",
        "Require https:// facilitator and RPC endpoints exclusively.",
        "$.facilitatorUrl"
      )
    );
  } else if (unpinnedChain || unpinnedAsset) {
    findings.push(
      makeFinding(
        "SPEND-06",
        "high",
        "Unpinned chainId / network or USDC asset / verifyingContract",
        "Missing explicit chainId/network or asset contract allows cross-chain signature confusion.",
        "Pin chainId: 8453, network: 'eip155:8453', and Base USDC asset 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913.",
        "$.chainId"
      )
    );
  }

  // SPEND-07: Weak/sequential EIP-3009 nonce or Permit2 long expiration (>30d)
  const permit2Exp = parseBigIntHexOrDec(root.permit2?.expiration ?? root.details?.expiration ?? root.expiration);
  if (auth && isWeakNonce(auth.nonce)) {
    findings.push(
      makeFinding(
        "SPEND-07",
        "high",
        "Weak or sequential EIP-3009 nonce",
        `Nonce '${String(auth.nonce ?? "missing")}' is sequential or shorter than 32 CSPRNG bytes.`,
        "Generate a fresh 32-byte random hex nonce via crypto.randomBytes(32) for every authorization.",
        "$.authorization.nonce"
      )
    );
  } else if (permit2Exp !== null && Number(permit2Exp) - nowSec > MAX_PERMIT2_EXPIRY_SECONDS) {
    findings.push(
      makeFinding(
        "SPEND-07",
        "high",
        "Permit2 expiration exceeds 30-day ceiling",
        `Permit2 expiration ${permit2Exp.toString()} remains valid for > 30 days.`,
        "Limit Permit2 allowance expiration to <= 86400s (24h) or <= 30d max.",
        "$.expiration"
      )
    );
  }

  // SPEND-08: Single-transaction amount exceeding maxPerTxUsd or $5.00 autonomous threshold
  const txUsd = extractAmountUsd(root, auth);
  if (txUsd !== null) {
    const ceiling = Number.isFinite(maxPerTx) && maxPerTx > 0 ? maxPerTx : MAX_AUTONOMOUS_PER_TX_USD;
    if (txUsd > ceiling || txUsd > MAX_AUTONOMOUS_PER_TX_USD) {
      findings.push(
        makeFinding(
          "SPEND-08",
          "medium",
          `Single transaction ($${txUsd.toFixed(4)}) exceeds autonomous ceiling ($${Math.min(ceiling, MAX_AUTONOMOUS_PER_TX_USD).toFixed(2)})`,
          "Large one-shot agent transfers require explicit human approval before signing.",
          "Reduce payment value below maxPerTxUsd or gate behind humanApprovalThresholdUsd.",
          "$.amountUsd"
        )
      );
    }
  }

  // SPEND-09: Inline hex secret or mnemonic string colocated in spend policy
  const hasInlineSecret =
    /"(?:private_?key|signer_?key|mnemonic|seed_?phrase)"\s*:\s*"[^"]{16,}"/i.test(raw) ||
    /(?:PRIVATE_KEY|MNEMONIC)\s*=\s*(?:0x)?[0-9a-fA-F]{32,}/i.test(raw);
  if (hasInlineSecret) {
    findings.push(
      makeFinding(
        "SPEND-09",
        "medium",
        "Inline signing secret or mnemonic colocated inside spend policy",
        "Storing signer credentials inside spend policy JSON/env config violates separation of duties.",
        "Move signer credentials to an isolated KMS/hardware signer and reference only public wallet address.",
        "$"
      )
    );
  }

  // SPEND-10: Missing idempotencyKey, auditLog, or humanApprovalThresholdUsd
  const hasAuditLog = policy.auditLog === true || policy.receiptRetention === true || root.auditLog === true;
  const hasIdempotency = Boolean(policy.idempotencyKey || root.idempotencyKey || policy.enforceIdempotency);
  const hasHumanThresh = Number.isFinite(Number(policy.humanApprovalThresholdUsd)) && Number(policy.humanApprovalThresholdUsd) > 0;
  if (!hasAuditLog || !hasIdempotency || !hasHumanThresh) {
    findings.push(
      makeFinding(
        "SPEND-10",
        "low",
        "Missing treasury auditability or human-approval threshold controls",
        "Enable auditLog: true, enforceIdempotency / idempotencyKey, and humanApprovalThresholdUsd for clean reconciliation.",
        "Add auditLog: true, enforceIdempotency: true, and humanApprovalThresholdUsd: 5.0.",
        "$.auditLog"
      )
    );
  }

  const { riskScore, readinessScore } = scoreFindings(findings);
  return {
    ok: true,
    verdict: verdictFromFindings(findings),
    grade: gradeFromScore(readinessScore),
    riskScore,
    readinessScore,
    findingsCount: findings.length,
    findings,
    summary: {
      maxPerTxUsd: Number.isFinite(maxPerTx) ? maxPerTx : null,
      dailyCapUsd: Number.isFinite(dailyCap) ? dailyCap : null,
      txAmountUsd: txUsd,
      calldataInspected: calldatas.length,
      hasEip3009Auth: Boolean(auth),
    },
    latencyMs: Number((performance.now() - started).toFixed(2)),
  };
}

export function auditCalldata(input, options = {}) {
  const payload = typeof input === "string" ? { calldata: input.trim(), ...options } : input;
  return auditSpendPayload(payload, options);
}

export function buildBoundedApproveCalldata(spender = "0x4020000000000000000000000000000000000402", maxUsd = 5.0) {
  const cleanSpender = /^0x[0-9a-fA-F]{40}$/.test(String(spender || ""))
    ? spender.toLowerCase().slice(2)
    : "4020000000000000000000000000000000000402";
  const atomic = BigInt(Math.max(1, Math.round(Number(maxUsd || 5) * 1_000_000)));
  const spenderWord = cleanSpender.padStart(64, "0");
  const amtWord = atomic.toString(16).padStart(64, "0");
  return `0x095ea7b3${spenderWord}${amtWord}`;
}

export function hardenSpendPolicy(input, options = {}) {
  const preAudit = auditSpendPayload(input, options);
  const { obj } = parseInputObject(input);
  const base = obj && typeof obj === "object" ? obj : {};
  const nowSec = Number.isFinite(options.nowSec) ? options.nowSec : DEFAULT_SAMPLE_NOW;

  const existingPerTx = Number(base.maxPerTxUsd ?? base.policy?.maxPerTxUsd);
  const existingDaily = Number(base.dailyCapUsd ?? base.policy?.dailyCapUsd);
  const maxPerTxUsd = Number.isFinite(existingPerTx) && existingPerTx > 0 && existingPerTx <= 5 ? existingPerTx : 0.25;
  const dailyCapUsd = Number.isFinite(existingDaily) && existingDaily > 0 && existingDaily <= 25 ? existingDaily : 5.0;

  const rawPayTo = Array.isArray(base.allowedPayTo) ? base.allowedPayTo.filter((x) => x && x !== "*") : [];
  const allowedPayTo = rawPayTo.length ? rawPayTo : [PAY_TO_ADDRESS];
  const rawDomains = Array.isArray(base.allowedDomains) ? base.allowedDomains.filter((x) => x && x !== "*") : [];
  const allowedDomains = rawDomains.length ? rawDomains : ["spendguard.psyverse.fun"];

  const hardenedPolicy = {
    schema: "spendguard-policy/v1",
    chainId: 8453,
    network: "eip155:8453",
    asset: BASE_USDC_ADDRESS,
    facilitatorUrl: "https://facilitator.payai.network",
    maxPerTxUsd,
    dailyCapUsd,
    humanApprovalThresholdUsd: 5.0,
    maxTimeoutSeconds: 300,
    maxRetriesPerUrl: 1,
    cooldownMs: 60000,
    allowUnlimitedApprove: false,
    allowedPayTo,
    allowedDomains,
    enforceIdempotency: true,
    auditLog: true,
  };

  const hardenedEip3009Template = {
    from: "0x1111111111111111111111111111111111111111",
    to: allowedPayTo[0],
    value: String(Math.round(maxPerTxUsd * 1_000_000)),
    validAfter: String(nowSec - 60),
    validBefore: String(nowSec + 300),
    nonce: `0x${crypto.createHash("sha256").update(`spendguard-${nowSec}`).digest("hex")}`,
  };

  const hardenedCalldata = buildBoundedApproveCalldata(allowedPayTo[0], dailyCapUsd);

  const postAudit = auditSpendPayload(
    {
      ...hardenedPolicy,
      authorization: hardenedEip3009Template,
      calldata: hardenedCalldata,
      amountUsd: maxPerTxUsd,
    },
    { nowSec }
  );

  return {
    ok: true,
    preAudit,
    postAudit,
    hardenedPolicy,
    hardenedEip3009Template,
    hardenedCalldata,
  };
}

export function getSamplePayload(scenario = "eip3009_unbounded_ttl") {
  const now = DEFAULT_SAMPLE_NOW;
  switch (scenario) {
    case "erc20_max_uint_approve":
      return {
        chainId: 8453,
        asset: BASE_USDC_ADDRESS,
        facilitatorUrl: "https://facilitator.payai.network",
        calldata:
          "0x095ea7b30000000000000000000000004020000000000000000000000000000000000402ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        allowUnlimitedApprove: true,
      };
    case "agent_loop_unbounded_policy":
      return {
        facilitatorUrl: "http://facilitator.internal.test",
        maxRetriesPerUrl: 12,
        allowedPayTo: ["*"],
        privateKey: "0x" + "a".repeat(64),
      };
    case "permit2_infinite_expiry":
      return {
        chainId: 8453,
        asset: BASE_USDC_ADDRESS,
        facilitatorUrl: "https://facilitator.payai.network",
        expiration: now + 3650 * 86400,
        calldata:
          "0xa22cb46500000000000000000000000040200000000000000000000000000000000004020000000000000000000000000000000000000000000000000000000000000001",
      };
    case "spendguard_hardened_baseline":
      return {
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
        amountUsd: 0.002,
        authorization: {
          from: "0x1111111111111111111111111111111111111111",
          to: PAY_TO_ADDRESS,
          value: "2000",
          validAfter: String(now - 60),
          validBefore: String(now + 300),
          nonce: "0x8f4e2a91c0d73e6b4f1a8d2c5e9b0a3471d8c6e2f4a9b1c3d5e7f90123456789",
        },
        calldata: buildBoundedApproveCalldata(PAY_TO_ADDRESS, 5.0),
      };
    case "eip3009_unbounded_ttl":
    default:
      return {
        facilitatorUrl: "http://facilitator.untrusted.example/verify",
        amountUsd: 12.5,
        authorization: {
          from: "0x1111111111111111111111111111111111111111",
          to: "0x9999999999999999999999999999999999999999",
          value: "12500000",
          validAfter: String(now - 60),
          validBefore: String(now + 30 * 86400),
          nonce: "0x0000000000000000000000000000000000000000000000000000000000000001",
        },
      };
  }
}

export function getSampleSpendAudit(scenario = "eip3009_unbounded_ttl") {
  const payload = getSamplePayload(scenario);
  return {
    scenario,
    ...auditSpendPayload(payload, { nowSec: DEFAULT_SAMPLE_NOW }),
  };
}

export function getSampleHardenPlan(scenario = "eip3009_unbounded_ttl") {
  const payload = getSamplePayload(scenario);
  return {
    scenario,
    ...hardenSpendPolicy(payload, { nowSec: DEFAULT_SAMPLE_NOW }),
  };
}

export function generateSpendFixtures({ scenario = "all" } = {}) {
  const names = [
    "eip3009_unbounded_ttl",
    "erc20_max_uint_approve",
    "agent_loop_unbounded_policy",
    "permit2_infinite_expiry",
    "spendguard_hardened_baseline",
  ];
  const selected = scenario && scenario !== "all" && names.includes(scenario) ? [scenario] : names;
  const fixtures = selected.map((name) => {
    const payload = getSamplePayload(name);
    const audit = auditSpendPayload(payload, { nowSec: DEFAULT_SAMPLE_NOW });
    return {
      scenario: name,
      expectedVerdict: audit.verdict,
      riskScore: audit.riskScore,
      ruleIds: audit.findings.map((f) => f.ruleId),
      payload,
    };
  });
  return {
    ok: true,
    scenario: scenario || "all",
    fixturesCount: fixtures.length,
    fixtures,
  };
}

export function toRawGithubUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.hostname === "github.com") {
    const m = u.pathname.match(/^\/([^/]+)\/([^/]+)\/blob\/([^/]+)\/(.+)$/);
    if (m) return `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}/${m[4]}`;
  }
  return rawUrl;
}

export async function auditLiveSpendUrl(rawUrl) {
  const normalized = toRawGithubUrl(String(rawUrl || "").trim());
  const safeUrl = await assertSafePublicHttpsUrl(normalized);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(safeUrl.toString(), {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: { "User-Agent": "SpendGuard-x402/1.0" },
    });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`HTTP redirect (${res.status}) blocked for SSRF safety`);
    }
    if (!res.ok) {
      throw new Error(`Remote policy fetch failed with HTTP ${res.status}`);
    }
    const text = (await res.text()).slice(0, 262144);
    return {
      sourceUrl: safeUrl.toString(),
      ...auditSpendPayload(text),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditPublicGithubRepo(repoSlug) {
  const clean = String(repoSlug || "").trim();
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(clean)) {
    throw new Error("Invalid GitHub owner/repo slug");
  }
  const candidates = [
    "spend-policy.json",
    "wallet-policy.json",
    "x402.json",
    "package.json",
  ];
  for (const branch of ["main", "master"]) {
    for (const file of candidates) {
      const url = `https://raw.githubusercontent.com/${clean}/${branch}/${file}`;
      try {
        const res = await fetch(url, { headers: { "User-Agent": "SpendGuard-x402/1.0" } });
        if (res.ok) {
          const text = (await res.text()).slice(0, 262144);
          return {
            repo: clean,
            branch,
            file,
            sourceUrl: url,
            ...auditSpendPayload(text),
          };
        }
      } catch {
        // try next candidate
      }
    }
  }
  return {
    repo: clean,
    note: "No spend-policy.json or x402.json found in root; showing baseline missing-policy audit.",
    ...auditSpendPayload({}),
  };
}
