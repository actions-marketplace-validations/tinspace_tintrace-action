export const TIN_SUITE_PRODUCTS = ["tinplate", "tinlab", "tintrace"] as const;
export type TinSuiteProduct = (typeof TIN_SUITE_PRODUCTS)[number];

export const TIN_SUITE_KEY_PREFIXES = ["ts_live_", "ts_test_", "tp_live_", "tl_live_"] as const;
export const ALLOWED_SANDBOX_NETWORKS = ["tinlab:mock", "eip155:84532"] as const;

/**
 * Reference Tin Suite credit weights and Base Sepolia (`eip155:84532`) sandbox x402 v2
 * atomic USDC amounts (1 USDC = 1,000,000 atomic units).
 * Note: live hosted TinTrace endpoints remain free within rate caps until paid x402 tiers launch.
 */
export const TIN_SUITE_CREDIT_COSTS = {
  "tinplate.guardrail": { credits: 1, x402AtomicUsdc: "500" },
  /** Planned TinLab scan sandbox reference rate (10 credits / 5000 atomic USDC on Base Sepolia; TinLab live scanning is priced per-suite). */
  "tinlab.scan": { credits: 10, x402AtomicUsdc: "5000" },
  "tintrace.verify": { credits: 1, x402AtomicUsdc: "500" },
  "tintrace.diff": { credits: 3, x402AtomicUsdc: "1500" },
  "tintrace.replay_plan": { credits: 5, x402AtomicUsdc: "2500" },
  "tintrace.evidence_verify": { credits: 2, x402AtomicUsdc: "1000" },
} as const;

export type SuiteOperation = keyof typeof TIN_SUITE_CREDIT_COSTS;

export type KeyMode = "live" | "test" | "legacy_tinplate" | "legacy_tinlab";

export interface ParsedSuiteKey {
  valid: boolean;
  prefix?: string;
  mode?: KeyMode;
}

export interface SuiteAuthDecision {
  authorized: boolean;
  authMode: "suite_key" | "x402_sandbox" | "none";
  creditCost: number;
  x402AtomicAmount: string;
  reason?: string;
}

export type X402PaymentVerifyResult = boolean | { valid: boolean; reason?: string };

export interface SuiteAuthOptions {
  allowLegacyTestKeys?: boolean;
  legacyTestKeys?: readonly string[];
  validApiKeys?: readonly string[];
  verifyApiKey?: (key: string, parsed: ParsedSuiteKey) => boolean | Promise<boolean>;
  allowMockX402?: boolean;
  verifyX402Payment?: (
    decoded: Record<string, unknown>,
    rawHeader: string,
    operation: SuiteOperation,
  ) => X402PaymentVerifyResult | Promise<X402PaymentVerifyResult>;
}

export function constantTimeEquals(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i += 1) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function matchesAnyKeyConstantTime(candidate: string, keys: readonly string[]): boolean {
  let matched = 0;
  for (const key of keys) {
    if (constantTimeEquals(candidate, key)) {
      matched = 1;
    }
  }
  return matched === 1;
}

function extractCandidateApiKey(headers: Headers): string | undefined {
  const direct = headers.get("x-tinsuite-key")?.trim();
  const authHeader = headers.get("authorization")?.trim();
  const bearer =
    authHeader && authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : undefined;
  return direct || bearer;
}

export function parseTinSuiteKey(headers: Headers): ParsedSuiteKey {
  const candidate = extractCandidateApiKey(headers);
  if (!candidate || candidate.length < 16) {
    return { valid: false };
  }

  if (candidate.startsWith("ts_live_")) {
    return { valid: true, prefix: "ts_live_", mode: "live" };
  }
  if (candidate.startsWith("ts_test_")) {
    return { valid: true, prefix: "ts_test_", mode: "test" };
  }
  if (candidate.startsWith("tp_live_")) {
    return { valid: true, prefix: "tp_live_", mode: "legacy_tinplate" };
  }
  if (candidate.startsWith("tl_live_")) {
    return { valid: true, prefix: "tl_live_", mode: "legacy_tinlab" };
  }
  return { valid: false };
}

function unauthorizedDecision(
  pricing: (typeof TIN_SUITE_CREDIT_COSTS)[SuiteOperation],
  reason: string,
): SuiteAuthDecision {
  return {
    authorized: false,
    authMode: "none",
    creditCost: pricing.credits,
    x402AtomicAmount: pricing.x402AtomicUsdc,
    reason,
  };
}

function suiteKeyDecision(
  pricing: (typeof TIN_SUITE_CREDIT_COSTS)[SuiteOperation],
): SuiteAuthDecision {
  return {
    authorized: true,
    authMode: "suite_key",
    creditCost: pricing.credits,
    x402AtomicAmount: pricing.x402AtomicUsdc,
  };
}

const MAX_PAYMENT_HEADER_BYTES = 16_384;

function decodeBase64OrBase64Url(encoded: string): string {
  const normalized = encoded.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized) || normalized.length % 4 === 1) {
    throw new Error("Invalid base64 encoding");
  }
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return atob(padded);
}

function parsePaymentHeader(
  paySig: string,
  pricing: (typeof TIN_SUITE_CREDIT_COSTS)[SuiteOperation],
): { ok: true; decoded: Record<string, unknown> } | { ok: false; decision: SuiteAuthDecision } {
  if (paySig.length > MAX_PAYMENT_HEADER_BYTES) {
    return {
      ok: false,
      decision: unauthorizedDecision(pricing, "Payment-Signature header exceeds maximum length"),
    };
  }
  try {
    const raw = JSON.parse(decodeBase64OrBase64Url(paySig)) as unknown;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return { ok: false, decision: unauthorizedDecision(pricing, "Malformed Payment-Signature header") };
    }
    const decoded = raw as Record<string, unknown>;
    if (decoded.x402Version !== 2) {
      return {
        ok: false,
        decision: unauthorizedDecision(pricing, "Unsupported x402Version in Payment-Signature header"),
      };
    }

    if (
      decoded.accepted !== undefined &&
      (!decoded.accepted || typeof decoded.accepted !== "object" || Array.isArray(decoded.accepted))
    ) {
      return { ok: false, decision: unauthorizedDecision(pricing, "Malformed Payment-Signature header") };
    }
    if (
      decoded.payload !== undefined &&
      (!decoded.payload || typeof decoded.payload !== "object" || Array.isArray(decoded.payload))
    ) {
      return { ok: false, decision: unauthorizedDecision(pricing, "Malformed Payment-Signature header") };
    }

    const accepted = (decoded.accepted as Record<string, unknown> | undefined) ?? undefined;
    const payload = (decoded.payload as Record<string, unknown> | undefined) ?? undefined;
    const authObj =
      payload?.authorization &&
      typeof payload.authorization === "object" &&
      !Array.isArray(payload.authorization)
        ? (payload.authorization as Record<string, unknown>)
        : undefined;

    const candidates: Array<string> = [];
    for (const rawNet of [
      decoded.network,
      accepted?.network,
      payload?.network,
      authObj?.network,
    ]) {
      if (rawNet !== undefined) {
        if (typeof rawNet !== "string" || rawNet.trim().length === 0) {
          return { ok: false, decision: unauthorizedDecision(pricing, "Malformed Payment-Signature network") };
        }
        candidates.push(rawNet.trim());
      }
    }

    for (const rawChainId of [
      decoded.chainId,
      decoded.chain_id,
      accepted?.chainId,
      accepted?.chain_id,
      payload?.chainId,
      payload?.chain_id,
      authObj?.chainId,
      authObj?.chain_id,
    ]) {
      if (rawChainId !== undefined) {
        if (typeof rawChainId === "number") {
          if (rawChainId !== 84532) {
            return {
              ok: false,
              decision: unauthorizedDecision(
                pricing,
                `Refused x402 payment on non-sandbox chainId '${String(rawChainId)}'`,
              ),
            };
          }
          candidates.push("eip155:84532");
        } else if (typeof rawChainId === "string" && rawChainId.trim().length > 0) {
          const cleanChain = rawChainId.trim();
          candidates.push(cleanChain === "84532" ? "eip155:84532" : cleanChain);
        } else {
          return { ok: false, decision: unauthorizedDecision(pricing, "Malformed Payment-Signature chainId") };
        }
      }
    }

    if (candidates.length > 1 && new Set(candidates).size > 1) {
      return {
        ok: false,
        decision: unauthorizedDecision(pricing, "Conflicting network fields in Payment-Signature header"),
      };
    }

    const network = candidates[0] ?? "";
    if (ALLOWED_SANDBOX_NETWORKS.includes(network as (typeof ALLOWED_SANDBOX_NETWORKS)[number])) {
      return { ok: true, decoded };
    }
    return {
      ok: false,
      decision: unauthorizedDecision(pricing, `Refused x402 payment on non-sandbox network '${network}'`),
    };
  } catch {
    return { ok: false, decision: unauthorizedDecision(pricing, "Malformed Payment-Signature header") };
  }
}

function interpretX402VerifyResult(
  result: X402PaymentVerifyResult,
  pricing: (typeof TIN_SUITE_CREDIT_COSTS)[SuiteOperation],
): SuiteAuthDecision {
  const valid = typeof result === "boolean" ? result : result.valid === true;
  if (valid) {
    return {
      authorized: true,
      authMode: "x402_sandbox",
      creditCost: 0,
      x402AtomicAmount: pricing.x402AtomicUsdc,
    };
  }
  const reason =
    typeof result === "object" && result.reason
      ? result.reason
      : "x402 payment verification failed";
  return unauthorizedDecision(pricing, reason);
}

/** Synchronously evaluates unified Tin Suite API key or x402 v2 authorization. */
export function evaluateSuiteAuth(
  headers: Headers,
  operation: SuiteOperation,
  options?: SuiteAuthOptions,
): SuiteAuthDecision {
  const pricing = TIN_SUITE_CREDIT_COSTS[operation];
  const candidate = extractCandidateApiKey(headers);
  const parsedKey = parseTinSuiteKey(headers);

  if (parsedKey.valid && candidate) {
    if (options?.validApiKeys && options.validApiKeys.length > 0) {
      if (matchesAnyKeyConstantTime(candidate, options.validApiKeys)) {
        return suiteKeyDecision(pricing);
      }
    }
    if (options?.verifyApiKey) {
      const verified = options.verifyApiKey(candidate, parsedKey);
      if (typeof verified === "boolean") {
        if (verified) return suiteKeyDecision(pricing);
        return unauthorizedDecision(pricing, "Invalid Tin Suite API key");
      }
      return unauthorizedDecision(pricing, "Async API key verifier requires evaluateSuiteAuthAsync");
    }
    return unauthorizedDecision(pricing, "Invalid or unverified Tin Suite API key");
  }

  const allowLegacy = options?.allowLegacyTestKeys ?? false;
  const legacyDirect = headers.get("x-tinsuite-key")?.trim();
  if (allowLegacy && legacyDirect && legacyDirect.startsWith("test-") && legacyDirect.length >= 12) {
    if (!options?.legacyTestKeys || matchesAnyKeyConstantTime(legacyDirect, options.legacyTestKeys)) {
      return suiteKeyDecision(pricing);
    }
    return unauthorizedDecision(pricing, "Invalid legacy test key");
  }

  const paySig = headers.get("payment-signature")?.trim();
  if (paySig) {
    const parsedPay = parsePaymentHeader(paySig, pricing);
    if (!parsedPay.ok) return parsedPay.decision;
    if (options?.verifyX402Payment) {
      const verified = options.verifyX402Payment(parsedPay.decoded, paySig, operation);
      if (typeof verified === "object" && verified !== null && "then" in verified) {
        return unauthorizedDecision(pricing, "Async x402 verifier requires evaluateSuiteAuthAsync");
      }
      return interpretX402VerifyResult(verified, pricing);
    }
    if (options?.allowMockX402 === true) {
      return {
        authorized: true,
        authMode: "x402_sandbox",
        creditCost: 0,
        x402AtomicAmount: pricing.x402AtomicUsdc,
      };
    }
    return unauthorizedDecision(pricing, "Unsigned x402 payment payload rejected: verifier required");
  }

  return unauthorizedDecision(pricing, "Missing unified X-TinSuite-Key or x402 Payment-Signature");
}

/** Asynchronously evaluates unified Tin Suite API key or x402 v2 authorization. */
export async function evaluateSuiteAuthAsync(
  headers: Headers,
  operation: SuiteOperation,
  options?: SuiteAuthOptions,
): Promise<SuiteAuthDecision> {
  const pricing = TIN_SUITE_CREDIT_COSTS[operation];
  const candidate = extractCandidateApiKey(headers);
  const parsedKey = parseTinSuiteKey(headers);

  if (parsedKey.valid && candidate) {
    if (options?.validApiKeys && options.validApiKeys.length > 0) {
      if (matchesAnyKeyConstantTime(candidate, options.validApiKeys)) {
        return suiteKeyDecision(pricing);
      }
    }
    if (options?.verifyApiKey) {
      const verified = await options.verifyApiKey(candidate, parsedKey);
      if (verified) return suiteKeyDecision(pricing);
    }
    return unauthorizedDecision(pricing, "Invalid or unverified Tin Suite API key");
  }

  const allowLegacy = options?.allowLegacyTestKeys ?? false;
  const legacyDirect = headers.get("x-tinsuite-key")?.trim();
  if (allowLegacy && legacyDirect && legacyDirect.startsWith("test-") && legacyDirect.length >= 12) {
    if (!options?.legacyTestKeys || matchesAnyKeyConstantTime(legacyDirect, options.legacyTestKeys)) {
      return suiteKeyDecision(pricing);
    }
    return unauthorizedDecision(pricing, "Invalid legacy test key");
  }

  const paySig = headers.get("payment-signature")?.trim();
  if (paySig) {
    const parsedPay = parsePaymentHeader(paySig, pricing);
    if (!parsedPay.ok) return parsedPay.decision;
    if (options?.verifyX402Payment) {
      const verified = await options.verifyX402Payment(parsedPay.decoded, paySig, operation);
      return interpretX402VerifyResult(verified, pricing);
    }
    if (options?.allowMockX402 === true) {
      return {
        authorized: true,
        authMode: "x402_sandbox",
        creditCost: 0,
        x402AtomicAmount: pricing.x402AtomicUsdc,
      };
    }
    return unauthorizedDecision(pricing, "Unsigned x402 payment payload rejected: verifier required");
  }

  return unauthorizedDecision(pricing, "Missing unified X-TinSuite-Key or x402 Payment-Signature");
}
