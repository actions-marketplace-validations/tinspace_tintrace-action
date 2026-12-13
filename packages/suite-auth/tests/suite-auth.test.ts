import { describe, expect, it } from "vitest";
import {
  TIN_SUITE_CREDIT_COSTS,
  constantTimeEquals,
  evaluateSuiteAuth,
  evaluateSuiteAuthAsync,
  parseTinSuiteKey,
} from "../src/index.js";

describe("@tinspace/suite-auth unified Tin Suite identity & credits", () => {
  it("recognizes unified ts_live_/ts_test_/tp_live_ key format without authorizing unverified keys", () => {
    const h = new Headers({ authorization: "Bearer ts_live_0123456789abcdef" });
    const parsed = parseTinSuiteKey(h);
    expect(parsed).toEqual({ valid: true, prefix: "ts_live_", mode: "live" });
    expect(JSON.stringify(parsed)).not.toContain("0123456789abcdef");

    // Without validApiKeys or verifyApiKey, arbitrary prefix-matching keys MUST fail closed.
    const rejected = evaluateSuiteAuth(h, "tintrace.diff");
    expect(rejected.authorized).toBe(false);
    expect(rejected.authMode).toBe("none");

    const bogus = evaluateSuiteAuth(
      new Headers({ "x-tinsuite-key": "ts_live_0000000000000000" }),
      "tintrace.diff",
      { validApiKeys: ["ts_live_0123456789abcdef"] },
    );
    expect(bogus.authorized).toBe(false);

    const decision = evaluateSuiteAuth(h, "tintrace.diff", {
      validApiKeys: ["ts_live_0123456789abcdef"],
    });
    expect(decision.authorized).toBe(true);
    expect(decision.authMode).toBe("suite_key");
    expect(decision.creditCost).toBe(TIN_SUITE_CREDIT_COSTS["tintrace.diff"].credits);
  });

  it("recognizes legacy tl_live_ TinLab keys with fail-closed verification", () => {
    const validKey = "tl_live_0123456789abcdef";
    const h = new Headers({ "x-tinsuite-key": validKey });
    expect(parseTinSuiteKey(h)).toEqual({
      valid: true,
      prefix: "tl_live_",
      mode: "legacy_tinlab",
    });

    // Unverified tl_live_ key fails closed
    expect(evaluateSuiteAuth(h, "tintrace.verify").authorized).toBe(false);

    // Invalid tl_live_ key rejected when validApiKeys does not match
    expect(
      evaluateSuiteAuth(new Headers({ authorization: "Bearer tl_live_wrong0000000000" }), "tintrace.verify", {
        validApiKeys: [validKey],
      }).authorized,
    ).toBe(false);

    // Valid tl_live_ key authorized
    const ok = evaluateSuiteAuth(h, "tintrace.verify", {
      validApiKeys: [validKey],
    });
    expect(ok.authorized).toBe(true);
    expect(ok.authMode).toBe("suite_key");
    expect(ok.creditCost).toBe(TIN_SUITE_CREDIT_COSTS["tintrace.verify"].credits);
  });

  it("rejects legacy test-* keys unless explicitly opted in", () => {
    const h = new Headers({ "x-tinsuite-key": "test-00000000" });
    const rejected = evaluateSuiteAuth(h, "tintrace.diff");
    expect(rejected.authorized).toBe(false);

    const optedIn = evaluateSuiteAuth(h, "tintrace.diff", {
      allowLegacyTestKeys: true,
      legacyTestKeys: ["test-00000000"],
    });
    expect(optedIn.authorized).toBe(true);
  });

  it("rejects unsigned x402 mock payloads without verifier and blocks mainnets", async () => {
    const okHeaders = new Headers({
      "payment-signature": btoa(JSON.stringify({ x402Version: 2, accepted: { network: "eip155:84532" } })),
    });
    // Without verifyX402Payment or allowMockX402, unsigned mock payloads must be rejected.
    const unsignedRejected = evaluateSuiteAuth(okHeaders, "tintrace.replay_plan");
    expect(unsignedRejected.authorized).toBe(false);
    expect(unsignedRejected.reason).toContain("verifier required");

    const verified = await evaluateSuiteAuthAsync(okHeaders, "tintrace.replay_plan", {
      verifyX402Payment: async (decoded) =>
        (decoded.accepted as Record<string, unknown>)?.network === "eip155:84532",
    });
    expect(verified.authorized).toBe(true);
    expect(verified.authMode).toBe("x402_sandbox");

    const mainnetHeaders = new Headers({
      "payment-signature": btoa(JSON.stringify({ x402Version: 2, accepted: { network: "eip155:8453" } })),
    });
    const blocked = evaluateSuiteAuth(mainnetHeaders, "tintrace.replay_plan", {
      allowMockX402: true,
    });
    expect(blocked.authorized).toBe(false);
    expect(blocked.reason).toContain("non-sandbox");
  });

  it("bounds Payment-Signature length and rejects conflicting network fields", () => {
    const huge = "A".repeat(16_385);
    const tooLong = evaluateSuiteAuth(new Headers({ "payment-signature": huge }), "tintrace.diff", {
      allowMockX402: true,
    });
    expect(tooLong.authorized).toBe(false);
    expect(tooLong.reason).toContain("maximum length");

    const conflictingAcceptedPayload = btoa(
      JSON.stringify({
        x402Version: 2,
        accepted: { network: "eip155:84532" },
        payload: { network: "eip155:8453" },
      }),
    );
    const conflictRes1 = evaluateSuiteAuth(
      new Headers({ "payment-signature": conflictingAcceptedPayload }),
      "tintrace.diff",
      { allowMockX402: true },
    );
    expect(conflictRes1.authorized).toBe(false);
    expect(conflictRes1.reason).toContain("Conflicting network");

    const conflictingTopAccepted = btoa(
      JSON.stringify({
        x402Version: 2,
        network: "tinlab:mock",
        accepted: { network: "eip155:84532" },
      }),
    );
    const conflictRes2 = evaluateSuiteAuth(
      new Headers({ "payment-signature": conflictingTopAccepted }),
      "tintrace.diff",
      { allowMockX402: true },
    );
    expect(conflictRes2.authorized).toBe(false);
    expect(conflictRes2.reason).toContain("Conflicting network");

    const consistent = btoa(
      JSON.stringify({
        x402Version: 2,
        network: "eip155:84532",
        accepted: { network: "eip155:84532" },
        payload: { network: "eip155:84532" },
      }),
    );
    const okRes = evaluateSuiteAuth(
      new Headers({ "payment-signature": consistent }),
      "tintrace.diff",
      { allowMockX402: true },
    );
    expect(okRes.authorized).toBe(true);
  });

  it("provides constant-time string equality", () => {
    expect(constantTimeEquals("abc123", "abc123")).toBe(true);
    expect(constantTimeEquals("abc123", "abc124")).toBe(false);
    expect(constantTimeEquals("abc", "abcd")).toBe(false);
  });

  it("T104D: accepts valid unpadded Base64URL Payment-Signature (FP fix) and blocks nested authorization network/chainId mainnet bypasses (FN fix)", () => {
    // Valid Base64URL (unpadded, containing '-' or '_') must NOT be falsely rejected
    const payloadJson = JSON.stringify({
      x402Version: 2,
      accepted: { network: "eip155:84532" },
      payload: { memo: "subjects?_d=1>>2" },
    });
    const b64Url = btoa(payloadJson).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const okUrl = evaluateSuiteAuth(
      new Headers({ "payment-signature": b64Url }),
      "tintrace.diff",
      { allowMockX402: true },
    );
    expect(okUrl.authorized).toBe(true);

    // Mainnet hidden inside payload.authorization.network must be rejected
    const nestedMainnet = btoa(
      JSON.stringify({
        x402Version: 2,
        accepted: { network: "eip155:84532" },
        payload: { authorization: { network: "eip155:8453" } },
      }),
    );
    const blockedNested = evaluateSuiteAuth(
      new Headers({ "payment-signature": nestedMainnet }),
      "tintrace.diff",
      { allowMockX402: true },
    );
    expect(blockedNested.authorized).toBe(false);

    // Mainnet hidden via numeric chainId: 8453 must be rejected
    const badChainId = btoa(
      JSON.stringify({
        x402Version: 2,
        accepted: { network: "eip155:84532" },
        payload: { authorization: { chainId: 8453 } },
      }),
    );
    const blockedChainId = evaluateSuiteAuth(
      new Headers({ "payment-signature": badChainId }),
      "tintrace.diff",
      { allowMockX402: true },
    );
    expect(blockedChainId.authorized).toBe(false);
  });
});
