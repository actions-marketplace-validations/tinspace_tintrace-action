import { describe, expect, it } from "vitest";
import { Hono } from "hono";
import {
  AsyncEventSpool,
  createMemorySink,
  createTinTraceMiddleware,
  redactJsonValue,
  redactText,
} from "../src/index.js";

describe("@tinspace/tintrace-hono", () => {
  it("redacts headers, tokens, canaries, and URL secrets before spooling", async () => {
    const { sink, events } = createMemorySink();
    const spool = new AsyncEventSpool({ sink });

    const app = new Hono();
    app.use("*", createTinTraceMiddleware({ spool, nowIso: () => "2026-11-26T11:00:00Z" }));
    app.post("/mcp", (c) =>
      c.json({
        jsonrpc: "2.0",
        id: "1",
        result: { status: "ok", secret: "sk-live-secret-1234567890abcdef" },
      }),
    );

    const res = await app.request("http://agent.local/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer sk-live-auth-1234567890abcdef",
        "mcp-protocol-version": "2026-07-28",
        traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "1",
        method: "tools/call",
        params: { note: "TINTRACE_CANARY_sdk_01" },
      }),
    });

    expect(res.status).toBe(200);
    // Downstream caller still receives original uncorrupted response body.
    const resJson = (await res.json()) as { result: { secret: string } };
    expect(resJson.result.secret).toBe("sk-live-secret-1234567890abcdef");

    await spool.flush();
    expect(events).toHaveLength(2);
    expect(events[0]?.proto).toBe("mcp");

    const dumped = JSON.stringify(events);
    expect(dumped).not.toContain("sk-live-auth-1234567890abcdef");
    expect(dumped).not.toContain("sk-live-secret-1234567890abcdef");
    expect(dumped).not.toContain("TINTRACE_CANARY_sdk_01");
    expect(dumped).toContain("[REDACTED_AUTH_HEADER]");
    expect(dumped).toContain("[REDACTED_CANARY]");
  });

  it("never slows or breaks hot path when sink hangs or throws", async () => {
    const hangingSpool = new AsyncEventSpool({
      sink: {
        send: () => new Promise(() => {}),
      },
      maxQueueSize: 2,
    });

    const app = new Hono();
    app.use("*", createTinTraceMiddleware({ spool: hangingSpool }));
    app.get("/ping", (c) => c.text("pong"));

    const start = Date.now();
    const res = await app.request("http://agent.local/ping");
    const elapsed = Date.now() - start;

    expect(res.status).toBe(200);
    expect(await res.text()).toBe("pong");
    expect(elapsed).toBeLessThan(200);
    expect(hangingSpool.getMetrics().enqueued).toBe(2);

    // The 2 middleware events are currently in-flight inside the hanging sink batch;
    // filling the bounded queue (maxQueueSize = 2) succeeds twice, then overflows cleanly.
    const mkEvent = (id: string) => ({
      schemaVersion: "tintrace.event/v0" as const,
      ts: "2026-11-26T11:00:00Z",
      kind: "annotation" as const,
      proto: "system" as const,
      direction: "internal" as const,
      corr: {},
      body: { msg: id },
    });
    expect(hangingSpool.enqueue(mkEvent("q1"))).toBe(true);
    expect(hangingSpool.enqueue(mkEvent("q2"))).toBe(true);
    expect(hangingSpool.enqueue(mkEvent("overflow"))).toBe(false);
    expect(hangingSpool.getMetrics().droppedQueueFull).toBe(1);
  });

  it("preserves idempotency on text and JSON secret scrubbing", () => {
    const raw = {
      url: "https://user:pass@example.com/hook?token=tok_secret",
      pem: "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----",
    };
    const once = redactJsonValue(raw);
    const twice = redactJsonValue(once);
    expect(twice).toEqual(once);
    expect(redactText("Bearer ghp_1234567890abcdefghij")).not.toContain("ghp_1234567890abcdefghij");
  });

  it("TT-HIGH-01, TT-HIGH-02, TT-HIGH-07, TT-LOW-01: blocks [REDACTED prefix spoofing, redacts TinSuite/A2A keys & inline snippets, and sizes events without Node Buffer", async () => {
    const spoofed = redactJsonValue({
      authorization: "[REDACTED] Bearer sk-live-secret-1234567890abcdef",
      note: "[REDACTED] sk-live-secret-1234567890abcdef",
      suite: "ts_live_abcdef1234567890",
      tinlabInline: "tl_live_abcdef12345678 and tl_test_abcdef12345678",
      private_key_pem: "raw-pem-material",
      headers: {
        "x-tinsuite-key": "ts_test_secret_987654",
        "x-a2a-notification-token": "a2a-webhook-token-999",
      },
    }) as Record<string, unknown>;
    const dumped = JSON.stringify(spoofed);
    expect(dumped).not.toContain("sk-live-secret-1234567890abcdef");
    expect(dumped).not.toContain("ts_live_abcdef1234567890");
    expect(dumped).not.toContain("tl_live_abcdef12345678");
    expect(dumped).not.toContain("tl_test_abcdef12345678");
    expect(dumped).not.toContain("ts_test_secret_987654");
    expect(dumped).not.toContain("a2a-webhook-token-999");
    expect(dumped).not.toContain("raw-pem-material");
    expect(spoofed.private_key_pem).toBe("[REDACTED_PEM_KEY]");

    // Inline HTTP header & JSON password snippet rules in redactText
    const inlineRedacted = redactText(
      'Authorization: Bearer my-secret-tok\nCookie: sid=abc\n{"password":"hunter2","k":"ts_live_9988776655"}',
    );
    expect(inlineRedacted).toContain("Authorization: [REDACTED_AUTH_HEADER]");
    expect(inlineRedacted).toContain("Cookie: [REDACTED_AUTH_HEADER]");
    expect(inlineRedacted).not.toContain("hunter2");
    expect(inlineRedacted).not.toContain("ts_live_9988776655");

    // Buffer-free runtime check: AsyncEventSpool works with globalThis.Buffer removed,
    // and middleware stream-reads & truncates bodies cleanly at maxBodyBytes.
    const { sink, events } = createMemorySink();
    const spool = new AsyncEventSpool({ sink, maxEventBytes: 4096 });
    const savedBuffer = (globalThis as { Buffer?: unknown }).Buffer;
    (globalThis as { Buffer?: unknown }).Buffer = undefined;
    try {
      expect(
        spool.enqueue({
          schemaVersion: "tintrace.event/v0",
          ts: "2026-11-26T11:00:00Z",
          kind: "annotation",
          proto: "system",
          direction: "internal",
          corr: {},
          body: { msg: "no-node-buffer-needed" },
        }),
      ).toBe(true);
    } finally {
      (globalThis as { Buffer?: unknown }).Buffer = savedBuffer;
    }

    const app = new Hono();
    app.use("*", createTinTraceMiddleware({ spool, maxBodyBytes: 512 }));
    app.post("/echo", async (c) => c.json({ ok: true, echo: "x".repeat(1024) }));

    const res = await app.request("http://worker.local/echo", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ data: "y".repeat(1024) }),
    });
    expect(res.status).toBe(200);
    await spool.flush();
    expect(events).toHaveLength(3);
    expect(String((events[1]!.body as { payload: unknown }).payload)).toContain("...[TRUNCATED]");
  });

  it("T104D benign FP & adversarial FN corpus: preserves prose/UUIDs/non-JWK d, redacts camelCase/JWK/DB URLs/canary-bypasses, merges response corr, and records thrown handler errors", async () => {
    // Benign FP checks: prose, UUIDs, SHA-256, Ed25519 pubkey, non-JWK "d" must stay intact
    const benign = {
      proseBasic: "Basic authentication and basic usage of the API plan.",
      proseBearer: "The bearer of bad news asked about bearer token authentication.",
      uuid: "550e8400-e29b-41d4-a716-446655440000",
      sha256: "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      pubKey: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      svg: { x: 1, y: 2, d: "M0 0 L10 10 Z" },
    };
    expect(redactJsonValue(benign)).toEqual(benign);
    expect(redactText("Bearer\nnextline")).toBe("Bearer\nnextline");

    // Adversarial FN checks: camelCase keys, JWK private params, DB URL creds, canary prefix bypass, provider tokens
    const adv = redactJsonValue({
      clientSecret: "raw-cs-1",
      accessToken: "raw-at-2",
      webhookSecret: "raw-wh-3",
      paymentSignature: "raw-ps-4",
      jwk: { kty: "RSA", n: "pub-n", d: "priv-d-5", p: "priv-p-6", q: "priv-q-7" },
      jwkOct: { kty: "oct", k: "sym-k-8" },
      dbUrl: "postgres://admin:dbpass-9@db.local/app wss://u:wspass-10@ws.example/feed",
      canaryBypass: '{"password":"TINLAB_CANARY_1 raw-pass-11"} ?api-key=kebab-12&accessToken=camel-13&password=TINLAB_CANARY_2:leaked-14',
      basicAndProviders: "Basic dXNlcjpwYXNz xoxb-1234567890-abcdef1234 whsec_abcdef1234567890 tt_live_1234567890abcdef",
    }) as Record<string, unknown>;
    const dumped = JSON.stringify(adv);
    for (const secret of [
      "raw-cs-1",
      "raw-at-2",
      "raw-wh-3",
      "raw-ps-4",
      "priv-d-5",
      "priv-p-6",
      "priv-q-7",
      "sym-k-8",
      "dbpass-9",
      "wspass-10",
      "raw-pass-11",
      "kebab-12",
      "camel-13",
      "leaked-14",
      "dXNlcjpwYXNz",
      "xoxb-1234567890-abcdef1234",
      "whsec_abcdef1234567890",
      "tt_live_1234567890abcdef",
    ]) {
      expect(dumped, `leaked ${secret}`).not.toContain(secret);
    }
    expect((adv.jwk as Record<string, unknown>).n).toBe("pub-n");
    expect(redactJsonValue(adv)).toEqual(adv);

    // Middleware merges response correlation keys (Mcp-Session-Id, result.requestState) and captures errors
    const { sink, events } = createMemorySink();
    const spool = new AsyncEventSpool({ sink });
    const app = new Hono();
    app.use("*", createTinTraceMiddleware({ spool, nowIso: () => "2026-12-13T11:00:00Z" }));
    app.post("/rpc", (c) =>
      c.json(
        { jsonrpc: "2.0", id: "7", result: { requestState: "mrtr_state_77", ok: true } },
        200,
        { "mcp-session-id": "sess_resp_77" },
      ),
    );
    app.get("/boom", () => {
      throw new Error("boom with sk-live-secret-1234567890abcdef");
    });

    const rpcRes = await app.request("http://agent.local/rpc", {
      method: "POST",
      headers: { "content-type": "Application/JSON" },
      body: JSON.stringify({ jsonrpc: "2.0", id: "7", method: "tools/list" }),
    });
    expect(rpcRes.status).toBe(200);

    const boomRes = await app.request("http://agent.local/boom");
    expect(boomRes.status).toBe(500);
    await spool.flush();

    expect(events[0]?.proto).toBe("mcp");
    expect(events[1]?.corr.mcp_session_id).toBe("sess_resp_77");
    expect(events[1]?.corr.mrtr_request_state).toBe("mrtr_state_77");
    expect(events.length).toBe(4);
    expect((events[3]?.body as { status: number }).status).toBe(500);
    expect(JSON.stringify(events)).not.toContain("sk-live-secret-1234567890abcdef");
  });
});
