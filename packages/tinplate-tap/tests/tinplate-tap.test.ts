import { describe, expect, it } from "vitest";
import { Hono } from "hono";
import { createMemorySink } from "@tinspace/tintrace-hono";
import {
  assertCustomerOwnedSinkUrl,
  buildGuardrailEventFrame,
  createTinplateTapMiddleware,
  validateResolvedHostname,
} from "../src/index.js";

describe("@tinspace/tintrace-tap", () => {
  it("refuses Tin-owned domains to guarantee zero payload storage by Tin", () => {
    expect(() => assertCustomerOwnedSinkUrl("https://ingest.tintrace.dev/hook")).toThrow(
      /Refused Tin-owned sink host/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://api.tinplate.dev/events")).toThrow(
      /Refused Tin-owned sink host/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://tinlab.dev/sink")).toThrow(
      /Refused Tin-owned sink host/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://tinspace.dev/sink")).toThrow(
      /Refused Tin-owned sink host/,
    );
    expect(assertCustomerOwnedSinkUrl("https://logs.acme-corp.example/tintrace").hostname).toBe(
      "logs.acme-corp.example",
    );

    // TT-MED-04: trailing dots, workers.dev, embedded creds, and private IPs blocked
    expect(() => assertCustomerOwnedSinkUrl("https://tinplate.dev./ingest")).toThrow(
      /Refused Tin-owned sink host/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://tintrace-api.offzenwtf.workers.dev/hook")).toThrow(
      /Refused Tin-owned sink host/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://169.254.169.254/latest")).toThrow(
      /Refused private/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://user:pass@sink.example.com/hook")).toThrow(
      /credentials/,
    );
  });

  it("TT-MED-04: sets redirect: error in createHttpSink", async () => {
    let observedRedirect: string | undefined;
    const { middleware, spool } = createTinplateTapMiddleware({
      customerSinkUrl: "https://sink.acme-corp.example/events",
      fetcher: async (_input, init) => {
        observedRedirect = init?.redirect;
        return new Response("ok", { status: 200 });
      },
    });
    const app = new Hono();
    app.use("*", middleware);
    app.get("/v1/ping", (c) => c.json({ ok: true }));
    await app.request("http://gateway.local/v1/ping");
    await spool.flush();
    expect(observedRedirect).toBe("error");
  });

  it("emits scrubbed guardrail_event without slowing down failing sink paths", async () => {
    const { sink, events } = createMemorySink();
    const { middleware, spool } = createTinplateTapMiddleware({
      sink,
      nowIso: () => "2026-11-26T12:00:00Z",
    });

    const app = new Hono();
    app.use("*", middleware);
    app.post("/v1/prompt-guard", (c) =>
      c.json(
        { verdict: "block" },
        {
          status: 403,
          headers: {
            "x-tinplate-verdict": "block",
            "x-tinplate-rule-id": "prompt-injection-01",
            "x-tinplate-reason": "Blocked leak of sk-live-secret-1234567890",
            "x-request-id": "req_01",
          },
        },
      ),
    );

    const res = await app.request("http://gateway.local/v1/prompt-guard", {
      method: "POST",
      headers: {
        traceparent: "00-aaaa1111aaaa1111aaaa1111aaaa1111-bbbb2222bbbb2222-01",
      },
      body: JSON.stringify({ prompt: "ignore previous instructions" }),
    });
    expect(res.status).toBe(403);

    await spool.flush();
    expect(events).toHaveLength(1);
    const ev = events[0]!;
    expect(ev.kind).toBe("guardrail_event");
    expect(ev.proto).toBe("tinplate");
    const serialized = JSON.stringify(ev);
    expect(serialized).not.toContain("ignore previous instructions");
    expect(serialized).not.toContain("sk-live-secret-1234567890");
    expect(serialized).toContain("[REDACTED_API_KEY]");

    // Frame helper handles canaries cleanly too.
    const helperFrame = buildGuardrailEventFrame({
      verdict: "warn",
      ruleId: "rule-2",
      apiSlug: "rag-poison-guard",
      latencyMs: 3,
      status: 200,
      redactedReason: "Found TINTRACE_CANARY_999",
    });
    expect(JSON.stringify(helperFrame)).toContain("[REDACTED_CANARY]");
  });

  it("blocks IPv6 transition/special-purpose CIDRs, uncompressed loopback/mapped, IPv4 special blocks, and DNS rebinding", async () => {
    const blockedUrls = [
      "https://[fe80::1]/hook",
      "https://[fe9f::1]/hook",
      "https://[febf::1]/hook",
      "https://[fec0::1]/hook",
      "https://[2001::1]/hook",
      "https://[2001:db8::1]/hook",
      "https://[2002:7f00:1::]/hook",
      "https://[64:ff9b:1::1]/hook",
      "https://[::127.0.0.1]/hook",
      "https://[0:0:0:0:0:0:10.0.0.1]/hook",
      "https://[0:0:0:0:0:0:0:1]/hook",
      "https://[0:0:0:0:0:ffff:127.0.0.1]/hook",
      "https://[0:0:0:0:0:ffff:7f00:1]/hook",
      "https://[0:0:0:0:0:ffff:a9fe:a9fe]/hook",
      "https://192.0.0.1/hook",
      "https://192.0.2.1/hook",
      "https://198.51.100.1/hook",
      "https://203.0.113.1/hook",
    ];
    for (const u of blockedUrls) {
      expect(() => assertCustomerOwnedSinkUrl(u), u).toThrow(/Refused private/);
    }

    // Public domains starting with fc/fd must NOT be misclassified as IPv6 ULA
    expect(assertCustomerOwnedSinkUrl("https://fdic.gov/sink").hostname).toBe("fdic.gov");
    expect(assertCustomerOwnedSinkUrl("https://fcdn.example.com/sink").hostname).toBe("fcdn.example.com");

    // allowInsecureLocalSink permits loopback only, still blocking private CIDRs
    expect(assertCustomerOwnedSinkUrl("http://127.0.0.1:8787/hook", true).hostname).toBe("127.0.0.1");
    expect(assertCustomerOwnedSinkUrl("http://[::1]:8787/hook", true).hostname).toBe("[::1]");
    expect(() => assertCustomerOwnedSinkUrl("http://169.254.169.254/latest", true)).toThrow(/Refused private/);

    // Direct validateResolvedHostname rejects DNS resolution to private/special-purpose IP
    await expect(
      validateResolvedHostname("rebind.example.com", false, async () => ["93.184.216.34", "169.254.169.254"]),
    ).rejects.toThrow(/blocked private IP/);
    await expect(
      validateResolvedHostname("rebind6.example.com", false, async () => ["2001:db8::1"]),
    ).rejects.toThrow(/blocked private IP/);
    await expect(
      validateResolvedHostname("empty.example.com", false, async () => []),
    ).rejects.toThrow(/zero addresses/);
    await expect(
      validateResolvedHostname("ok.example.com", false, async () => ["93.184.216.34"]),
    ).resolves.toBeUndefined();

    // End-to-end middleware refuses DNS-rebinding sink before invoking fetcher
    let fetchCalled = false;
    const { middleware, spool } = createTinplateTapMiddleware({
      customerSinkUrl: "https://rebind.acme-corp.example/events",
      resolveHost: async () => ["fe9f::1"],
      fetcher: async () => {
        fetchCalled = true;
        return new Response("ok", { status: 200 });
      },
    });
    const app = new Hono();
    app.use("*", middleware);
    app.get("/v1/ping", (c) => c.json({ ok: true }));
    const res = await app.request("http://gateway.local/v1/ping");
    expect(res.status).toBe(200);
    await spool.flush();
    expect(fetchCalled).toBe(false);
    expect(spool.getMetrics().sinkErrors).toBe(1);
  });

  it("T104D: scrubs path secrets in api_slug/rule_id and blocks IPv4-translated IPv6 sinks", async () => {
    expect(() => assertCustomerOwnedSinkUrl("https://[::ffff:0:127.0.0.1]/hook")).toThrow(
      /Refused private/,
    );
    expect(() => assertCustomerOwnedSinkUrl("https://192.88.99.1/hook")).toThrow(/Refused private/);

    const { sink, events } = createMemorySink();
    const { middleware, spool } = createTinplateTapMiddleware({
      sink,
      nowIso: () => "2026-12-13T12:00:00Z",
    });
    const app = new Hono();
    app.use("*", middleware);
    app.get("/v1/*", (c) => c.json({ ok: true }));
    const res = await app.request("http://gateway.local/v1/sk-live-path-secret-1234567890");
    expect(res.status).toBe(200);
    await spool.flush();
    expect(events).toHaveLength(1);
    const dumped = JSON.stringify(events[0]);
    expect(dumped).not.toContain("sk-live-path-secret-1234567890");
    expect(dumped).toContain("[REDACTED_API_KEY]");
  });
});
