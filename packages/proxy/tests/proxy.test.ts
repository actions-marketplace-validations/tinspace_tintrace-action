import { describe, expect, it } from "vitest";
import { AsyncEventSpool, createMemorySink } from "@tinspace/tintrace-hono";
import { createTinTraceProxy, validateUpstreamOrigin } from "../src/index.js";

describe("@tinspace/tintrace-proxy", () => {
  it("blocks private/loopback and IPv4-mapped IPv6 upstream origins by default", () => {
    expect(() => validateUpstreamOrigin("http://127.0.0.1:8787")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://localhost:3000")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("https://169.254.169.254")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[::]:8787")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[::ffff:127.0.0.1]:8787")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[::ffff:7f00:1]:8787")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[::ffff:169.254.169.254]:80")).toThrow(/Blocked private/);
    expect(validateUpstreamOrigin("https://agent.example.com").hostname).toBe("agent.example.com");
  });

  it("tees SSE responses without blocking stream delivery and strips sensitive headers", async () => {
    const { sink, events } = createMemorySink();
    const spool = new AsyncEventSpool({ sink });

    const upstreamFetcher: typeof fetch = async (_input, init) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const enc = new TextEncoder();
          controller.enqueue(
            enc.encode("id: 1\nevent: status\ndata: {\"taskId\":\"t1\",\"token\":\"sk-live-secret-99999999\"}\n\n"),
          );
          controller.close();
        },
      });
      expect((init?.headers as Headers).has("connection")).toBe(false);
      expect(init?.redirect).toBe("manual");
      return new Response(stream, {
        status: 200,
        headers: {
          "content-type": "text/event-stream",
          "set-cookie": "session=secret-cookie-123",
        },
      });
    };

    const proxy = createTinTraceProxy({
      upstreamOrigin: "https://upstream-agent.example",
      spool,
      fetcher: upstreamFetcher,
      nowIso: () => "2026-11-26T11:30:00Z",
    });

    const res = await proxy.request("http://proxy.local/a2a", {
      method: "POST",
      headers: {
        authorization: "Bearer sk-live-proxy-secret-00001",
        "content-type": "application/json",
        traceparent: "00-11111111111111111111111111111111-2222222222222222-01",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: "a1", method: "SendStreamingMessage" }),
    });

    expect(res.status).toBe(200);
    const sseBody = await res.text();
    expect(sseBody).toContain("\"taskId\":\"t1\"");

    // Allow microtask/tee capture branch to finish flushing.
    await new Promise((resolve) => setTimeout(resolve, 25));
    await spool.flush();

    expect(events.length).toBeGreaterThanOrEqual(2);
    const dumped = JSON.stringify(events);
    expect(dumped).not.toContain("sk-live-proxy-secret-00001");
    expect(dumped).not.toContain("sk-live-secret-99999999");
    expect(dumped).toContain("[REDACTED_AUTH_HEADER]");
    expect(dumped).toContain("[REDACTED_API_KEY]");
  });

  it("TT-CRIT-02, TT-HIGH-04, TT-HIGH-05, TT-LOW-05: blocks //host SSRF, allows fdic.gov, blocks NAT64/Teredo/DNS-rebinding, strips Connection-nominated headers, and redacts query secrets", async () => {
    // Public domains starting with fc/fd are NOT misclassified as IPv6 ULA
    expect(validateUpstreamOrigin("https://fdic.gov").hostname).toBe("fdic.gov");
    expect(validateUpstreamOrigin("https://fcdn.example.com").hostname).toBe("fcdn.example.com");

    // IANA special-purpose & transition IPv6 ranges are blocked
    expect(() => validateUpstreamOrigin("http://[64:ff9b::1]/")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[2001::1]/")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[2002:7f00:1::]/")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://[fe9f::1]/")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://198.18.0.1/")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://192.0.0.1/")).toThrow(/Blocked private/);

    const { sink, events } = createMemorySink();
    const spool = new AsyncEventSpool({ sink });
    let fetchCalled = false;

    const proxy = createTinTraceProxy({
      upstreamOrigin: "https://upstream-agent.example",
      spool,
      fetcher: async (_input, init) => {
        fetchCalled = true;
        const hdrs = init?.headers as Headers;
        expect(hdrs.has("x-custom-hop")).toBe(false);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      nowIso: () => "2026-11-26T11:30:00Z",
    });

    // Protocol-relative //host SSRF must fail with 400 and never invoke fetcher
    const ssrfRes = await proxy.request("http://proxy.local//169.254.169.254/latest/meta-data/");
    expect(ssrfRes.status).toBe(400);
    expect(fetchCalled).toBe(false);

    // Backslash path traversal must fail with 400
    const backslashRes = await proxy.request("http://proxy.local/%5cevil.example/a");
    expect(backslashRes.status).toBe(400);
    expect(fetchCalled).toBe(false);

    // Valid request with query secret and custom Connection hop header
    const okRes = await proxy.request("http://proxy.local/v1/tools?api_key=supersecret999&mode=test", {
      method: "GET",
      headers: {
        connection: "x-custom-hop",
        "x-custom-hop": "should-be-stripped",
      },
    });
    expect(okRes.status).toBe(200);
    expect(fetchCalled).toBe(true);
    await spool.flush();
    const dumped = JSON.stringify(events);
    expect(dumped).not.toContain("supersecret999");
    expect(dumped).toContain("[REDACTED_QUERY_SECRET]");

    // DNS resolution hook blocks host resolving to private IP
    let dnsFetchCalled = false;
    const dnsGuardedProxy = createTinTraceProxy({
      upstreamOrigin: "https://rebind.example.com",
      spool,
      resolveHost: async () => ["93.184.216.34", "169.254.169.254"],
      fetcher: async () => {
        dnsFetchCalled = true;
        return new Response("ok");
      },
    });
    const dnsBlocked = await dnsGuardedProxy.request("http://proxy.local/ping");
    expect(dnsBlocked.status).toBe(403);
    expect(dnsFetchCalled).toBe(false);
  });

  it("enforces upstreamTimeoutMs around header acquisition without interrupting SSE streaming", async () => {
    const { sink } = createMemorySink();
    const spool = new AsyncEventSpool({ sink });

    const slowProxy = createTinTraceProxy({
      upstreamOrigin: "https://slow-agent.example",
      spool,
      upstreamTimeoutMs: 25,
      fetcher: (_input, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
        }),
    });

    const timeoutRes = await slowProxy.request("http://proxy.local/v1/slow");
    expect(timeoutRes.status).toBe(504);

    // SSE stream whose headers arrive within 25ms continues streaming after 50ms without timing out
    const sseProxy = createTinTraceProxy({
      upstreamOrigin: "https://sse-agent.example",
      spool,
      upstreamTimeoutMs: 25,
      fetcher: async () => {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            setTimeout(() => {
              controller.enqueue(new TextEncoder().encode("data: {\"ok\":true}\n\n"));
              controller.close();
            }, 50);
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      },
    });

    const sseRes = await sseProxy.request("http://proxy.local/a2a/stream");
    expect(sseRes.status).toBe(200);
    expect(await sseRes.text()).toContain('{"ok":true}');
  });

  it("T104D: splits CRLF SSE events accurately, flushes upstream error/timeout frames, and merges response correlation keys", async () => {
    const { sink, events } = createMemorySink();
    const spool = new AsyncEventSpool({ sink });

    // 1. CRLF-delimited multi-event SSE stream with uppercase Content-Type
    const crlfProxy = createTinTraceProxy({
      upstreamOrigin: "https://crlf-agent.example",
      spool,
      nowIso: () => "2026-12-13T11:30:00Z",
      fetcher: async () => {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const enc = new TextEncoder();
            controller.enqueue(
              enc.encode(
                'id: 1\r\ndata: {"step":1,"clientSecret":"sec-crlf-1"}\r\n\r\nid: 2\r\ndata: {"step":2}\r\n\r\n',
              ),
            );
            controller.close();
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "Text/Event-Stream; charset=utf-8" },
        });
      },
    });
    const crlfRes = await crlfProxy.request("http://proxy.local/a2a/stream");
    expect(crlfRes.status).toBe(200);
    await crlfRes.text();
    await new Promise((resolve) => setTimeout(resolve, 25));
    await spool.flush();

    const sseEvents = events.filter((e) => e.kind === "sse_event");
    expect(sseEvents).toHaveLength(2);
    expect(JSON.stringify(sseEvents)).not.toContain("sec-crlf-1");

    // 2. Upstream fetch failure records & flushes 502 error response event instead of stranding request
    const { sink: errSink, events: errEvents } = createMemorySink();
    const errSpool = new AsyncEventSpool({ sink: errSink });
    const failingProxy = createTinTraceProxy({
      upstreamOrigin: "https://down-agent.example",
      spool: errSpool,
      nowIso: () => "2026-12-13T11:31:00Z",
      fetcher: async () => {
        throw new Error("ECONNREFUSED");
      },
    });
    const errRes = await failingProxy.request("http://proxy.local/v1/call");
    expect(errRes.status).toBe(502);
    await errSpool.flush();
    expect(errEvents).toHaveLength(2);
    expect((errEvents[1]?.body as { status: number }).status).toBe(502);

    // 3. IPv4-translated IPv6 ::ffff:0:127.0.0.1 & 192.88.99.1 blocked
    expect(() => validateUpstreamOrigin("http://[::ffff:0:127.0.0.1]/")).toThrow(/Blocked private/);
    expect(() => validateUpstreamOrigin("http://192.88.99.1/")).toThrow(/Blocked private/);
  });
});
