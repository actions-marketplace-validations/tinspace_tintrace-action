import type { Context, MiddlewareHandler } from "hono";
import { redactHeaders, redactJsonValue, redactText } from "./redact.js";
import {
  AsyncEventSpool,
  type TinTraceCorrelationKeys,
  type TinTraceEvent,
  type TinTraceProtocol,
} from "./spool.js";

export interface TinTraceMiddlewareOptions {
  spool: AsyncEventSpool;
  maxBodyBytes?: number;
  nowIso?: () => string;
}

const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const TEXT_ENCODER = new TextEncoder();

export function detectProtocol(headers: Headers, pathname: string, body: unknown): TinTraceProtocol {
  if (
    headers.has("payment-signature") ||
    headers.has("x-payment") ||
    headers.has("payment-required")
  ) {
    return "x402";
  }
  if (
    headers.has("mcp-protocol-version") ||
    headers.has("mcp-session-id") ||
    headers.has("mcp-method") ||
    pathname.includes("/mcp")
  ) {
    return "mcp";
  }
  if (pathname.includes("/.well-known/agent-card.json") || pathname.includes("/a2a")) {
    return "a2a";
  }
  if (body && typeof body === "object" && !Array.isArray(body)) {
    const obj = body as Record<string, unknown>;
    const method = typeof obj.method === "string" ? obj.method : "";
    if (
      method === "tools/call" ||
      method === "tools/list" ||
      method === "initialize" ||
      method === "server/discover" ||
      method === "subscriptions/listen" ||
      method === "resources/list" ||
      method === "resources/read" ||
      method === "prompts/list" ||
      method === "prompts/get" ||
      method === "ping" ||
      method.startsWith("notifications/") ||
      (obj._meta !== null && typeof obj._meta === "object")
    ) {
      return "mcp";
    }
    if (
      method === "SendMessage" ||
      method === "SendStreamingMessage" ||
      method === "GetTask" ||
      method === "ListTasks" ||
      method === "CancelTask" ||
      method === "SubscribeToTask" ||
      method === "GetExtendedAgentCard" ||
      method === "message/send" ||
      method === "message/stream" ||
      method === "tasks/get" ||
      method === "tasks/list" ||
      method === "tasks/cancel" ||
      typeof obj.taskId === "string"
    ) {
      return "a2a";
    }
  }
  return "http";
}

export function extractCorrelationKeys(
  headers: Headers,
  body: unknown,
): TinTraceCorrelationKeys {
  const corr: TinTraceCorrelationKeys = {};
  const tp = headers.get("traceparent");
  if (tp) corr.traceparent = tp;
  const ts = headers.get("tracestate");
  if (ts) corr.tracestate = ts;
  const mcpSession = headers.get("mcp-session-id");
  if (mcpSession) corr.mcp_session_id = mcpSession;

  if (body && typeof body === "object" && !Array.isArray(body)) {
    const obj = body as Record<string, unknown>;
    if (typeof obj.id === "string" || typeof obj.id === "number") {
      corr.jsonrpc_id = String(obj.id);
    }
    const meta =
      obj._meta && typeof obj._meta === "object" ? (obj._meta as Record<string, unknown>) : null;
    if (!corr.traceparent && meta && typeof meta.traceparent === "string") {
      corr.traceparent = meta.traceparent;
    }
    if (typeof obj.requestState === "string") corr.mrtr_request_state = obj.requestState;
    const params =
      obj.params && typeof obj.params === "object"
        ? (obj.params as Record<string, unknown>)
        : null;
    if (!corr.mrtr_request_state && params && typeof params.requestState === "string") {
      corr.mrtr_request_state = params.requestState;
    }
    if (params && typeof params.taskId === "string") corr.task_id = params.taskId;
    if (params && typeof params.contextId === "string") corr.context_id = params.contextId;
    const result =
      obj.result && typeof obj.result === "object" && !Array.isArray(obj.result)
        ? (obj.result as Record<string, unknown>)
        : null;
    if (result) {
      if (!corr.mrtr_request_state && typeof result.requestState === "string") {
        corr.mrtr_request_state = result.requestState;
      }
      const resMeta =
        result._meta && typeof result._meta === "object"
          ? (result._meta as Record<string, unknown>)
          : null;
      if (!corr.traceparent && resMeta && typeof resMeta.traceparent === "string") {
        corr.traceparent = resMeta.traceparent;
      }
      const resTask =
        result.task && typeof result.task === "object"
          ? (result.task as Record<string, unknown>)
          : null;
      if (!corr.task_id) {
        if (typeof result.taskId === "string") corr.task_id = result.taskId;
        else if (resTask && typeof resTask.id === "string") corr.task_id = resTask.id;
        else if (typeof result.id === "string") corr.task_id = result.id;
      }
      if (!corr.context_id) {
        if (typeof result.contextId === "string") corr.context_id = result.contextId;
        else if (resTask && typeof resTask.contextId === "string") {
          corr.context_id = resTask.contextId;
        }
      }
    }
  }
  return corr;
}

async function readStreamTextBounded(
  streamContainer: Request | Response,
  maxBytes: number,
): Promise<{ text: string; truncated: boolean }> {
  if (!streamContainer.body) {
    const raw = await streamContainer.text();
    const encoded = TEXT_ENCODER.encode(raw);
    if (encoded.byteLength > maxBytes) {
      return {
        text: new TextDecoder().decode(encoded.slice(0, maxBytes)),
        truncated: true,
      };
    }
    return { text: raw, truncated: false };
  }

  const reader = streamContainer.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.slice(0, remaining));
          total += remaining;
        }
        truncated = true;
        void reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(merged), truncated };
}

async function readBoundedBody(
  streamContainer: Request | Response,
  maxBytes: number,
): Promise<unknown> {
  try {
    const cloned = streamContainer.clone();
    const { text, truncated } = await readStreamTextBounded(cloned, maxBytes);
    const sliced = truncated ? `${text}...[TRUNCATED]` : text;
    if (!sliced.trim()) return null;
    const contentType = (streamContainer.headers.get("content-type") ?? "").toLowerCase();
    const trimmedStart = sliced.trimStart();
    if (
      !truncated &&
      (contentType.includes("json") || trimmedStart.startsWith("{") || trimmedStart.startsWith("["))
    ) {
      try {
        return redactJsonValue(JSON.parse(sliced));
      } catch {
        return redactText(sliced);
      }
    }
    return redactText(sliced);
  } catch {
    return null;
  }
}

export function scheduleBackgroundFlush(c: Context, spool: AsyncEventSpool): void {
  const task = spool.flush().catch(() => {});
  try {
    const ctx = c.executionCtx;
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(task);
    }
  } catch {
    // Hono throws when executionCtx is absent outside Cloudflare Workers; detached promise runs asynchronously.
  }
}

export function createTinTraceMiddleware(options: TinTraceMiddlewareOptions): MiddlewareHandler {
  const maxBodyBytes = Math.max(256, options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES);
  const nowIso = options.nowIso ?? (() => new Date().toISOString());

  return async (c, next) => {
    const startedMs = Date.now();
    const pathname = new URL(c.req.url).pathname;
    const reqHeaders = c.req.raw.headers;
    const reqBody = await readBoundedBody(c.req.raw, maxBodyBytes);
    const proto = detectProtocol(reqHeaders, pathname, reqBody);
    const corr = extractCorrelationKeys(reqHeaders, reqBody);

    const reqEvent: TinTraceEvent = {
      schemaVersion: "tintrace.event/v0",
      ts: nowIso(),
      kind: proto === "mcp" || proto === "a2a" ? "jsonrpc" : "http_request",
      proto,
      direction: "inbound",
      corr,
      body: {
        method: c.req.method,
        path: pathname,
        headers: redactHeaders(reqHeaders),
        payload: reqBody,
      },
    };

    let caughtError: unknown = null;
    try {
      await next();
    } catch (err) {
      caughtError = err;
      throw err;
    } finally {
      const res = c.res;
      options.spool.enqueue(reqEvent);
      if (caughtError !== null && (!res || res.status === 404)) {
        const errMsg =
          caughtError instanceof Error ? redactText(caughtError.message) : "Unhandled handler error";
        options.spool.enqueue({
          schemaVersion: "tintrace.event/v0",
          ts: nowIso(),
          kind: "http_response",
          proto,
          direction: "outbound",
          corr,
          body: {
            status: 500,
            duration_ms: Math.max(0, Date.now() - startedMs),
            headers: {},
            error: errMsg,
            payload: null,
          },
        });
      } else if (res) {
        const resContentType = (res.headers.get("content-type") ?? "").toLowerCase();
        const isStreaming = resContentType.includes("text/event-stream");
        const resBody = isStreaming ? "[STREAMING_RESPONSE_OMITTED]" : await readBoundedBody(res, maxBodyBytes);
        const resCorr: TinTraceCorrelationKeys = {
          ...corr,
          ...extractCorrelationKeys(res.headers, resBody),
        };
        const resEvent: TinTraceEvent = {
          schemaVersion: "tintrace.event/v0",
          ts: nowIso(),
          kind: "http_response",
          proto: res.status === 402 ? "x402" : proto,
          direction: "outbound",
          corr: resCorr,
          body: {
            status: res.status,
            duration_ms: Math.max(0, Date.now() - startedMs),
            headers: redactHeaders(res.headers),
            payload: resBody,
          },
        };
        options.spool.enqueue(resEvent);
      }
      scheduleBackgroundFlush(c, options.spool);
    }
  };
}
