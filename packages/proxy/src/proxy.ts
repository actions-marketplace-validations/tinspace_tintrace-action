import { Hono } from "hono";
import {
  AsyncEventSpool,
  detectProtocol,
  extractCorrelationKeys,
  redactHeaders,
  redactJsonValue,
  redactText,
  scheduleBackgroundFlush,
  type TinTraceCorrelationKeys,
  type TinTraceEvent,
  type TinTraceProtocol,
} from "@tinspace/tintrace-hono";

export interface TinTraceProxyOptions {
  upstreamOrigin: string;
  spool: AsyncEventSpool;
  fetcher?: typeof fetch;
  allowPrivateUpstream?: boolean;
  resolveHost?: (hostname: string) => Promise<string[]>;
  maxCaptureBytes?: number;
  upstreamTimeoutMs?: number;
  nowIso?: () => string;
}

class ProxyPayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`PROXY_PAYLOAD_TOO_LARGE: exceeds ${maxBytes} bytes`);
  }
}

const HOP_BY_HOP_HEADERS = new Set<string>([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

function isBlockedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if ([a, b, c, d].some((oct) => !Number.isInteger(oct) || oct < 0 || oct > 255)) {
    return true;
  }
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

function parseIpv4Literal(raw: string): [number, number, number, number] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw);
  if (!m) return null;
  const octets: [number, number, number, number] = [
    Number(m[1]),
    Number(m[2]),
    Number(m[3]),
    Number(m[4]),
  ];
  if (octets.some((o) => o < 0 || o > 255)) return null;
  return octets;
}

function parseIpv6Hextets(raw: string): number[] | null {
  const clean = raw.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0] ?? "";
  if (!clean.includes(":")) return null;

  let addr = clean;
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const ipv4 = parseIpv4Literal(tail);
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const parseSide = (part: string): number[] | null => {
    if (!part) return [];
    const groups = part.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };

  const left = parseSide(halves[0] ?? "");
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1] ?? "");
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isBlockedPrivateIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const ipv4 = parseIpv4Literal(clean);
  if (ipv4) {
    return isBlockedIpv4Octets(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
  }
  const w = parseIpv6Hextets(clean);
  if (!w) return false;

  const isAllZeroPrefix = (count: number) => {
    for (let i = 0; i < count; i += 1) {
      if (w[i] !== 0) return false;
    }
    return true;
  };

  // :: (unspecified) and ::1 (loopback)
  if (isAllZeroPrefix(7) && (w[7] === 0 || w[7] === 1)) return true;
  // IPv4-compatible ::/96
  if (isAllZeroPrefix(6)) return true;
  // IPv4-mapped ::ffff:0:0/96 and IPv4-translated ::ffff:0:0:0/96
  if ((isAllZeroPrefix(5) && w[5] === 0xffff) || (isAllZeroPrefix(4) && w[4] === 0xffff && w[5] === 0)) {
    const a = (w[6]! >> 8) & 0xff;
    const b = w[6]! & 0xff;
    const c = (w[7]! >> 8) & 0xff;
    const d = w[7]! & 0xff;
    return isBlockedIpv4Octets(a, b, c, d);
  }
  // NAT64 64:ff9b::/96 & 64:ff9b:1::/48
  if (w[0] === 0x0064 && w[1] === 0xff9b && ((w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) || w[2] === 0x0001)) {
    return true;
  }
  // Teredo 2001::/32 & Documentation 2001:db8::/32
  if (w[0] === 0x2001 && (w[1] === 0x0000 || w[1] === 0x0db8)) return true;
  // 6to4 2002::/16
  if (w[0] === 0x2002) return true;
  // Unique local fc00::/7
  if ((w[0]! & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((w[0]! & 0xffc0) === 0xfe80) return true;
  // Site-local fec0::/10
  if ((w[0]! & 0xffc0) === 0xfec0) return true;
  // Multicast ff00::/8
  if ((w[0]! & 0xff00) === 0xff00) return true;

  return false;
}

export function isBlockedPrivateHost(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".arpa") ||
    lower.endsWith(".onion")
  ) {
    return true;
  }
  return isBlockedPrivateIp(lower);
}

async function resolveWithNodeDns(hostname: string): Promise<string[] | null> {
  try {
    const dnsMod = (await import(/* @vite-ignore */ "node:dns/promises")) as {
      lookup: (
        host: string,
        opts: { all: true },
      ) => Promise<Array<{ address: string }>>;
    };
    const records = await dnsMod.lookup(hostname, { all: true });
    return records.map((r) => r.address);
  } catch (err) {
    // If module resolution fails (e.g., Workers without nodejs_compat), return null;
    // if DNS lookup itself fails, return [] so caller fails closed.
    const code = (err as { code?: string })?.code;
    if (code === "ERR_MODULE_NOT_FOUND" || code === "MODULE_NOT_FOUND") {
      return null;
    }
    return [];
  }
}

export async function validateResolvedHostname(
  hostname: string,
  allowPrivateUpstream = false,
  customResolveHost?: (host: string) => Promise<string[]>,
): Promise<void> {
  if (allowPrivateUpstream) return;
  if (isBlockedPrivateHost(hostname)) {
    throw new Error(`Blocked private or restricted upstream host: ${hostname}`);
  }
  const clean = hostname.trim().replace(/^\[|\]$/g, "");
  if (parseIpv4Literal(clean) || parseIpv6Hextets(clean)) {
    return;
  }
  const resolved = customResolveHost
    ? await customResolveHost(clean)
    : await resolveWithNodeDns(clean);
  if (resolved === null) {
    return;
  }
  if (resolved.length === 0) {
    throw new Error(`Upstream DNS resolution returned zero addresses for ${hostname}`);
  }
  for (const ip of resolved) {
    if (isBlockedPrivateIp(ip)) {
      throw new Error(`Upstream host '${hostname}' resolved to blocked private IP '${ip}'`);
    }
  }
}

export function validateUpstreamOrigin(
  rawOrigin: string,
  allowPrivateUpstream = false,
): URL {
  const url = new URL(rawOrigin);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Unsupported upstream protocol: ${url.protocol}`);
  }
  if (url.username || url.password) {
    throw new Error("Upstream origin must not embed credentials");
  }
  if (!allowPrivateUpstream && isBlockedPrivateHost(url.hostname)) {
    throw new Error(`Blocked private or loopback upstream host: ${url.hostname}`);
  }
  return url;
}

function stripHopHeaders(headers: Headers): Headers {
  const dynamicHopHeaders = new Set<string>(HOP_BY_HOP_HEADERS);
  const connectionVal = headers.get("connection");
  if (connectionVal) {
    for (const token of connectionVal.split(",")) {
      const clean = token.trim().toLowerCase();
      if (clean) dynamicHopHeaders.add(clean);
    }
  }

  const cleaned = new Headers();
  headers.forEach((value, key) => {
    if (!dynamicHopHeaders.has(key.toLowerCase())) {
      cleaned.append(key, value);
    }
  });
  return cleaned;
}

function parseBodyText(text: string, contentType: string): unknown {
  if (!text.trim()) return null;
  const ct = contentType.toLowerCase();
  const trimmedStart = text.trimStart();
  if (ct.includes("json") || trimmedStart.startsWith("{") || trimmedStart.startsWith("[")) {
    try {
      return redactJsonValue(JSON.parse(text));
    } catch {
      return redactText(text);
    }
  }
  return redactText(text);
}

async function readResponseTextBounded(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    const raw = await res.text();
    const encoded = new TextEncoder().encode(raw);
    if (encoded.byteLength > maxBytes) {
      return new TextDecoder().decode(encoded.slice(0, maxBytes));
    }
    return raw;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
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
  return new TextDecoder().decode(merged);
}

async function captureSseTeeBranch(
  branch: ReadableStream<Uint8Array>,
  proto: TinTraceProtocol,
  corr: TinTraceCorrelationKeys,
  spool: AsyncEventSpool,
  maxBytes: number,
  nowIso: () => string,
): Promise<void> {
  const reader = branch.getReader();
  const decoder = new TextDecoder();
  let captured = 0;
  let buffer = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      captured += value.byteLength;
      if (captured > maxBytes) {
        await reader.cancel();
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split(/\r\n\r\n|\n\n|\r\r/);
      buffer = parts.pop() ?? "";
      for (const chunk of parts) {
        const trimmed = chunk.trim();
        if (!trimmed) continue;
        const event: TinTraceEvent = {
          schemaVersion: "tintrace.event/v0",
          ts: nowIso(),
          kind: "sse_event",
          proto,
          direction: "outbound",
          corr,
          body: { raw_sse: redactText(trimmed) },
        };
        spool.enqueue(event);
      }
    }
    buffer += decoder.decode();
    for (const chunk of buffer.split(/\r\n\r\n|\n\n|\r\r/)) {
      const trimmed = chunk.trim();
      if (!trimmed) continue;
      spool.enqueue({
        schemaVersion: "tintrace.event/v0",
        ts: nowIso(),
        kind: "sse_event",
        proto,
        direction: "outbound",
        corr,
        body: { raw_sse: redactText(trimmed) },
      });
    }
  } catch {
    // Side-branch stream failure must never disrupt upstream/client exchange.
  } finally {
    await spool.flush().catch(() => {});
  }
}

const MAX_PROXY_REQUEST_BYTES = 2 * 1024 * 1024;

async function readProxyBodyBounded(req: Request, maxBytes: number): Promise<ArrayBuffer> {
  const cl = req.headers.get("content-length");
  if (cl !== null) {
    const declared = Number(cl);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new ProxyPayloadTooLargeError(maxBytes);
    }
  }
  if (!req.body) {
    const buf = await req.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      throw new ProxyPayloadTooLargeError(maxBytes);
    }
    return buf;
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new ProxyPayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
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
  return merged.buffer;
}

export function createTinTraceProxy(options: TinTraceProxyOptions): Hono {
  const allowPrivateUpstream = options.allowPrivateUpstream ?? false;
  const upstreamBase = validateUpstreamOrigin(options.upstreamOrigin, allowPrivateUpstream);
  const fetcher = options.fetcher ?? fetch;
  const maxCaptureBytes = Math.max(1024, options.maxCaptureBytes ?? 128 * 1024);
  const upstreamTimeoutMs = Math.max(10, options.upstreamTimeoutMs ?? 30_000);
  const nowIso = options.nowIso ?? (() => new Date().toISOString());

  const app = new Hono();
  app.all("*", async (c) => {
    const startedMs = Date.now();
    const incomingUrl = new URL(c.req.url);
    if (
      incomingUrl.pathname.startsWith("//") ||
      incomingUrl.pathname.includes("\\") ||
      /%5c/i.test(incomingUrl.pathname)
    ) {
      return c.json({ ok: false, error: "Invalid request path" }, 400);
    }

    const targetUrl = new URL(upstreamBase.toString());
    targetUrl.pathname = incomingUrl.pathname;
    targetUrl.search = incomingUrl.search;
    if (targetUrl.origin !== upstreamBase.origin) {
      return c.json({ ok: false, error: "Upstream origin mismatch" }, 400);
    }

    if (options.resolveHost || !options.fetcher) {
      try {
        await validateResolvedHostname(
          upstreamBase.hostname,
          allowPrivateUpstream,
          options.resolveHost,
        );
      } catch {
        return c.json({ ok: false, error: "Upstream host blocked by SSRF policy" }, 403);
      }
    }

    const reqMethod = c.req.method;
    let reqBodyBytes: ArrayBuffer | undefined;
    if (reqMethod !== "GET" && reqMethod !== "HEAD") {
      try {
        reqBodyBytes = await readProxyBodyBounded(c.req.raw, MAX_PROXY_REQUEST_BYTES);
      } catch (err) {
        if (err instanceof ProxyPayloadTooLargeError) {
          return c.json({ ok: false, error: "PAYLOAD_TOO_LARGE" }, 413);
        }
        return c.json({ ok: false, error: "Bad Request: failed reading request body" }, 400);
      }
    }
    const reqText = reqBodyBytes ? new TextDecoder().decode(reqBodyBytes) : "";
    const reqParsed = parseBodyText(
      reqText.slice(0, maxCaptureBytes),
      c.req.header("content-type") ?? "",
    );
    const proto = detectProtocol(c.req.raw.headers, incomingUrl.pathname, reqParsed);
    const corr = extractCorrelationKeys(c.req.raw.headers, reqParsed);

    options.spool.enqueue({
      schemaVersion: "tintrace.event/v0",
      ts: nowIso(),
      kind: proto === "mcp" || proto === "a2a" ? "jsonrpc" : "http_request",
      proto,
      direction: "inbound",
      corr,
      body: {
        method: reqMethod,
        target_path: redactText(incomingUrl.pathname + incomingUrl.search),
        headers: redactHeaders(c.req.raw.headers),
        payload: reqParsed,
      },
    });

    const upstreamController = new AbortController();
    const upstreamTimer = setTimeout(() => upstreamController.abort(), upstreamTimeoutMs);
    let upstreamRes: Response;
    try {
      upstreamRes = await fetcher(targetUrl.toString(), {
        method: reqMethod,
        headers: stripHopHeaders(c.req.raw.headers),
        body: reqBodyBytes,
        redirect: "manual",
        signal: upstreamController.signal,
      });
    } catch {
      const timedOut = upstreamController.signal.aborted;
      const errStatus = timedOut ? 504 : 502;
      const errMsg = timedOut ? "Upstream request timed out" : "Upstream fetch failed";
      options.spool.enqueue({
        schemaVersion: "tintrace.event/v0",
        ts: nowIso(),
        kind: "http_response",
        proto,
        direction: "outbound",
        corr,
        body: {
          status: errStatus,
          duration_ms: Math.max(0, Date.now() - startedMs),
          headers: {},
          error: errMsg,
          payload: null,
        },
      });
      scheduleBackgroundFlush(c, options.spool);
      return c.json({ ok: false, error: errMsg }, errStatus);
    } finally {
      clearTimeout(upstreamTimer);
    }

    const resHeaders = stripHopHeaders(upstreamRes.headers);
    const contentType = (upstreamRes.headers.get("content-type") ?? "").toLowerCase();
    const resProto = upstreamRes.status === 402 ? "x402" : proto;

    if (contentType.includes("text/event-stream") && upstreamRes.body) {
      const [clientBranch, captureBranch] = upstreamRes.body.tee();
      const bgTask = captureSseTeeBranch(
        captureBranch,
        resProto,
        corr,
        options.spool,
        maxCaptureBytes,
        nowIso,
      );
      try {
        c.executionCtx.waitUntil(bgTask);
      } catch {
        // Detached background capture outside Cloudflare Workers.
      }
      return new Response(clientBranch, {
        status: upstreamRes.status,
        headers: resHeaders,
      });
    }

    const resText = await readResponseTextBounded(upstreamRes.clone(), maxCaptureBytes).catch(() => "");
    const resParsed = parseBodyText(resText, contentType);
    const resCorr: TinTraceCorrelationKeys = {
      ...corr,
      ...extractCorrelationKeys(upstreamRes.headers, resParsed),
    };
    options.spool.enqueue({
      schemaVersion: "tintrace.event/v0",
      ts: nowIso(),
      kind: "http_response",
      proto: resProto,
      direction: "outbound",
      corr: resCorr,
      body: {
        status: upstreamRes.status,
        duration_ms: Math.max(0, Date.now() - startedMs),
        headers: redactHeaders(upstreamRes.headers),
        payload: resParsed,
      },
    });
    scheduleBackgroundFlush(c, options.spool);

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  });

  return app;
}
