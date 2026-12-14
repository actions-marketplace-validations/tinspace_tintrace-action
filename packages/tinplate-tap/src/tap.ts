import type { Context, MiddlewareHandler } from "hono";
import {
  AsyncEventSpool,
  createHttpSink,
  redactJsonValue,
  redactText,
  scheduleBackgroundFlush,
  type TinTraceEvent,
  type TinTraceSink,
} from "@tinspace/tintrace-hono";

/** Domains owned by the Tin Suite; Tinplate tap MUST never forward customer events to them. */
export const FORBIDDEN_TIN_SINK_DOMAINS = [
  "tinplate.dev",
  "tintrace.dev",
  "tinlab.dev",
  "tinspace.dev",
  "offzenwtf.workers.dev",
] as const;

export type GuardrailVerdict = "allow" | "block" | "warn" | "error";

export interface GuardrailEventInput {
  ts?: string;
  verdict: GuardrailVerdict;
  ruleId: string;
  apiSlug: string;
  latencyMs: number;
  status: number;
  requestId?: string;
  traceparent?: string;
  redactedReason?: string;
  metadata?: Record<string, unknown>;
}

export interface TinplateTapOptions {
  sink?: TinTraceSink;
  customerSinkUrl?: string;
  allowInsecureLocalSink?: boolean;
  resolveHost?: (hostname: string) => Promise<string[]>;
  sinkTimeoutMs?: number;
  sinkHeaders?: Record<string, string>;
  fetcher?: typeof fetch;
  nowIso?: () => string;
}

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

function isLoopbackIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const ipv4 = parseIpv4Literal(clean);
  if (ipv4) {
    return ipv4[0] === 127;
  }
  const w = parseIpv6Hextets(clean);
  if (!w) return false;
  const isAllZeroPrefix = (count: number) => {
    for (let i = 0; i < count; i += 1) {
      if (w[i] !== 0) return false;
    }
    return true;
  };
  if (isAllZeroPrefix(7) && w[7] === 1) return true;
  if (isAllZeroPrefix(5) && w[5] === 0xffff) {
    const a = (w[6]! >> 8) & 0xff;
    return a === 127;
  }
  return false;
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
  if (
    w[0] === 0x0064 &&
    w[1] === 0xff9b &&
    ((w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) || w[2] === 0x0001)
  ) {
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

function isPrivateOrBlockedSinkHost(host: string, allowInsecureLocalSink: boolean): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  const isLoopback =
    clean === "localhost" ||
    clean.endsWith(".localhost") ||
    isLoopbackIp(clean);
  if (isLoopback) {
    return !allowInsecureLocalSink;
  }
  if (
    clean.endsWith(".local") ||
    clean.endsWith(".internal") ||
    clean.endsWith(".arpa") ||
    clean.endsWith(".onion")
  ) {
    return true;
  }
  return isBlockedPrivateIp(clean);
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
    const code = (err as { code?: string })?.code;
    if (code === "ERR_MODULE_NOT_FOUND" || code === "MODULE_NOT_FOUND") {
      return null;
    }
    return [];
  }
}

export async function validateResolvedHostname(
  hostname: string,
  allowInsecureLocalSink = false,
  customResolveHost?: (host: string) => Promise<string[]>,
): Promise<void> {
  if (isPrivateOrBlockedSinkHost(hostname, allowInsecureLocalSink)) {
    throw new Error(`Refused private or restricted sink host '${hostname}'`);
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
    throw new Error(`Sink DNS resolution returned zero addresses for ${hostname}`);
  }
  for (const ip of resolved) {
    if (allowInsecureLocalSink && isLoopbackIp(ip)) {
      continue;
    }
    if (isBlockedPrivateIp(ip)) {
      throw new Error(`Sink host '${hostname}' resolved to blocked private IP '${ip}'`);
    }
  }
}

export function assertCustomerOwnedSinkUrl(
  rawUrl: string,
  allowInsecureLocalSink = false,
): URL {
  const url = new URL(rawUrl);
  if (url.protocol !== "https:" && !(allowInsecureLocalSink && url.protocol === "http:")) {
    throw new Error(`Customer TinTrace sink must use HTTPS (got ${url.protocol})`);
  }
  if (url.username || url.password) {
    throw new Error("Customer TinTrace sink URL must not embed credentials");
  }
  const host = url.hostname.toLowerCase().replace(/\.+$/, "");
  for (const forbidden of FORBIDDEN_TIN_SINK_DOMAINS) {
    if (host === forbidden || host.endsWith(`.${forbidden}`)) {
      throw new Error(
        `Refused Tin-owned sink host '${host}': Tinplate tap only forwards to customer-owned sinks`,
      );
    }
  }
  if (isPrivateOrBlockedSinkHost(host, allowInsecureLocalSink)) {
    throw new Error(`Refused private or restricted sink host '${host}'`);
  }
  return url;
}

export function buildGuardrailEventFrame(input: GuardrailEventInput): TinTraceEvent {
  return {
    schemaVersion: "tintrace.event/v0",
    ts: input.ts ?? new Date().toISOString(),
    kind: "guardrail_event",
    proto: "tinplate",
    direction: "internal",
    corr: input.traceparent ? { traceparent: input.traceparent } : {},
    body: {
      verdict: input.verdict,
      rule_id: redactText(input.ruleId),
      api_slug: redactText(input.apiSlug),
      latency_ms: Math.max(0, Math.round(input.latencyMs)),
      status: input.status,
      request_id: input.requestId ?? null,
      redacted_reason: input.redactedReason ? redactText(input.redactedReason) : null,
      metadata: input.metadata ? redactJsonValue(input.metadata) : {},
    },
  };
}

function resolveVerdict(c: Context, status: number): GuardrailVerdict {
  const headerVerdict = c.res?.headers.get("x-tinplate-verdict")?.toLowerCase();
  if (
    headerVerdict === "allow" ||
    headerVerdict === "block" ||
    headerVerdict === "warn" ||
    headerVerdict === "error"
  ) {
    return headerVerdict;
  }
  if (status >= 500) return "error";
  if (status === 400 || status === 403 || status === 422) return "block";
  return "allow";
}

export function createTinplateTapMiddleware(options: TinplateTapOptions): {
  middleware: MiddlewareHandler;
  spool: AsyncEventSpool;
} {
  let sink: TinTraceSink | undefined = options.sink;
  if (!sink && options.customerSinkUrl) {
    const allowInsecureLocalSink = options.allowInsecureLocalSink ?? false;
    const validatedUrl = assertCustomerOwnedSinkUrl(
      options.customerSinkUrl,
      allowInsecureLocalSink,
    );
    const httpSink = createHttpSink(validatedUrl.toString(), {
      timeoutMs: options.sinkTimeoutMs ?? 1000,
      headers: options.sinkHeaders,
      fetcher: options.fetcher,
    });
    sink = {
      async send(events: TinTraceEvent[]): Promise<void> {
        if (options.resolveHost || !options.fetcher) {
          await validateResolvedHostname(
            validatedUrl.hostname,
            allowInsecureLocalSink,
            options.resolveHost,
          );
        }
        await httpSink.send(events);
      },
    };
  }
  if (!sink) {
    throw new Error("createTinplateTapMiddleware requires either customerSinkUrl or sink");
  }

  const spool = new AsyncEventSpool({ sink });
  const nowIso = options.nowIso ?? (() => new Date().toISOString());

  const middleware: MiddlewareHandler = async (c, next) => {
    const startMs = Date.now();
    let handlerThrew = false;
    try {
      await next();
    } catch (err) {
      handlerThrew = true;
      throw err;
    } finally {
      const status = handlerThrew && (!c.res || c.res.status === 404) ? 500 : (c.res?.status ?? 500);
      const pathname = new URL(c.req.url).pathname;
      const slug = pathname.replace(/^\/v1\//, "") || "unknown";
      const frame = buildGuardrailEventFrame({
        ts: nowIso(),
        verdict: handlerThrew && status >= 500 ? "error" : resolveVerdict(c, status),
        ruleId: c.res?.headers.get("x-tinplate-rule-id") ?? `tinplate:${slug}`,
        apiSlug: slug,
        latencyMs: Date.now() - startMs,
        status,
        requestId: c.res?.headers.get("x-request-id") ?? undefined,
        traceparent: c.req.header("traceparent") ?? undefined,
        redactedReason: c.res?.headers.get("x-tinplate-reason") ?? undefined,
      });
      spool.enqueue(frame);
      scheduleBackgroundFlush(c, spool);
    }
  };

  return { middleware, spool };
}
