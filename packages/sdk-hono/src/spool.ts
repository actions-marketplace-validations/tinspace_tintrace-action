export type TinTraceProtocol = "mcp" | "a2a" | "x402" | "http" | "tinplate" | "system";
export type TinTraceDirection = "inbound" | "outbound" | "internal";
export type TinTraceFrameKind =
  | "http_request"
  | "http_response"
  | "jsonrpc"
  | "sse_event"
  | "a2a_push"
  | "x402_requirements"
  | "x402_payment"
  | "x402_settlement"
  | "guardrail_event"
  | "annotation";

export interface TinTraceCorrelationKeys {
  traceparent?: string;
  tracestate?: string;
  baggage?: string;
  jsonrpc_id?: string;
  mcp_handle?: string;
  mcp_session_id?: string;
  mrtr_request_state?: string;
  task_id?: string;
  context_id?: string;
  x402_requirements_hash?: string;
  x402_payment_hash?: string;
  x402_tx_ref?: string;
  x402_session_id?: string;
}

export interface TinTraceEvent {
  schemaVersion: "tintrace.event/v0";
  ts: string;
  kind: TinTraceFrameKind;
  proto: TinTraceProtocol;
  direction: TinTraceDirection;
  corr: TinTraceCorrelationKeys;
  body: unknown;
}

export interface TinTraceSink {
  send(events: TinTraceEvent[]): Promise<void>;
}

export interface SpoolMetrics {
  enqueued: number;
  delivered: number;
  droppedQueueFull: number;
  droppedOversize: number;
  sinkErrors: number;
}

export interface AsyncEventSpoolOptions {
  sink: TinTraceSink;
  maxQueueSize?: number;
  maxBatchSize?: number;
  maxEventBytes?: number;
}

const TEXT_ENCODER = new TextEncoder();

export class AsyncEventSpool {
  private readonly sink: TinTraceSink;
  private readonly maxQueueSize: number;
  private readonly maxBatchSize: number;
  private readonly maxEventBytes: number;
  private readonly queue: TinTraceEvent[] = [];
  private flushing: Promise<void> | null = null;
  private metrics: SpoolMetrics = {
    enqueued: 0,
    delivered: 0,
    droppedQueueFull: 0,
    droppedOversize: 0,
    sinkErrors: 0,
  };

  constructor(options: AsyncEventSpoolOptions) {
    this.sink = options.sink;
    this.maxQueueSize = Math.max(1, options.maxQueueSize ?? 256);
    this.maxBatchSize = Math.max(1, options.maxBatchSize ?? 32);
    this.maxEventBytes = Math.max(1024, options.maxEventBytes ?? 256 * 1024);
  }

  enqueue(event: TinTraceEvent): boolean {
    let encodedLen = 0;
    try {
      encodedLen = TEXT_ENCODER.encode(JSON.stringify(event)).byteLength;
    } catch {
      this.metrics.droppedOversize += 1;
      return false;
    }
    if (encodedLen > this.maxEventBytes) {
      this.metrics.droppedOversize += 1;
      return false;
    }
    if (this.queue.length >= this.maxQueueSize) {
      this.metrics.droppedQueueFull += 1;
      return false;
    }
    this.queue.push(event);
    this.metrics.enqueued += 1;
    return true;
  }

  flush(): Promise<void> {
    if (this.flushing) {
      return this.flushing;
    }
    const work = this.drain();
    this.flushing = work;
    return work;
  }

  private async drain(): Promise<void> {
    try {
      while (this.queue.length > 0) {
        const batch = this.queue.splice(0, this.maxBatchSize);
        try {
          await this.sink.send(batch);
          this.metrics.delivered += batch.length;
        } catch {
          this.metrics.sinkErrors += 1;
        }
      }
    } finally {
      this.flushing = null;
    }
  }

  getMetrics(): SpoolMetrics {
    return { ...this.metrics };
  }

  pendingCount(): number {
    return this.queue.length;
  }
}

export interface HttpSinkOptions {
  timeoutMs?: number;
  headers?: Record<string, string>;
  fetcher?: typeof fetch;
}

export function createHttpSink(sinkUrl: string, options: HttpSinkOptions = {}): TinTraceSink {
  const parsed = new URL(sinkUrl);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported sink URL protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Sink URL must not embed credentials");
  }
  const timeoutMs = Math.max(10, options.timeoutMs ?? 1500);
  const fetcher = options.fetcher ?? fetch;
  const extraHeaders = options.headers ?? {};

  return {
    async send(events: TinTraceEvent[]): Promise<void> {
      if (events.length === 0) return;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetcher(parsed.toString(), {
          method: "POST",
          headers: {
            "content-type": "application/json",
            ...extraHeaders,
          },
          body: JSON.stringify({ events }),
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) {
          throw new Error(`TinTrace sink rejected batch with HTTP ${res.status}`);
        }
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

export function createMemorySink(target: TinTraceEvent[] = []): {
  sink: TinTraceSink;
  events: TinTraceEvent[];
} {
  return {
    events: target,
    sink: {
      async send(batch: TinTraceEvent[]): Promise<void> {
        target.push(...batch);
      },
    },
  };
}
