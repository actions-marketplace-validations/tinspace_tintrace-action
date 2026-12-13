export const SENSITIVE_HEADER_NAMES = new Set<string>([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "payment-signature",
  "x-payment",
  "x-tinlab-key",
  "x-tintrace-key",
  "x-tinplate-key",
  "x-tinsuite-key",
  "x-a2a-notification-token",
  "x-mcp-token",
  "x-auth-token",
  "x-access-token",
  "api-key",
  "x-amz-security-token",
  "x-amz-signature",
  "x-amz-credential",
  "x-webhook-secret",
  "x-csrf-token",
  "x-api-token",
  "x-session-token",
]);

export const SENSITIVE_JSON_KEYS = new Set<string>([
  ...SENSITIVE_HEADER_NAMES,
  "payment_signature",
  "x_payment_signature",
  "apikey",
  "api_key",
  "secret",
  "client_secret",
  "access_token",
  "refresh_token",
  "oauth_token",
  "id_token",
  "auth_token",
  "bearer_token",
  "session_token",
  "password",
  "passwd",
  "passphrase",
  "privatekey",
  "private_key",
  "private_key_pem",
  "signing_key",
  "signing_secret",
  "webhook_secret",
  "secret_key",
  "master_key",
  "encryption_key",
  "aws_secret_access_key",
  "seed",
  "mnemonic",
  "hmac_salt",
  "token",
]);

function normalizeKeyIdent(key: string): string {
  return key.toLowerCase().replace(/[-_]/g, "");
}

const NORMALIZED_SENSITIVE_JSON_KEYS = new Set<string>(
  Array.from(SENSITIVE_JSON_KEYS, (k) => normalizeKeyIdent(k)),
);

const JWK_PRIVATE_KEYS = new Set<string>(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

const NORMALIZED_SENSITIVE_QUERY_KEYS = new Set<string>([
  "apikey",
  "xapikey",
  "token",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "sessiontoken",
  "secret",
  "clientsecret",
  "webhooksecret",
  "password",
  "passwd",
  "auth",
  "paymentsignature",
  "xpayment",
  "xamzsecuritytoken",
  "xamzsignature",
  "xamzcredential",
  "awssecretaccesskey",
]);

const BEARER_PROSE_STOPWORDS = new Set<string>([
  "of",
  "is",
  "are",
  "was",
  "were",
  "be",
  "to",
  "in",
  "for",
  "with",
  "from",
  "the",
  "a",
  "an",
  "and",
  "or",
  "by",
  "as",
  "at",
  "on",
  "not",
  "no",
  "token",
  "tokens",
  "auth",
  "authentication",
  "authorization",
  "header",
  "headers",
  "scheme",
  "prefix",
  "format",
  "credentials",
  "credential",
  "mode",
  "type",
  "flow",
  "grant",
  "missing",
  "required",
  "invalid",
  "expired",
  "redacted",
]);

export const MAX_REDACT_DEPTH = 64;

const EXACT_REDACTED_RE = /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/;
const EXACT_HMAC_TAG_RE = /^hmac-sha256:[A-Za-z0-9_-]+:[0-9a-f]{64}$/;
const EXACT_CANARY_RE = /^TIN(?:TRACE|LAB)_CANARY_[A-Za-z0-9_-]+$/;

export function isAlreadyRedactedValue(val: string): boolean {
  return EXACT_REDACTED_RE.test(val) || EXACT_HMAC_TAG_RE.test(val);
}

function isSensitiveJsonKey(key: string, parentIsJwk: boolean): boolean {
  if (NORMALIZED_SENSITIVE_JSON_KEYS.has(normalizeKeyIdent(key))) {
    return true;
  }
  return parentIsJwk && JWK_PRIVATE_KEYS.has(key.toLowerCase());
}

function isLikelyBearerToken(tok: string): boolean {
  const trimmed = tok.replace(/[,.;)\]}]+$/, "");
  if (trimmed.length < 4) return false;
  if (BEARER_PROSE_STOPWORDS.has(trimmed.toLowerCase())) return false;
  if (trimmed.length >= 8) return true;
  return /[0-9\-_.:+/=]/.test(trimmed);
}

function isLikelyBasicCredential(tok: string): boolean {
  const trimmed = tok.replace(/[,.;)\]}]+$/, "");
  if (trimmed.length < 4) return false;
  if (trimmed.includes(":") && trimmed.length >= 3) return true;
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) {
    try {
      const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      const decoded = atob(padded);
      if (decoded.includes(":") && /^[\x20-\x7e]+$/.test(decoded)) {
        return true;
      }
    } catch {
      // Not valid base64; fall through to token entropy heuristic.
    }
  }
  return trimmed.length >= 8 && /[0-9+/=_-]/.test(trimmed);
}

export function placeholderForKey(key: string): string {
  const norm = normalizeKeyIdent(key);
  if (norm === "paymentsignature" || norm === "xpayment" || norm === "xpaymentsignature") {
    return "[REDACTED_PAYMENT_SIG]";
  }
  if (
    norm === "authorization" ||
    norm === "proxyauthorization" ||
    norm === "cookie" ||
    norm === "setcookie"
  ) {
    return "[REDACTED_AUTH_HEADER]";
  }
  if (norm === "privatekeypem") {
    return "[REDACTED_PEM_KEY]";
  }
  if (norm.includes("apikey")) {
    return "[REDACTED_API_KEY]";
  }
  return "[REDACTED_SECRET]";
}

export function redactText(input: string): string {
  let out = input;
  const textHasJwkKty = out.includes('"kty"');

  // 1. Inline HTTP sensitive headers at line starts (checked before inline Bearer/sk rules)
  out = out.replace(
    /(^|\r?\n)([ \t]*)([A-Za-z0-9-]+):[ \t]*([^\r\n]*)/g,
    (full, lead: string, indent: string, hdr: string, val: string) => {
      const lower = hdr.toLowerCase();
      if (!SENSITIVE_HEADER_NAMES.has(lower)) return full;
      if (isAlreadyRedactedValue(val.trim())) return full;
      return `${lead}${indent}${hdr}: ${placeholderForKey(lower)}`;
    },
  );

  // 2. PEM blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
    "[REDACTED_PEM_KEY]",
  );

  // 3. Canaries & typed inline tokens (run before generic JSON field rule so sk-/ghp-/JWT keep typed placeholders)
  out = out.replace(/TIN(?:TRACE|LAB)_CANARY_[A-Za-z0-9_-]+/g, "[REDACTED_CANARY]");
  out = out.replace(
    /\b(?:github_pat_[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_-]{10,})\b/g,
    "[REDACTED_GITHUB_TOKEN]",
  );
  out = out.replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, "[REDACTED_AWS_KEY]");
  out = out.replace(/\bAIza[A-Za-z0-9_-]{35}\b/g, "[REDACTED_API_KEY]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b/g, "[REDACTED_JWT]");
  out = out.replace(
    /\b(?:ts_live_|ts_test_|tp_live_|tp_test_|tl_live_|tl_test_|tt_live_|tt_test_)[A-Za-z0-9_-]{8,}\b/g,
    "[REDACTED_API_KEY]",
  );
  out = out.replace(/\bxox[bpars]-[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_API_KEY]");
  out = out.replace(/\b(?:whsec_|rk_live_|rk_test_)[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_API_KEY]");
  out = out.replace(/\b(?:npm_|pypi-|hf_)[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_API_KEY]");
  out = out.replace(/\b(?:sk-|sk_)[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_API_KEY]");

  // 4. Inline JSON string fields for sensitive keys (catches remaining raw values & canary-prefixed tails)
  out = out.replace(
    /"([A-Za-z0-9_-]+)"(\s*:\s*)"((?:\\.|[^"\\])*)"/g,
    (full, key: string, sep: string, val: string) => {
      if (!isSensitiveJsonKey(key, textHasJwkKty)) return full;
      if (isAlreadyRedactedValue(val) || EXACT_CANARY_RE.test(val)) {
        return full;
      }
      return `"${key}"${sep}"${placeholderForKey(key)}"`;
    },
  );

  // 5. URL credentials, query secrets, and Bearer/Basic tokens
  out = out.replace(
    /((?:https?|wss?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|ftps?):\/\/)([^/@\s"']+)@/gi,
    (_, scheme: string, creds: string) =>
      isAlreadyRedactedValue(creds) ? `${scheme}${creds}@` : `${scheme}[REDACTED_URL_CREDENTIAL]@`,
  );
  out = out.replace(
    /([?&])([A-Za-z0-9_-]+)=([^&#\s"')>},]+)/g,
    (full, sep: string, key: string, val: string) => {
      if (!NORMALIZED_SENSITIVE_QUERY_KEYS.has(normalizeKeyIdent(key))) return full;
      if (isAlreadyRedactedValue(val) || EXACT_CANARY_RE.test(val)) return full;
      return `${sep}${key}=[REDACTED_QUERY_SECRET]`;
    },
  );
  out = out.replace(
    /\b(Bearer|Basic)([ \t]+)([^\s"']+)/gi,
    (full, scheme: string, _sp: string, tok: string) => {
      if (isAlreadyRedactedValue(tok)) return full;
      const isBasic = scheme.toLowerCase() === "basic";
      const looksLikeSecret = isBasic
        ? isLikelyBasicCredential(tok)
        : isLikelyBearerToken(tok);
      if (!looksLikeSecret) return full;
      return isBasic ? "Basic [REDACTED]" : "Bearer [REDACTED]";
    },
  );
  return out;
}

export function redactHeaders(
  headers: Headers | Record<string, string | undefined>,
): Record<string, string> {
  const result: Record<string, string> = {};
  const entries: Array<[string, string]> = [];
  if (headers instanceof Headers) {
    headers.forEach((value, key) => entries.push([key, value]));
  } else {
    for (const [key, value] of Object.entries(headers)) {
      if (typeof value === "string") entries.push([key, value]);
    }
  }

  for (const [rawKey, rawVal] of entries) {
    const lower = rawKey.toLowerCase();
    if (SENSITIVE_HEADER_NAMES.has(lower)) {
      const trimmed = rawVal.trim();
      result[lower] = isAlreadyRedactedValue(trimmed) ? trimmed : placeholderForKey(lower);
    } else {
      result[lower] = redactText(rawVal);
    }
  }
  return result;
}

const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function redactJsonValue(value: unknown, depth = 0): unknown {
  if (depth > MAX_REDACT_DEPTH) return "[REDACTED_DEPTH_LIMIT]";
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return isAlreadyRedactedValue(value) ? value : redactText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    const isJwkObj = entries.some(([k]) => k.toLowerCase() === "kty");
    const out: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      if (UNSAFE_OBJECT_KEYS.has(k)) continue;
      const redacted =
        isSensitiveJsonKey(k, isJwkObj) && v !== null && v !== undefined
          ? typeof v === "string" && isAlreadyRedactedValue(v)
            ? v
            : placeholderForKey(k)
          : redactJsonValue(v, depth + 1);
      Object.defineProperty(out, k, {
        value: redacted,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  }
  return String(value);
}
