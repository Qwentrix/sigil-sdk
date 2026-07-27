/**
 * DLP redaction pipeline for PII/PHI/secret scrubbing before audit emission.
 *
 * Faithful port of sigil-py's `sigil/redaction.py`.
 *
 * args_hash vs args_redacted contract:
 *
 *   argsHash(args) is computed over the ORIGINAL, unredacted CANONICAL JSON of
 *   the tool arguments. It is sent to sigil-core in preflight and log-batch so
 *   the server can verify argument integrity without storing sensitive data.
 *   The canonical form sorts object keys (matching Python's
 *   json.dumps(sort_keys=True)) so the Python and TypeScript SDKs produce the
 *   SAME hash for the same arguments.
 *
 *   redactArgs(args) produces the human-readable audit copy, replacing
 *   sensitive leaf strings with typed placeholders (<PII:SSN>, <PII:EMAIL>, …).
 *
 * The SDK MUST compute argsHash(originalArgs) BEFORE redacting, and pass both
 * values separately — hashing the redacted copy breaks server-side integrity
 * verification. `redactArgs` returns both, computing the hash over the original.
 */
import { createHash } from "crypto";

/** DLP classifier categories supported in v1 (mirror redaction.py CLASSIFIER_LABELS). */
export type DlpCategory = "SSN" | "EMAIL" | "PHONE" | "CREDIT_CARD" | "SECRET" | "IP_ADDRESS";

/** Placeholder label inserted into redacted output for each classifier. */
const CLASSIFIER_LABELS: Record<DlpCategory, string> = {
  SSN: "<PII:SSN>",
  EMAIL: "<PII:EMAIL>",
  PHONE: "<PII:PHONE>",
  CREDIT_CARD: "<PII:CC>",
  SECRET: "<PII:SECRET>",
  IP_ADDRESS: "<PII:IP_ADDRESS>",
};

/** Result of redacting a tool-argument object. */
export interface RedactionResult {
  /** Copy of the input with sensitive string content replaced by placeholders. */
  redacted: Record<string, unknown>;
  /** SHA-256 hex of the canonical JSON of the ORIGINAL (pre-redaction) args. */
  argsHash: string;
}

// ────────────────────────────────────────────────────────────────────────────
// DLP regex patterns — applied in declaration order (mirror redaction.py)
// ────────────────────────────────────────────────────────────────────────────

// Social Security Number: NNN-NN-NNNN (dashes required — distinguishes from CC).
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;

// Email address.
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

// US phone number: optional +1 country code, 10 digits with common separators.
const PHONE_RE = /(?<!\d)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)/g;

// Credit card: grouped 4-4-4-{1,4} with space/hyphen separators, OR compact 13-16 digits.
const CC_RE = /\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,4}|\d{13,16})\b/g;

// AWS access key ID: well-known 4-char prefix + 16 uppercase alphanumerics.
const AWS_KEY_RE = /(?:AKIA|ASIA|AROA|AIPA|AIDA|AIFA)[A-Z0-9]{16}/g;

// Bearer token in an Authorization header value.
// NOTE: the `\-` inside [A-Za-z0-9\-._~+/=] is NOT a useless escape — it sits
// between `9` (0x39) and `.` (0x2E); unescaped, `9-.` would form an invalid
// (descending) range and throw. Do not "clean up" these backslashes.
const BEARER_RE = /Bearer\s+[A-Za-z0-9\-._~+/=]{20,}/gi;

// API key assignments: api_key=VALUE, api-key: VALUE, apikey=VALUE.
// (Same `\-` caveat as BEARER_RE applies to the value charset below.)
const API_KEY_RE = /api[_-]?key\s*[:=]\s*[A-Za-z0-9\-._~+/=]{16,}/gi;

// IP address — IPv4 (strict octet validation) and common IPv6 forms.
const IP_RE = new RegExp(
  "(?:" +
    // IPv4: four octets of 0-255 separated by dots.
    "\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}" +
    "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b" +
    "|" +
    // IPv6 full form: eight groups of 1-4 hex digits.
    "(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}" +
    "|" +
    // IPv6 compressed with :: (zero or more groups on each side).
    "(?:[0-9A-Fa-f]{1,4}:)*::(?:(?:[0-9A-Fa-f]{1,4}:)*[0-9A-Fa-f]{0,4})?" +
    ")",
  "g",
);

/**
 * Apply the full DLP regex pipeline to a single string value.
 * Patterns are applied in order; once a span is replaced the placeholder text
 * is not re-scanned by subsequent patterns.
 */
function redactStr(text: string): string {
  return text
    .replace(SSN_RE, CLASSIFIER_LABELS.SSN)
    .replace(EMAIL_RE, CLASSIFIER_LABELS.EMAIL)
    .replace(PHONE_RE, CLASSIFIER_LABELS.PHONE)
    .replace(CC_RE, CLASSIFIER_LABELS.CREDIT_CARD)
    .replace(AWS_KEY_RE, CLASSIFIER_LABELS.SECRET)
    .replace(BEARER_RE, CLASSIFIER_LABELS.SECRET)
    .replace(API_KEY_RE, CLASSIFIER_LABELS.SECRET)
    .replace(IP_RE, CLASSIFIER_LABELS.IP_ADDRESS);
}

// ────────────────────────────────────────────────────────────────────────────
// Public API
// ────────────────────────────────────────────────────────────────────────────

/**
 * Serialize `obj` to canonical JSON (object keys sorted recursively, no extra
 * whitespace) — matches Python's json.dumps(sort_keys=True, separators=(",",":")).
 * Arrays preserve element order; only object keys are sorted.
 */
export function canonicalJson(obj: unknown): string {
  return JSON.stringify(sortKeys(obj));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeys);
  }
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    // Null-prototype output so a "__proto__" key (present as an own property on
    // JSON.parse'd input) is written as a plain own property instead of invoking
    // the Object.prototype __proto__ setter — which would silently drop it from
    // the canonical JSON (and therefore from args_hash), evading the audit trail.
    const out = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(src).sort()) {
      out[key] = sortKeys(src[key]);
    }
    return out;
  }
  return value;
}

/**
 * SHA-256 hex digest of the canonical JSON of `args`.
 *
 * ALWAYS pass the ORIGINAL, unredacted args. Passing the redacted copy produces
 * a different hash that does not match the server's integrity check.
 */
export function argsHash(args: unknown): string {
  return createHash("sha256").update(canonicalJson(args), "utf8").digest("hex");
}

/**
 * Recursively replace PII/secret leaves with typed placeholders.
 * Recurses into object values and array items; string leaves are scanned by the
 * DLP pipeline; other values pass through unchanged.
 */
export function redact(obj: unknown): unknown {
  if (typeof obj === "string") return redactStr(obj);
  if (Array.isArray(obj)) return obj.map(redact);
  if (obj !== null && typeof obj === "object") {
    const src = obj as Record<string, unknown>;
    // Null-prototype output — see sortKeys() for why (keeps "__proto__"-keyed
    // values as own properties so they appear in args_redacted).
    const out = Object.create(null) as Record<string, unknown>;
    for (const [k, v] of Object.entries(src)) out[k] = redact(v);
    return out;
  }
  return obj;
}

/**
 * Like {@link redact} but falls back to replacing ALL string values with
 * "<REDACTED>" if the DLP pipeline throws — guarantees no sensitive data leaks
 * to audit logs even if a classifier misbehaves (fail-closed).
 */
export function redactSafe(args: Record<string, unknown>): Record<string, unknown> {
  try {
    const result = redact(args);
    if (result !== null && typeof result === "object" && !Array.isArray(result)) {
      return result as Record<string, unknown>;
    }
    return fallbackRedact(args);
  } catch {
    return fallbackRedact(args);
  }
}

function fallbackRedact(args: Record<string, unknown>): Record<string, unknown> {
  return fallbackRedactValue(args) as Record<string, unknown>;
}

/** Recursively replace every string leaf with "<REDACTED>" (fail-closed fallback). */
function fallbackRedactValue(value: unknown): unknown {
  if (typeof value === "string") return "<REDACTED>";
  if (Array.isArray(value)) return value.map(fallbackRedactValue);
  if (value !== null && typeof value === "object") {
    const out = Object.create(null) as Record<string, unknown>;
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = fallbackRedactValue(v);
    }
    return out;
  }
  return value;
}

/**
 * Redact `args` and return both the redacted copy and the pre-redaction hash.
 * Primary entry point used by the instrumented wrappers (Pass 2) before sending
 * the audit envelope to sigil-core. The hash is over the ORIGINAL args.
 */
export function redactArgs(args: Record<string, unknown>): RedactionResult {
  const hash = argsHash(args);
  // Use redactSafe (not redact) so a DLP-pipeline exception falls back to
  // "<REDACTED>" rather than propagating with the raw args in the stack frame.
  const redacted = redactSafe(args);
  return { redacted, argsHash: hash };
}

/** @deprecated Use {@link argsHash}. Retained for the legacy runner. */
export function hashArgs(args: Record<string, unknown>): string {
  return argsHash(args);
}
