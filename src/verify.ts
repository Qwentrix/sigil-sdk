/**
 * Local biscuit token verification using JSON + ed25519 (tweetnacl).
 *
 * Implements the DRM biscuit wire-protocol defined in docs/protocol.md §2 and
 * mirrored exactly in the monorepo's shared/biscuit/biscuit.go +
 * services/drm-service/internal/services/biscuit_service.go and the Python SDK
 * (sigil-py sigil/verify.py). This is a faithful port of `verify_local`.
 *
 * Public API: `verifyLocal` — a sub-millisecond local verifier for the full
 * BiscuitToken format (the `v`/`blocks`/`kid` envelope). The Python SDK keeps a
 * legacy `verify_token` for the pre-BiscuitToken authority-block format; that
 * path is intentionally NOT ported here (the TS SDK only ever handles the
 * current BiscuitToken format).
 *
 * Wire format: base64url_nopad(json_bytes) "." base64url_nopad(ed25519_sig).
 */
import nacl from "tweetnacl";

const CHECK_EXPIRY_PREFIX = 'check if time($t), $t < ';

/** Decodes a base64url (no-padding / URL-safe) string into a Uint8Array. */
function b64urlDecode(input: string): Uint8Array {
  // Node's 'base64url' encoding handles the URL-safe alphabet and missing
  // padding transparently.
  return new Uint8Array(Buffer.from(input, "base64url"));
}

// ────────────────────────────────────────────────────────────────────────────
// BiscuitToken types — mirror Go shared/biscuit/biscuit.go
// ────────────────────────────────────────────────────────────────────────────

/** One authority or attenuation block in a BiscuitToken (JSON tags from biscuit.go). */
interface TokenBlock {
  facts: string[];
  checks: string[];
  rid: string;
  idx: number;
}

/** Machine-readable denial reason — matches the server's denied_reason vocabulary. */
export type VerifyReason =
  | "token_invalid"
  | "task_expired"
  | "tool_not_in_scope"
  | "tenant_mismatch";

/** Result of a local biscuit verification via {@link verifyLocal}. */
export interface VerifyResult {
  /** True if all checks passed; false on any failure. */
  ok: boolean;
  /** Intersection of tool facts across all blocks (attenuation shrinks scope). */
  effectiveTools: string[];
  /** `agent("<uuid>")` fact from the authority block, or undefined. */
  agentId?: string;
  /** `task("<uuid>")` fact from the authority block, or undefined. */
  taskId?: string;
  /** `tenant("<uuid>")` fact from the authority block, or undefined. */
  tenantId?: string;
  /** Earliest expiry across all blocks (most-restrictive wins), or undefined. */
  expiresAt?: Date;
  /** Denial reason when `ok=false`. */
  reason?: VerifyReason;
}

/** Options for {@link verifyLocal}. */
export interface VerifyLocalOptions {
  /**
   * When set, kid-less tokens (`kid===""`) are verified against ONLY
   * keyring[activeKid], matching the server's active-key-only fallback.
   * Without it, kid-less tokens fall back to trying ALL keys (dev / no-rotation).
   * A non-empty unknown kid always fails closed regardless.
   */
  activeKid?: string;
  /** If provided, the fully-qualified tool ("namespace.name") that must be in scope. */
  requiredTool?: string;
  /** If provided, the token's `tenant()` fact must match exactly. */
  expectedTenant?: string;
  /** Override the current time (for testing). Defaults to `new Date()`. */
  now?: Date;
}

// ────────────────────────────────────────────────────────────────────────────
// Internal BiscuitToken helpers (mirroring Go biscuit.go / biscuit_service.go)
// ────────────────────────────────────────────────────────────────────────────

/**
 * Return the RFC3339 expiry from a block's check strings, or undefined.
 * Unparseable timestamps are SKIPPED (not denied) — mirrors the Go verifier's
 * `continue` on parse error so tokens from older issuers aren't broken.
 *
 * NOTE: a block with NO expiry check yields undefined, and a token whose blocks
 * all lack an expiry check is accepted as non-expiring — by design, matching the
 * Go/Python verifiers. sigil-core's issueToken always emits an expiry from
 * ttl_seconds, so production tokens always carry one.
 */
function parseExpiryFromChecks(checks: string[]): Date | undefined {
  for (const check of checks) {
    if (check.startsWith(CHECK_EXPIRY_PREFIX)) {
      const raw = check.slice(CHECK_EXPIRY_PREFIX.length).replace(/^"|"$/g, "");
      const ms = Date.parse(raw);
      if (!Number.isNaN(ms)) {
        return new Date(ms);
      }
      // skip — mirror Go's continue on parse error
    }
  }
  return undefined;
}

/** Earliest expiry across ALL blocks (most-restrictive wins). */
function mostRestrictiveExpiry(blocks: TokenBlock[]): Date | undefined {
  let result: Date | undefined;
  for (const block of blocks) {
    const exp = parseExpiryFromChecks(block.checks);
    if (exp === undefined) continue;
    if (result === undefined || exp < result) result = exp;
  }
  return result;
}

/** Parse `tool("<name>")` facts and return the tool name strings. */
function extractToolNames(facts: string[]): string[] {
  const tools: string[] = [];
  for (const f of facts) {
    if (f.startsWith("tool(") && f.endsWith(")")) {
      const name = f.slice("tool(".length, -1).replace(/^"|"$/g, "");
      if (name) tools.push(name);
    }
  }
  return tools;
}

/** Extract (tenantId, agentId, taskId) from a block's fact list. */
function extractIdentity(facts: string[]): {
  tenantId?: string;
  agentId?: string;
  taskId?: string;
} {
  const out: { tenantId?: string; agentId?: string; taskId?: string } = {};
  for (const f of facts) {
    if (f.startsWith("tenant(") && f.endsWith(")")) {
      out.tenantId = f.slice("tenant(".length, -1).replace(/^"|"$/g, "");
    } else if (f.startsWith("agent(") && f.endsWith(")")) {
      out.agentId = f.slice("agent(".length, -1).replace(/^"|"$/g, "");
    } else if (f.startsWith("task(") && f.endsWith(")")) {
      out.taskId = f.slice("task(".length, -1).replace(/^"|"$/g, "");
    }
  }
  return out;
}

/**
 * Effective tool set = INTERSECTION of tool facts across all blocks.
 * Attenuation can only shrink scope: a tool present in block 0 but absent in
 * block 1 is NOT in the effective set.
 */
function computeEffectiveTools(blocks: TokenBlock[]): string[] {
  if (blocks.length === 0) return [];
  let effective = new Set(extractToolNames(blocks[0]!.facts));
  for (let i = 1; i < blocks.length; i++) {
    const next = new Set(extractToolNames(blocks[i]!.facts));
    effective = new Set([...effective].filter((t) => next.has(t)));
  }
  return [...effective];
}

// ────────────────────────────────────────────────────────────────────────────
// verifyLocal — the main sub-millisecond local verification path
// ────────────────────────────────────────────────────────────────────────────

/**
 * Verify a DRM biscuit token locally (<1 ms, no network).
 *
 * Verification order (mirrors Go ParseAndVerify + VerifyCapability and the
 * Python `verify_local`):
 *   1. Split on the first "." — exactly one separator required.
 *   2. base64url-decode both halves (raw / no-padding).
 *   3. JSON-parse the payload to extract `kid`; fail closed if unknown.
 *   4. Resolve the 32-byte ed25519 public key from `keyring` via `kid`.
 *   5. nacl.sign.detached.verify(payloadBytes, sig, pubkey) — fail closed on bad sig.
 *   6. Parse the BiscuitToken; fail if `blocks` is empty.
 *   7. Check expiry across ALL blocks (most-restrictive / earliest wins).
 *   8. Effective tools = INTERSECTION across all blocks.
 *   9. Check expectedTenant against the authority-block tenant fact.
 *  10. Check requiredTool is in the effective set.
 *
 * SEC-01 re-marshal NOT reproduced — why it is not needed here: the Go verifier
 * performs a canonical json.Marshal round-trip byte-comparison after signature
 * verification. That is intentionally NOT reproduced in the SDKs because
 * (1) authenticity is fully covered by the ed25519 signature over the raw
 * payload bytes — any byte-level change (including structurally-equivalent JSON
 * re-encodings) yields a different byte string that fails the signature check;
 * and (2) JS `JSON.stringify` cannot reproduce Go `encoding/json`'s
 * byte-identical output (field order, number formatting), so a byte comparison
 * would always fail for valid tokens. The re-marshal adds no security when the
 * signature already covers the byte stream.
 *
 * @param token   DRM biscuit wire-format token string.
 * @param keyring Mapping of key-id → 32-byte raw ed25519 public key.
 * @param opts    See {@link VerifyLocalOptions}.
 */
export function verifyLocal(
  token: string,
  keyring: Record<string, Uint8Array>,
  opts: VerifyLocalOptions = {},
): VerifyResult {
  const now = opts.now ?? new Date();
  const fail = (reason: VerifyReason, extra: Partial<VerifyResult> = {}): VerifyResult => ({
    ok: false,
    effectiveTools: [],
    reason,
    ...extra,
  });

  // ── Step 1: split on exactly one "." (SplitN(token, ".", 2)) ────────────────
  const dot = token.indexOf(".");
  if (dot <= 0 || dot >= token.length - 1) {
    return fail("token_invalid");
  }
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  // A second "." makes the signature segment ambiguous — reject.
  if (sigB64.includes(".")) {
    return fail("token_invalid");
  }

  // ── Step 2: base64url-decode both halves ────────────────────────────────────
  let payloadBytes: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    payloadBytes = b64urlDecode(payloadB64);
    sigBytes = b64urlDecode(sigB64);
  } catch {
    return fail("token_invalid");
  }

  // ── Step 3: JSON-parse payload to extract kid ───────────────────────────────
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(payloadBytes).toString("utf8"));
  } catch {
    return fail("token_invalid");
  }
  // `null`, a JSON scalar, or a JSON array are all valid JSON but not a token
  // envelope. Reject before dereferencing — `JSON.parse("null")` returns null,
  // and `null.kid` would throw a TypeError out of verifyLocal (before the
  // signature check), breaking the fail-closed error contract.
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return fail("token_invalid");
  }
  const raw = parsed as { kid?: unknown; blocks?: unknown };
  const kid = typeof raw.kid === "string" ? raw.kid : "";

  // ── Step 4: resolve verification key(s) from keyring ────────────────────────
  // Use own-property lookups so a crafted kid like "constructor" or "__proto__"
  // cannot resolve to an inherited Object.prototype member instead of a real key.
  const ownKey = (k: string): Uint8Array | undefined =>
    Object.prototype.hasOwnProperty.call(keyring, k) ? keyring[k] : undefined;

  let verifyKeys: Uint8Array[];
  if (kid) {
    const key = ownKey(kid);
    if (key === undefined) return fail("token_invalid");
    verifyKeys = [key];
  } else if (opts.activeKid !== undefined) {
    // Match the server authority — only the active key for kid-less tokens.
    const active = ownKey(opts.activeKid);
    if (active === undefined) return fail("token_invalid");
    verifyKeys = [active];
  } else {
    // No activeKid configured — try all keys (dev / no-rotation fallback only).
    verifyKeys = Object.values(keyring);
    if (verifyKeys.length === 0) return fail("token_invalid");
  }

  // ── Step 5: ed25519 signature verification over RAW payload bytes ────────────
  let verified = false;
  for (const key of verifyKeys) {
    try {
      if (key.length === 32 && nacl.sign.detached.verify(payloadBytes, sigBytes, key)) {
        verified = true;
        break;
      }
    } catch {
      // invalid key length or verify error — try the next key
    }
  }
  if (!verified) return fail("token_invalid");

  // ── Steps 6-11: parse the BiscuitToken structure and run the checks. ────────
  // Wrapped in try/catch so any malformed field (non-array blocks, wrong fact
  // types) fails CLOSED with token_invalid rather than throwing out of
  // verifyLocal — mirrors the Python verifier's defensive try/except.
  try {
    // ── Step 6: blocks must be a non-empty array ──────────────────────────────
    const rawBlocks = raw.blocks;
    if (!Array.isArray(rawBlocks) || rawBlocks.length === 0) {
      return fail("token_invalid");
    }
    const blocks: TokenBlock[] = rawBlocks.map((b: Partial<TokenBlock>, i: number) => ({
      facts: Array.isArray(b.facts) ? b.facts : [],
      checks: Array.isArray(b.checks) ? b.checks : [],
      rid: typeof b.rid === "string" ? b.rid : "",
      idx: typeof b.idx === "number" ? b.idx : i,
    }));

    // ── Step 7: expiry check across ALL blocks (most-restrictive) ─────────────
    const expiresAt = mostRestrictiveExpiry(blocks);
    if (expiresAt !== undefined && now >= expiresAt) {
      return fail("task_expired", { expiresAt });
    }

    // ── Step 8: effective tools = INTERSECTION across all blocks ──────────────
    const effectiveTools = computeEffectiveTools(blocks);

    // ── Step 9: identity facts from the authority block (block 0) ─────────────
    const { tenantId, agentId, taskId } = extractIdentity(blocks[0]!.facts);

    // ── Step 10: tenant guard ──────────────────────────────────────────────────
    if (opts.expectedTenant !== undefined && tenantId !== opts.expectedTenant) {
      return fail("tenant_mismatch", { agentId, taskId, tenantId, expiresAt });
    }

    // ── Step 11: required-tool scope check ─────────────────────────────────────
    if (opts.requiredTool !== undefined && !effectiveTools.includes(opts.requiredTool)) {
      return fail("tool_not_in_scope", { effectiveTools, agentId, taskId, tenantId, expiresAt });
    }

    return { ok: true, effectiveTools, agentId, taskId, tenantId, expiresAt };
  } catch {
    return fail("token_invalid");
  }
}
