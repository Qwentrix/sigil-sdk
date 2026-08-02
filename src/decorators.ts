/**
 * Instrumentation wrappers for AI-agent tools and LLM calls.
 *
 * Faithful port of sigil-py's `sigil/decorators.py`. Each call through an
 * instrumented function runs the full governance flow:
 *
 *   1. Require an active SigilTaskContext (from AsyncLocalStorage).
 *   2. Revocation check — consult the in-memory kill-switch registry; no network.
 *   3. Local verify — verifyLocal(biscuitToken, keyring, {requiredTool, ...}) in
 *      <1 ms. Denial → SigilDeniedError with the verify reason.
 *   4. Preflight (riskTier in {"high","critical"} only) — HTTP call to sigil-core.
 *      Unreachable → fail-mode logic (closed → SigilUnreachableDeniedError +
 *      overflow write; open → allow + fail_open banner event).
 *   5. Execute the wrapped function.
 *   6. Buffer an audit event (args_hash over UNREDACTED args; args_redacted for
 *      instrumentedLlm). Emitted in try/finally so an error from `fn` produces an
 *      outcome="error" event instead of being dropped.
 *
 * TypeScript is async-native, so there is a single async path (no sync/async
 * split as in Python). `instrumentedTool` returns a wrapped async function that
 * must be called INSIDE `client.task([...]).run(async () => { ... })`.
 *
 * @example
 * ```ts
 * const search = instrumentedTool("zep", "search", async (q: string) => [...], {
 *   riskTier: "low",
 * });
 * await client.task(["zep.search"]).run(async () => {
 *   const hits = await search("Q4 revenue");
 * });
 * ```
 */
import type { SigilClient, SigilTaskContext, AuditEvent } from "./client.js";
import { currentTask } from "./context.js";
import {
  SigilDeniedError,
  SigilUnreachableDeniedError,
  SigilTransportError,
  SigilApiError,
  AgentQuarantinedError,
  TERMINAL_QUARANTINE_REASONS,
} from "./errors.js";
import { argsHash, redactSafe } from "./redaction.js";
import { verifyLocal } from "./verify.js";
import { getBiscuitToken } from "./internal.js";
import { PROMPT_LOG_KIND, type PromptLogEvent } from "./buffer.js";
import { performance } from "node:perf_hooks";
import { createHash } from "crypto";

const HIGH_RISK_TIERS = new Set<string>(["high", "critical"]);

// Terminal approval statuses from intelligent-automation (via sigil-core's proxy).
const APPROVAL_TERMINAL = new Set<string>(["approved", "rejected", "expired"]);

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * ENT-81/SG-4: block-poll a pending approval until it resolves, times out, or the
 * status endpoint becomes unreachable. Returns one of:
 *   "approved" | "rejected" | "expired" | "timeout" | "unavailable".
 *
 * Every non-"approved" outcome is a FAIL-CLOSED denial at the call site. A status
 * poll that fails (transport / API error) is deliberately NOT routed through the
 * client failMode — an approval-gated call must never proceed ungoverned when the
 * decision cannot be confirmed. The local approvalTimeoutMs is the authoritative
 * bound; the server-sent expires_at is advisory (#307).
 */
async function pollApproval(client: SigilClient, approvalId: string): Promise<string> {
  // Monotonic clock (unaffected by NTP/DST jumps) so the deadline can neither be
  // shortened (false timeout) nor extended by a wall-clock adjustment mid-poll.
  const deadline = performance.now() + client.approvalTimeoutMs;
  for (;;) {
    let status: string;
    try {
      status = await client.approvalStatus(approvalId);
    } catch {
      // Do NOT apply failMode here — an approval-gated call must never proceed
      // ungoverned. ANY error (transport, API, or unexpected) fails closed.
      return "unavailable";
    }
    if (APPROVAL_TERMINAL.has(status)) return status;
    const remaining = deadline - performance.now();
    if (remaining <= 0) return "timeout";
    // Cap the sleep to the time left so a poll interval larger than the remaining
    // window cannot push the actual wait past approvalTimeoutMs.
    await sleep(Math.min(client.approvalPollIntervalMs, remaining));
  }
}
const VALID_RISK_TIERS = new Set<string>(["low", "med", "high", "critical"]);

/** Risk classification for an instrumented tool/LLM call. */
export type RiskTier = "low" | "med" | "high" | "critical";

/** Options for {@link instrumentedTool}. */
export interface InstrumentedToolOptions {
  /** Risk tier — "low" (default), "med", "high", "critical". */
  riskTier?: RiskTier;
}

/** Options for {@link instrumentedLlm}. */
export interface InstrumentedLlmOptions {
  /** Risk tier (default "low"). */
  riskTier?: RiskTier;
  /**
   * Concrete model id for the SG-9 prompt-log row (e.g. "gpt-4o"). When omitted, the SDK
   * derives it best-effort from the call's `model` argument, then the result object's
   * `.model`, then falls back to the tool `name`.
   */
  model?: string;
}

// ────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ────────────────────────────────────────────────────────────────────────────

function rawArgs(args: unknown[]): Record<string, unknown> {
  // JS has no kwargs; mirror the Python {"args": [...], "kwargs": {}} shape so
  // the args_hash is stable and comparable within the SDK.
  return { args, kwargs: {} };
}

/**
 * Extract the prompt text from the arguments of an instrumented LLM call so that
 * entropy is computed correctly regardless of calling convention.
 *
 * Handles three common LLM SDK styles:
 *   (a) Single positional string: `chat("hello")` → returns args[0].
 *   (b) Messages array: `chat([{role:"user", content:"hello"}])` → joins string
 *       `content` fields with a newline separator.
 *   (c) Options object with a `prompt`, `input`, or `content` string property:
 *       `chat({prompt: "hello"})` → returns that property's value.
 *
 * Never throws. Returns "" for any unrecognised shape so entropy gracefully falls
 * back to 0 rather than crashing the governed call.
 */
function extractPromptText(args: unknown[]): string {
  try {
    const first = args[0];
    if (typeof first === "string") {
      return first;
    }
    if (Array.isArray(first)) {
      // Messages-array style: [{role: "user", content: "..."}, ...]
      // Join all string `content` fields; skip anything non-string (tool result buffers etc.).
      const parts: string[] = [];
      for (const msg of first) {
        if (msg !== null && typeof msg === "object" && "content" in msg) {
          const c = (msg as Record<string, unknown>)["content"];
          if (typeof c === "string") parts.push(c);
        }
      }
      return parts.join("\n");
    }
    if (first !== null && typeof first === "object") {
      // Options-object style: {prompt: "..."} or {input: "..."} or {content: "..."}
      const obj = first as Record<string, unknown>;
      for (const key of ["prompt", "input", "content"] as const) {
        if (typeof obj[key] === "string") return obj[key] as string;
      }
    }
  } catch {
    // Never propagate extraction errors into the governed call path.
  }
  return "";
}

/**
 * Compute base-2 Shannon entropy over the character frequency distribution of
 * `text`. Empty or all-whitespace input returns 0. Used by instrumentedLlm to
 * surface prompt complexity in the audit event (SG-5).
 *
 * @example
 * shannonEntropy("")        // → 0
 * shannonEntropy("aaaa")    // → 0   (single symbol)
 * shannonEntropy("abcd")    // → 2   (four equally-likely symbols)
 */
export function shannonEntropy(text: string): number {
  const stripped = text.trim();
  if (!stripped) return 0;
  // Spread into an array to iterate Unicode code points (not UTF-16 code units),
  // matching Python's len() / iteration behaviour for non-BMP characters (e.g. emoji).
  const chars = [...stripped];
  const len = chars.length;
  const freq = new Map<string, number>();
  for (const ch of chars) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let h = 0;
  for (const count of freq.values()) {
    const p = count / len;
    h -= p * Math.log2(p);
  }
  return h;
}

function makeEvent(
  agentId: string,
  taskId: string,
  toolFqn: string,
  namespace: string,
  ah: string,
  latencyMs: number,
  outcome: string,
  riskTier: string,
  extra: {
    deniedReason?: string;
    argsRedacted?: unknown;
    failOpen?: boolean;
    approvalGrantId?: string;
    promptEntropy?: number;
  } = {},
): AuditEvent {
  const ev: AuditEvent = {
    agent_id: agentId,
    task_id: taskId,
    tool_name: toolFqn,
    tool_namespace: namespace,
    args_hash: ah,
    latency_ms: latencyMs,
    outcome,
    risk_tier: riskTier,
    prompt_entropy: extra.promptEntropy ?? 0,
  };
  if (extra.deniedReason !== undefined) ev.denied_reason = extra.deniedReason;
  if (extra.argsRedacted !== undefined) ev.args_redacted = extra.argsRedacted;
  if (extra.failOpen) ev.fail_open = true;
  // ENT-82: revocation_id of the one-shot single-use grant this approved call ran under.
  if (extra.approvalGrantId) ev.approval_grant_id = extra.approvalGrantId;
  return ev;
}

function requireTask(toolFqn: string): SigilTaskContext {
  const task = currentTask.getStore();
  if (task === undefined) {
    // Absence of a task context is an SDK usage error; surface it as a uniform
    // SigilDeniedError with reason "no_task".
    throw new SigilDeniedError("no_task", toolFqn, "");
  }
  return task;
}

/**
 * Handle a transport/API error from preflight per fail-mode.
 * Returns true (fail_open) only when failMode="open"; otherwise raises
 * SigilUnreachableDeniedError after writing an overflow record.
 */
function handlePreflightUnreachable(
  client: SigilClient,
  toolFqn: string,
  namespace: string,
  ah: string,
  riskTier: string,
  agentId: string,
  taskId: string,
  argsRedacted: unknown,
): boolean {
  if (client.failMode === "closed") {
    client.overflowWrite(
      makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
        deniedReason: "sigil_unreachable",
        argsRedacted,
      }),
    );
    throw new SigilUnreachableDeniedError(toolFqn, taskId);
  }
  // failMode="open" — never the default; warn loudly.
  // eslint-disable-next-line no-console
  console.warn(
    `sigil FAIL-OPEN: sigil-core preflight error for '${toolFqn}' (taskId=${taskId}). ` +
      "Tool call is being ALLOWED. Do NOT use failMode='open' in production.",
  );
  return true;
}

/**
 * Governance steps 2-4. Returns `{ failOpen, approvalGrantId }`: failOpen is true only
 * when sigil-core is unreachable and failMode="open"; approvalGrantId is the one-shot
 * grant's revocation_id when an approval was redeemed (ENT-82), else undefined. Raises
 * SigilDeniedError / SigilUnreachableDeniedError on any denial.
 */
async function governanceCheck(
  task: SigilTaskContext,
  client: SigilClient,
  toolFqn: string,
  namespace: string,
  name: string,
  ah: string,
  riskTier: string,
  agentId: string,
  taskId: string,
  argsRedacted: unknown,
): Promise<{ failOpen: boolean; approvalGrantId?: string }> {
  // ── Step 2: revocation check (in-memory, no network) ──────────────────────
  if (client.isRevoked(agentId, taskId)) {
    client.pushAudit(
      makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
        deniedReason: "agent_revoked",
        argsRedacted,
      }),
    );
    throw new SigilDeniedError("agent_revoked", toolFqn, taskId);
  }

  // ── Step 3: local verify (<1 ms, no network) ──────────────────────────────
  const biscuit = getBiscuitToken(task);
  if (!biscuit) {
    throw new SigilDeniedError("token_invalid", toolFqn, taskId);
  }
  const vr = verifyLocal(biscuit, client.biscuitKeyring, {
    activeKid: client.activeKid || undefined,
    requiredTool: toolFqn,
    expectedTenant: client.tenantId || undefined,
  });
  if (!vr.ok) {
    const reason = vr.reason ?? "token_invalid";
    client.pushAudit(
      makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
        deniedReason: reason,
        argsRedacted,
      }),
    );
    throw new SigilDeniedError(reason, toolFqn, taskId);
  }

  // ── Step 4: preflight (high / critical only) ──────────────────────────────
  let failOpen = false;
  let approvalGrantId: string | undefined;
  // Tracks whether the preflight call itself returned. Only a failure BEFORE this point is
  // "preflight unreachable" (fail-mode-sensitive); a later error on the poll/redeem path is a
  // governed-call failure that must ALWAYS fail closed, never honour fail-mode=open.
  let preflightPassed = false;
  if (HIGH_RISK_TIERS.has(riskTier)) {
    try {
      const verdict = await client.preflight({
        token: biscuit,
        toolNamespace: namespace,
        toolName: name,
        argsHash: ah,
        agentId,
        taskId,
      });
      preflightPassed = true;
      // Null / empty / unknown verdict → fail closed (deny).
      const v = verdict.verdict || "deny";
      if (v === "deny") {
        const reason = verdict.denied_reason || "policy_deny";
        client.pushAudit(
          makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
            deniedReason: reason,
            argsRedacted,
          }),
        );
        // SG-6 (ENT-86c): a cascade-revocation containment surfaced on the preflight deny
        // path is TERMINAL — throw the distinct AgentQuarantinedError so a caller's
        // retry/backoff wrapper stops rather than hammering a permanently-denying endpoint.
        // Subclass of SigilDeniedError, so existing `instanceof SigilDeniedError` handlers
        // still catch it. Scope: preflight deny path only; a generic kill-switch revocation
        // (the in-memory subscriber above) is a separate signal that stays "agent_revoked".
        // Trim+lowercase before matching so a stray-cased/whitespaced server value still
        // classifies terminal (fail-safe: a miss only downgrades to the retryable base class —
        // it never turns a deny into an allow).
        if (TERMINAL_QUARANTINE_REASONS.has(reason.trim().toLowerCase())) {
          throw new AgentQuarantinedError(reason, toolFqn, taskId);
        }
        throw new SigilDeniedError(reason, toolFqn, taskId);
      } else if (v === "approve") {
        // ENT-81/SG-4: a HIGH/CRITICAL tool call needs human approval. sigil-core has
        // opened an intelligent-automation approval; block-poll its status until a
        // sigil_approver resolves it (or we time out / it becomes unreachable). Every
        // non-approved outcome is FAIL-CLOSED (deny).
        const approvalId = verdict.approval_id;
        if (!approvalId) {
          // approve verdict with no approval id → the gate could not be opened
          // server-side; fail closed.
          client.pushAudit(
            makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
              deniedReason: "approval_service_unavailable",
              argsRedacted,
            }),
          );
          throw new SigilDeniedError("approval_service_unavailable", toolFqn, taskId);
        }
        const outcome = await pollApproval(client, approvalId);
        if (outcome !== "approved") {
          const reason =
            outcome === "rejected"
              ? "approval_rejected"
              : outcome === "expired"
                ? "approval_expired"
                : outcome === "timeout"
                  ? "approval_timeout"
                  : "approval_service_unavailable";
          client.pushAudit(
            makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
              deniedReason: reason,
              argsRedacted,
            }),
          );
          throw new SigilDeniedError(reason, toolFqn, taskId);
        }
        // outcome === "approved": redeem once for a one-shot single-use grant (ENT-82).
        // Fail CLOSED on any redeem failure — a governed call must never proceed without a
        // confirmed single-use redemption. 409 → approval_replayed; else token_unavailable.
        try {
          const redeemResult = await client.redeemApproval(approvalId, biscuit);
          const rid = redeemResult.revocation_id;
          // Defence-in-depth: client.redeemApproval already throws on a missing grant id;
          // never proceed without proof of a single-use redemption.
          if (typeof rid !== "string" || !rid) {
            throw new SigilApiError("redeemApproval: missing revocation_id", { statusCode: 200 });
          }
          approvalGrantId = rid;
        } catch (e) {
          const reason =
            e instanceof SigilApiError && e.statusCode === 409
              ? "approval_replayed"
              : "approval_token_unavailable";
          client.pushAudit(
            makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
              deniedReason: reason,
              argsRedacted,
            }),
          );
          throw new SigilDeniedError(reason, toolFqn, taskId);
        }
      } else if (v !== "allow") {
        // Unknown verdict — fail closed.
        client.pushAudit(
          makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
            deniedReason: "unknown_verdict",
            argsRedacted,
          }),
        );
        throw new SigilDeniedError("unknown_verdict", toolFqn, taskId);
      }
      // v === "allow": fall through to execute.
    } catch (e) {
      if (e instanceof SigilDeniedError) throw e;
      if (e instanceof SigilTransportError || e instanceof SigilApiError) {
        if (!preflightPassed) {
          // The preflight call itself was unreachable (503/429/500/transport) — route
          // through the configured fail mode (open only in dev).
          failOpen = handlePreflightUnreachable(
            client,
            toolFqn,
            namespace,
            ah,
            riskTier,
            agentId,
            taskId,
            argsRedacted,
          );
        } else {
          // Defence-in-depth: preflight already succeeded, so this error came from the
          // poll/redeem path of a governed HIGH/CRITICAL call. It must NEVER be treated as
          // "preflight unreachable" / honour fail-mode=open — fail CLOSED (deny).
          client.pushAudit(
            makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
              deniedReason: "approval_token_unavailable",
              argsRedacted,
            }),
          );
          throw new SigilDeniedError("approval_token_unavailable", toolFqn, taskId);
        }
      } else {
        throw e;
      }
    }
  }
  return { failOpen, approvalGrantId };
}

/**
 * Execute `fn`, time it, and emit exactly one audit event (try/finally so an
 * error from `fn` produces outcome="error" instead of a dropped event).
 */
// ────────────────────────────────────────────────────────────────────────────
// SG-9 SP-1 (ENT-91): Task-Replay prompt-log lane (instrumentedLlm enrichment)
// ────────────────────────────────────────────────────────────────────────────

// Chars of the response kept in the DLP-scrubbed sample. Bounds the buffered/overflowed
// event size; the full response is never stored (only its hash + this redacted head).
const RESPONSE_SAMPLE_MAX = 2000;
// Chars of serialized prompt_redacted kept — bounds it the same way RESPONSE_SAMPLE_MAX bounds
// the response sample (one log-prompt is one DB row per LLM call).
const PROMPT_REDACTED_MAX = 4000;

/** Per-call inputs the prompt-log builder needs, captured by instrumentedLlm before execution. */
interface PromptLogCtx {
  namespace: string;
  toolName: string;
  explicitModel: string | undefined;
  promptText: string;
  promptRedacted: unknown;
  args: unknown[];
}

/** Best-effort string form of an LLM result for hashing + sampling. Never throws. */
function extractResponseText(result: unknown): string {
  if (result === null || result === undefined) return ""; // no response captured, not "null"/""
  try {
    const r = result as Record<string, unknown> | null;
    const choices = (r?.["choices"] ?? undefined) as unknown;
    if (Array.isArray(choices) && choices.length > 0) {
      const first = choices[0] as Record<string, unknown>;
      const msg = first?.["message"] as Record<string, unknown> | undefined;
      const content = msg?.["content"];
      if (typeof content === "string") return content;
      const textField = first?.["text"];
      if (typeof textField === "string") return textField;
    }
    if (typeof result === "string") return result;
  } catch {
    /* fall through to the generic stringifier */
  }
  try {
    return typeof result === "string" ? result : JSON.stringify(result) ?? "";
  } catch {
    return "";
  }
}

/** Best-effort [promptTokens, completionTokens] from an LLM result's `usage`. Never throws. */
function extractTokens(result: unknown): [number, number] {
  try {
    const usage = (result as Record<string, unknown> | null)?.["usage"] as
      | Record<string, unknown>
      | undefined;
    if (usage) {
      const g = (k: string): number => {
        const v = usage[k];
        return typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : 0;
      };
      return [g("prompt_tokens"), g("completion_tokens")];
    }
  } catch {
    /* ignore */
  }
  return [0, 0];
}

/** Scan the call args for an object carrying a string `model` (the near-universal LLM convention). */
function modelFromArgs(args: unknown[]): string | undefined {
  for (const a of args) {
    if (a !== null && typeof a === "object" && "model" in a) {
      const m = (a as Record<string, unknown>)["model"];
      if (typeof m === "string" && m) return m;
    }
  }
  return undefined;
}

/**
 * Resolve the concrete model id for the prompt-log row (never empty — the column is NOT NULL).
 * Precedence: explicit `options.model` > the call's `model` arg > the result object's `.model`
 * > the tool `name` as a coarse fallback.
 */
function resolveModel(
  explicit: string | undefined,
  toolName: string,
  args: unknown[],
  result: unknown,
): string {
  if (explicit) return explicit;
  const fromArgs = modelFromArgs(args);
  if (fromArgs) return fromArgs;
  const fromResult = (result as Record<string, unknown> | null)?.["model"];
  if (typeof fromResult === "string" && fromResult) return fromResult;
  return toolName;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Build the tagged prompt-log event for the buffer (hashes + DLP-redacted samples only). */
function buildPromptLogEvent(
  ctx: PromptLogCtx,
  taskId: string,
  agentId: string,
  result: unknown,
  latencyMs: number,
): PromptLogEvent {
  const responseText = extractResponseText(result);
  const [tokenIn, tokenOut] = extractTokens(result);
  // Redact a margin window BEFORE truncating so a DLP pattern straddling the cut is still
  // scrubbed (response_hash is over the full text; only this sample is bounded).
  const redactedSample = redactSafe({ text: responseText.slice(0, RESPONSE_SAMPLE_MAX * 2) });
  const sampleText = String(redactedSample["text"] ?? "").slice(0, RESPONSE_SAMPLE_MAX);
  // Bound prompt_redacted's serialized size (already DLP-scrubbed; just size-capped).
  let promptRedacted: unknown =
    ctx.promptRedacted !== null && typeof ctx.promptRedacted === "object"
      ? ctx.promptRedacted
      : { args: ctx.promptRedacted };
  const prJson = JSON.stringify(promptRedacted) ?? "";
  if (prJson.length > PROMPT_REDACTED_MAX) {
    promptRedacted = { _truncated: true, preview: prJson.slice(0, PROMPT_REDACTED_MAX) };
  }
  return {
    _sigilKind: PROMPT_LOG_KIND,
    task_id: taskId,
    agent_id: agentId,
    prompt_hash: sha256Hex(ctx.promptText),
    prompt_redacted: promptRedacted,
    response_hash: sha256Hex(responseText),
    response_sampled: { text: sampleText },
    model: resolveModel(ctx.explicitModel, ctx.toolName, ctx.args, result),
    model_provider: ctx.namespace,
    token_count_input: tokenIn,
    token_count_output: tokenOut,
    latency_ms: latencyMs,
  };
}

async function executeAudit<T>(
  fn: () => T | Promise<T>,
  client: SigilClient,
  agentId: string,
  taskId: string,
  toolFqn: string,
  namespace: string,
  ah: string,
  riskTier: string,
  failOpen: boolean,
  argsRedacted: unknown,
  approvalGrantId: string | undefined,
  promptEntropy = 0,
  promptLogCtx?: PromptLogCtx,
): Promise<T> {
  const t0 = performance.now();
  let outcome = "allowed";
  let result: T | undefined;
  try {
    result = await fn();
    return result;
  } catch (e) {
    outcome = "error";
    throw e;
  } finally {
    const latencyMs = Math.max(0, Math.round(performance.now() - t0));
    client.pushAudit(
      makeEvent(agentId, taskId, toolFqn, namespace, ah, latencyMs, outcome, riskTier, {
        argsRedacted,
        failOpen,
        approvalGrantId,
        promptEntropy,
      }),
    );
    // SG-9 SP-1: additive prompt-log lane for instrumentedLlm — enrichment on top of the
    // authoritative tool-invocation event above. Buffered (non-blocking, same durability:
    // overflow-backed + drained on close). Only on success (needs a real response) and
    // best-effort — a build failure never affects the governed call.
    if (promptLogCtx !== undefined && outcome === "allowed") {
      try {
        client.pushAudit(buildPromptLogEvent(promptLogCtx, taskId, agentId, result, latencyMs));
      } catch {
        /* enrichment lane — never propagate into the governed call */
      }
    }
  }
}

function validateRiskTier(fnName: string, riskTier: string): void {
  if (!VALID_RISK_TIERS.has(riskTier)) {
    throw new Error(
      `${fnName}: invalid riskTier "${riskTier}"; must be one of ` +
        `${[...VALID_RISK_TIERS].sort().join(", ")}`,
    );
  }
}

// ────────────────────────────────────────────────────────────────────────────
// Public wrappers
// ────────────────────────────────────────────────────────────────────────────

/**
 * Instrument a tool function with Sigil governance.
 *
 * @param namespace Tool namespace, e.g. "zep".
 * @param name      Tool name within the namespace, e.g. "search". Combined as
 *                  "namespace.name" for token-scope checks.
 * @param fn        The tool implementation (sync or async).
 * @param options   `{ riskTier }` — "low" (default) | "med" | "high" | "critical".
 *                  "high"/"critical" always trigger an HTTP preflight.
 * @throws Error at wrap time if riskTier is invalid (fails loudly, not at call time).
 * @returns An async function with the same arguments as `fn`; call it inside a
 *          `client.task([...]).run(...)`.
 */
export function instrumentedTool<A extends unknown[], R>(
  namespace: string,
  name: string,
  fn: (...args: A) => R | Promise<R>,
  options: InstrumentedToolOptions = {},
): (...args: A) => Promise<R> {
  const riskTier = options.riskTier ?? "low";
  validateRiskTier("instrumentedTool", riskTier);
  const toolFqn = `${namespace}.${name}`;

  return async (...args: A): Promise<R> => {
    const task = requireTask(toolFqn);
    const client = task.client;
    // Use the task's effective agent (per-task override ?? client default) so the
    // revocation check, audit attribution, and preflight body all match the
    // agent fact carried in this task's biscuit.
    const agentId = task.effectiveAgentId;
    const taskId = task.taskId ?? "";

    const ah = argsHash(rawArgs(args));

    const { failOpen, approvalGrantId } = await governanceCheck(
      task,
      client,
      toolFqn,
      namespace,
      name,
      ah,
      riskTier,
      agentId,
      taskId,
      undefined,
    );

    return executeAudit(
      () => fn(...args),
      client,
      agentId,
      taskId,
      toolFqn,
      namespace,
      ah,
      riskTier,
      failOpen,
      undefined,
      approvalGrantId,
    );
  };
}

/**
 * Instrument an LLM call with Sigil governance + DLP.
 *
 * Identical to {@link instrumentedTool} plus: a DLP-scrubbed `args_redacted`
 * copy is included in the audit event (PII → <PII:TYPE>), while `args_hash` is
 * still computed over the ORIGINAL, unredacted args.
 *
 * @param namespace Tool namespace, e.g. "openai".
 * @param name      Tool name, e.g. "chat".
 * @param fn        The LLM call implementation (sync or async).
 * @param options   `{ riskTier }` (default "low").
 */
export function instrumentedLlm<A extends unknown[], R>(
  namespace: string,
  name: string,
  fn: (...args: A) => R | Promise<R>,
  options: InstrumentedLlmOptions = {},
): (...args: A) => Promise<R> {
  const riskTier = options.riskTier ?? "low";
  validateRiskTier("instrumentedLlm", riskTier);
  const toolFqn = `${namespace}.${name}`;

  return async (...args: A): Promise<R> => {
    const task = requireTask(toolFqn);
    const client = task.client;
    // Use the task's effective agent (per-task override ?? client default) so the
    // revocation check, audit attribution, and preflight body all match the
    // agent fact carried in this task's biscuit.
    const agentId = task.effectiveAgentId;
    const taskId = task.taskId ?? "";

    const raw = rawArgs(args);
    const ah = argsHash(raw); // over UNREDACTED original
    const redacted = redactSafe(raw); // DLP-scrubbed copy for the audit log

    // SG-5: extract the prompt text using the robust helper (handles string,
    // messages-array, and options-object calling conventions) and compute entropy.
    // SG-9 SP-1: the same extracted text feeds the prompt-log lane below.
    const promptText = extractPromptText(args);
    const entropy = shannonEntropy(promptText);
    const promptLogCtx: PromptLogCtx = {
      namespace,
      toolName: name,
      explicitModel: options.model,
      promptText,
      promptRedacted: redacted,
      args,
    };

    const { failOpen, approvalGrantId } = await governanceCheck(
      task,
      client,
      toolFqn,
      namespace,
      name,
      ah,
      riskTier,
      agentId,
      taskId,
      redacted,
    );

    return executeAudit(
      () => fn(...args),
      client,
      agentId,
      taskId,
      toolFqn,
      namespace,
      ah,
      riskTier,
      failOpen,
      redacted,
      approvalGrantId,
      entropy,
      promptLogCtx,
    );
  };
}
