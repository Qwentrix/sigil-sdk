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
} from "./errors.js";
import { argsHash, redactSafe } from "./redaction.js";
import { verifyLocal } from "./verify.js";
import { getBiscuitToken } from "./internal.js";

const HIGH_RISK_TIERS = new Set<string>(["high", "critical"]);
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
}

// ────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ────────────────────────────────────────────────────────────────────────────

function rawArgs(args: unknown[]): Record<string, unknown> {
  // JS has no kwargs; mirror the Python {"args": [...], "kwargs": {}} shape so
  // the args_hash is stable and comparable within the SDK.
  return { args, kwargs: {} };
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
  extra: { deniedReason?: string; argsRedacted?: unknown; failOpen?: boolean } = {},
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
  };
  if (extra.deniedReason !== undefined) ev.denied_reason = extra.deniedReason;
  if (extra.argsRedacted !== undefined) ev.args_redacted = extra.argsRedacted;
  if (extra.failOpen) ev.fail_open = true;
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
 * Governance steps 2-4. Returns the fail_open flag (true only when sigil-core is
 * unreachable and failMode="open"). Raises SigilDeniedError / SigilUnreachable-
 * DeniedError on any denial.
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
): Promise<boolean> {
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
        throw new SigilDeniedError(reason, toolFqn, taskId);
      } else if (v === "approve") {
        // v1: approval gates are v2 — treat approve as deny.
        client.pushAudit(
          makeEvent(agentId, taskId, toolFqn, namespace, ah, 0, "denied", riskTier, {
            deniedReason: "approval_required",
            argsRedacted,
          }),
        );
        throw new SigilDeniedError("approval_required", toolFqn, taskId);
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
        // Widen beyond transport: an API error (503/429/500) is also treated as
        // unreachable and routed through the fail-mode path.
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
        throw e;
      }
    }
  }
  return failOpen;
}

/**
 * Execute `fn`, time it, and emit exactly one audit event (try/finally so an
 * error from `fn` produces outcome="error" instead of a dropped event).
 */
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
): Promise<T> {
  const t0 = Date.now();
  let outcome = "allowed";
  try {
    return await fn();
  } catch (e) {
    outcome = "error";
    throw e;
  } finally {
    const latencyMs = Date.now() - t0;
    client.pushAudit(
      makeEvent(agentId, taskId, toolFqn, namespace, ah, latencyMs, outcome, riskTier, {
        argsRedacted,
        failOpen,
      }),
    );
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

    const failOpen = await governanceCheck(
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

    const failOpen = await governanceCheck(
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
    );
  };
}
