/**
 * Sigil SDK exception hierarchy.
 *
 * Mirrors sigil-py's `sigil/errors.py` so the two SDKs raise the same error
 * taxonomy for the same conditions:
 *
 *   SigilDeniedError            — a tool call was denied (scope, revocation, verdict)
 *   SigilUnreachableDeniedError — denied specifically because sigil-core was
 *                                 unreachable and fail_mode="closed"
 *   SigilTransportError         — HTTP call failed at the transport level (no response)
 *   SigilApiError               — server responded with an unexpected status / non-JSON body
 */

/**
 * Thrown when sigil-core (or the local biscuit verifier) denies a tool call.
 */
export class SigilDeniedError extends Error {
  /** Machine-readable denial code (e.g. "tool_not_in_scope", "agent_revoked"). */
  public readonly deniedReason: string;
  /** The fully-qualified tool name that was denied ("namespace.name"). */
  public readonly toolName: string;
  /** The task ID under which the denial occurred. */
  public readonly taskId: string;

  constructor(deniedReason: string, toolName: string, taskId: string) {
    super(`Sigil denied tool "${toolName}" in task "${taskId}": ${deniedReason}`);
    this.name = "SigilDeniedError";
    this.deniedReason = deniedReason;
    this.toolName = toolName;
    this.taskId = taskId;
    // Restore the prototype chain when targeting ES5-compatible runtimes.
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown when sigil-core is unreachable and `fail_mode="closed"`.
 *
 * The SDK could not complete a preflight (or log-batch) call and is enforcing
 * the closed-failure policy. Overflow events are written to the disk overflow
 * directory (Pass 2) for later replay.
 */
export class SigilUnreachableDeniedError extends SigilDeniedError {
  constructor(toolName: string, taskId: string) {
    // deniedReason MUST match the overflow-event reason ("sigil_unreachable")
    // and the Python SDK, so callers and the persisted record agree.
    super("sigil_unreachable", toolName, taskId);
    this.name = "SigilUnreachableDeniedError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * SG-6 (ENT-86c): denial reasons that mean the agent has been CONTAINED by the
 * cascade-revocation pipeline. These are TERMINAL — the agent's session content
 * keys are quarantined / crypto-erased server-side, so every subsequent governed
 * call for this agent keeps being denied. Retrying only hammers a permanently-
 * denying endpoint. Keep in sync with shared/sigilreason and the sigil-py SDK.
 */
export const TERMINAL_QUARANTINE_REASONS: ReadonlySet<string> = new Set([
  "agent_quarantined",
  "agent_revoked_anomaly",
]);

/**
 * Thrown when a tool call is denied because the agent has been contained by SG-6
 * cascade revocation (`deniedReason` in {@link TERMINAL_QUARANTINE_REASONS}).
 *
 * Extends {@link SigilDeniedError} so existing `instanceof SigilDeniedError`
 * handlers still catch it, but it is a distinct, TERMINAL type: a retry/backoff
 * wrapper should recognise it and stop re-issuing the call (and typically halt
 * the agent), because the containment is server-side and permanent.
 */
export class AgentQuarantinedError extends SigilDeniedError {
  constructor(deniedReason: string, toolName: string, taskId: string) {
    super(deniedReason, toolName, taskId);
    this.name = "AgentQuarantinedError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown when an HTTP call to sigil-core fails at the transport level —
 * connection refused, timeout, DNS failure: no HTTP response was received.
 *
 * The governance flow (Pass 2) catches this and applies fail-mode logic:
 * `closed` → SigilUnreachableDeniedError; `open` → allow (dev/degraded only).
 */
export class SigilTransportError extends Error {
  /** HTTP method of the failed request (e.g. "POST"). */
  public readonly method: string;
  /** Full URL of the failed request. */
  public readonly url: string;

  constructor(message: string, opts: { method?: string; url?: string } = {}) {
    super(message);
    this.name = "SigilTransportError";
    this.method = opts.method ?? "";
    this.url = opts.url ?? "";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown when sigil-core returns an unexpected HTTP status code, or a success
 * status with a body that is not valid JSON (e.g. a WAF/nginx HTML intercept).
 *
 * Distinct from SigilTransportError: the request reached the server and got a
 * response, but the response was not the expected success shape.
 */
export class SigilApiError extends Error {
  /** HTTP status code returned by sigil-core (0 if unknown). */
  public readonly statusCode: number;

  constructor(message: string, opts: { statusCode?: number } = {}) {
    super(message);
    this.name = "SigilApiError";
    this.statusCode = opts.statusCode ?? 0;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * SG-7 (ENT-94c): thrown when token issuance is rejected because the agent's
 * credential is no longer valid — it has been ROTATED past its grace window or
 * has EXPIRED under enforcement. sigil-core returns HTTP 422 with
 * `code === "credential_rejected"`.
 *
 * Extends {@link SigilApiError} so existing `instanceof SigilApiError` handlers
 * keep working, but it is a distinct, TERMINAL type: retrying with the same
 * `serviceAccountId`/credential keeps being rejected. The operator must obtain the
 * newly-rotated credential and reconfigure the client. A retry/backoff wrapper
 * should recognise it and stop. Mirrors sigil-py's `CredentialRotatedError`.
 */
export class CredentialRotatedError extends SigilApiError {
  constructor(message: string, opts: { statusCode?: number } = {}) {
    super(message, opts);
    this.name = "CredentialRotatedError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
