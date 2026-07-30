/**
 * SigilClient — HTTP transport + task lifecycle for sigil-core.
 *
 * Faithful port of sigil-py's `sigil/client.py` (with `_buffer`, `_overflow`,
 * `_subscriber` wired in). TypeScript is async-native, so the governance flow
 * has a single async path (no sync/async split).
 *
 * Server contract (INTERNAL routes, scope sigil:sdk_call):
 *   POST /internal/v1/sigil/tokens/issue        → 201 {grant_id, biscuit_token, revocation_id, expires_at}
 *   POST /internal/v1/sigil/toolgate/preflight   → 200 {verdict, denied_reason?, required_role?}
 *   POST /internal/v1/sigil/toolgate/log-batch   → 202 {accepted}
 * Headers: X-Internal-Service-Token, X-Internal-Service-Account, X-Tenant-ID
 *   (+ X-Sigil-Agent-ID on the rate-limited /toolgate/* group).
 *
 * Security notes:
 *   - internalToken (SIGIL_SDK_TOKEN) is NEVER logged or put in error messages.
 *   - biscuit tokens are never written to SDK logs, disk overflow files, or audit
 *     events; they are transmitted to sigil-core only in the preflight request
 *     body, per the wire protocol.
 *   - raw tool arguments are never sent to sigil-core; only args_hash (SHA-256 of
 *     the canonical JSON of the original args) is transmitted.
 */
import { Agent, type Dispatcher } from "undici";
import { randomUUID } from "crypto";
import { LogBuffer, Flusher } from "./buffer.js";
import { OverflowWriter } from "./overflow.js";
import { RevocationSubscriber } from "./subscriber.js";
import { SigilTransportError, SigilApiError, CredentialRotatedError } from "./errors.js";
import { verifyLocal } from "./verify.js";
import { currentTask } from "./context.js";
import { setBiscuitToken } from "./internal.js";

/** Maximum number of events accepted by sigil-core per log-batch call. */
const MAX_BATCH_SIZE = 100;

// ────────────────────────────────────────────────────────────────────────────
// Public types
// ────────────────────────────────────────────────────────────────────────────

/** One audit event buffered for the log-batch endpoint (docs/protocol.md §4.1). */
export interface AuditEvent {
  agent_id: string;
  task_id: string;
  tool_name: string;
  tool_namespace: string;
  args_hash: string;
  latency_ms: number;
  outcome: string;
  risk_tier: string;
  denied_reason?: string;
  args_redacted?: unknown;
  fail_open?: boolean;
  /** ENT-82: revocation_id of the one-shot single-use grant this approved call ran under. */
  approval_grant_id?: string;
  /** SG-5: base-2 Shannon entropy of the prompt text (0 for non-LLM tool calls). */
  prompt_entropy: number;
}

/** SigilClient configuration. Every field falls back to an env var, then a default. */
export interface SigilClientConfig {
  /** sigil-core base URL. Env: SIGIL_CORE_URL (default http://sigil-core:8120). */
  baseUrl?: string;
  /** Internal service auth token. Env: SIGIL_SDK_TOKEN (required; never logged). */
  internalToken?: string;
  /** Service-account identity sent as X-Internal-Service-Account. Env: SIGIL_SERVICE_ACCOUNT. */
  serviceAccount?: string;
  /** Owning tenant UUID. Env: SIGIL_TENANT_ID. */
  tenantId?: string;
  /** Agent UUID. Env: SIGIL_AGENT_ID. */
  agentId?: string;
  /** Active service-account UUID. Env: SIGIL_SERVICE_ACCOUNT_ID. */
  serviceAccountId?: string;
  /** Fail mode. Env: SIGIL_FAIL_MODE (default "closed"). */
  failMode?: "closed" | "open";
  /** Biscuit verify keyring (kid → 32-byte ed25519 pubkey). Env: SIGIL_BISCUIT_PUBKEYS/PUBKEY. */
  biscuitKeyring?: Record<string, Uint8Array>;
  /** Active kid for kid-less token verification. Env: SIGIL_BISCUIT_ACTIVE_KID. */
  activeKid?: string;
  /** Per-request timeout in ms. Env: SIGIL_TIMEOUT_MS (default 5000). */
  timeoutMs?: number;
  /**
   * ENT-81/SG-4 approval gate: max time to block polling a HIGH/CRITICAL tool call's
   * approval before failing closed ("approval_timeout"). Env: SIGIL_APPROVAL_TIMEOUT_MS
   * (default 300000). This local bound is authoritative; the server-sent expires_at is advisory.
   */
  approvalTimeoutMs?: number;
  /** Interval between approval-status polls in ms. Env: SIGIL_APPROVAL_POLL_INTERVAL_MS (default 2000). */
  approvalPollIntervalMs?: number;
  /**
   * SG-7 (ENT-94c): warn (once per distinct expiry) when a token-issue response's agent-credential
   * `credential_expires_at` is within this many ms, so the operator can rotate before it stops
   * working. Env: SIGIL_CREDENTIAL_NEAR_EXPIRY_MS (default 604800000 = 7 days).
   */
  credentialNearExpiryMs?: number;
  /** Disk overflow directory. Env: SIGIL_OVERFLOW_DIR (default ~/.sigil/overflow). */
  overflowDir?: string;
  /** Redis URL for the kill-switch subscriber. Env: SIGIL_REDIS_URL (subscriber off if unset). */
  redisUrl?: string;
  /** Custom undici dispatcher (dependency injection for tests). */
  dispatcher?: Dispatcher;
}

/** Parameters for {@link SigilClient.issueToken}. */
export interface IssueTokenParams {
  agentId: string;
  serviceAccountId: string;
  taskId: string;
  toolAllowlist: string[];
  ttlSeconds: number;
  attenuationRoot?: string;
}

/** Response from the token-issue endpoint. */
export interface IssueTokenResponse {
  grant_id: string;
  biscuit_token: string;
  revocation_id: string;
  /** The TASK TOKEN's expiry (TTL-based). */
  expires_at: string;
  /**
   * SG-7 (ENT-94c): the agent CREDENTIAL's effective "valid until" — its expires_at, or the grace
   * deadline if accepted during a rollover. Present only when the server's credential-lifecycle
   * feature is enabled and the credential carries an expiry. Used for near-expiry warnings.
   */
  credential_expires_at?: string;
}

/** Parameters for {@link SigilClient.preflight}. */
export interface PreflightParams {
  token: string;
  toolNamespace: string;
  toolName: string;
  argsHash: string;
  agentId?: string;
  taskId?: string;
}

/** Response from the toolgate preflight endpoint. */
export interface PreflightResponse {
  verdict?: string;
  denied_reason?: string;
  required_role?: string;
  /** ENT-81/SG-4: present when verdict === "approve" and the gate was opened. */
  approval_id?: string;
  /** ENT-81/SG-4: RFC3339 server-side approval deadline (advisory to the SDK). */
  expires_at?: string;
}

/** Options for {@link SigilClient.task}. */
export interface TaskOptions {
  agentId?: string;
  serviceAccountId?: string;
  ttlSeconds?: number;
}

// ────────────────────────────────────────────────────────────────────────────
// Keyring env parsing
// ────────────────────────────────────────────────────────────────────────────

function addKey(keyring: Record<string, Uint8Array>, kid: string, b64: string): void {
  const bytes = new Uint8Array(Buffer.from(b64, "base64"));
  if (bytes.length !== 32) {
    // eslint-disable-next-line no-console
    console.warn(
      `sigil: biscuit pubkey for kid "${kid}" decoded to ${bytes.length} bytes ` +
        "(expected 32); key ignored.",
    );
    return;
  }
  keyring[kid] = bytes;
}

function parseBiscuitKeyringFromEnv(): Record<string, Uint8Array> {
  // Null-prototype object so a kid named "__proto__" becomes a plain own
  // property (no setter) and "constructor" is not an inherited member.
  const keyring = Object.create(null) as Record<string, Uint8Array>;
  const pubkeysJson = process.env["SIGIL_BISCUIT_PUBKEYS"];
  if (pubkeysJson) {
    try {
      const raw = JSON.parse(pubkeysJson) as Record<string, string>;
      for (const [kid, b64] of Object.entries(raw)) addKey(keyring, kid, b64);
    } catch {
      // A misconfigured pubkey env is a fail-closed condition (empty keyring →
      // every tool call denied token_invalid); warn so it is diagnosable.
      // eslint-disable-next-line no-console
      console.warn(
        "sigil: SIGIL_BISCUIT_PUBKEYS is set but contains invalid JSON; " +
          "biscuit keyring from env is empty — pass biscuitKeyring in config or fix the env var.",
      );
    }
  }
  const singleKey = process.env["SIGIL_BISCUIT_PUBKEY"];
  const singleKid = process.env["SIGIL_BISCUIT_KID"];
  if (singleKey && singleKid && !Object.prototype.hasOwnProperty.call(keyring, singleKid)) {
    addKey(keyring, singleKid, singleKey);
  }
  return keyring;
}

// ────────────────────────────────────────────────────────────────────────────
// SigilTaskContext
// ────────────────────────────────────────────────────────────────────────────

/**
 * A single agent task. Open it and run work inside it with:
 *
 * ```ts
 * await client.task(["zep.search", "memory.store"]).run(async () => {
 *   const hits = await search({ query: "Q4 revenue" }); // an instrumentedTool
 * });
 * ```
 *
 * On `run()` the context issues a task-scoped biscuit token, installs itself as
 * the current task (AsyncLocalStorage) so instrumented tools find it, executes
 * the callback, and flushes buffered audit events on exit (including on error).
 *
 * The biscuit token is deliberately NOT exposed publicly; use `taskId` for
 * correlation. Do not share one context across concurrent `run()` calls.
 */
export class SigilTaskContext {
  private _taskId: string | null = null;
  private _effectiveTools: string[] = [];
  private readonly _effectiveAgentId: string;

  constructor(
    private readonly _client: SigilClient,
    private readonly toolAllowlist: string[],
    agentIdOverride: string | undefined,
    private readonly saIdOverride: string | undefined,
    private readonly ttlSeconds: number,
  ) {
    // The effective agent for this task = per-task override ?? client default.
    // Decorators use this for the revocation check, audit attribution, and the
    // preflight body so they always match the agent fact in the issued biscuit.
    this._effectiveAgentId = agentIdOverride ?? _client.agentId;
  }

  /** UUID of the open task, or null before `run()`. */
  get taskId(): string | null {
    return this._taskId;
  }

  /** @internal — used by decorators; must never be logged. */
  get client(): SigilClient {
    return this._client;
  }

  /** @internal — effective agent id for this task (override ?? client default). */
  get effectiveAgentId(): string {
    return this._effectiveAgentId;
  }

  /** @internal — effective tools warmed from the issued token. */
  get effectiveTools(): string[] {
    return this._effectiveTools;
  }

  /**
   * Open the task, run `fn` within its governance context, then flush audit
   * events. Returns `fn`'s result; re-throws any error after flushing.
   */
  async run<T>(fn: () => T | Promise<T>): Promise<T> {
    const saId = this.saIdOverride ?? this._client.serviceAccountId;
    const taskId = randomUUID();
    this._taskId = taskId;

    const resp = await this._client.issueToken({
      agentId: this._effectiveAgentId,
      serviceAccountId: saId,
      taskId,
      toolAllowlist: this.toolAllowlist,
      ttlSeconds: this.ttlSeconds,
    });
    // The token lives only in the module-private WeakMap (internal.ts) so it is
    // not reachable via any property of the exported SigilTaskContext.
    setBiscuitToken(this, resp.biscuit_token);

    // Warm the effective tool set via local verification. With no keyring we
    // cannot verify — per-call verifyLocal then denies each tool with
    // token_invalid, the correct fail-closed behaviour for a misconfigured SDK.
    if (Object.keys(this._client.biscuitKeyring).length > 0) {
      const vr = verifyLocal(resp.biscuit_token, this._client.biscuitKeyring, {
        activeKid: this._client.activeKid || undefined,
      });
      this._effectiveTools = vr.ok ? vr.effectiveTools : [];
    } else {
      this._effectiveTools = [...this.toolAllowlist];
    }

    try {
      return await currentTask.run(this, async () => fn());
    } finally {
      // Best-effort drain of buffered audit events for this task.
      try {
        await this._client.flush();
      } catch {
        /* swallow — never mask the callback's result/error */
      }
    }
  }
}

// ────────────────────────────────────────────────────────────────────────────
// SigilClient
// ────────────────────────────────────────────────────────────────────────────

export class SigilClient {
  readonly baseUrl: string;
  readonly serviceAccount: string;
  readonly tenantId: string;
  readonly agentId: string;
  readonly serviceAccountId: string;
  readonly failMode: "closed" | "open";
  readonly biscuitKeyring: Record<string, Uint8Array>;
  readonly activeKid: string;
  readonly timeoutMs: number;
  readonly approvalTimeoutMs: number;
  readonly approvalPollIntervalMs: number;
  readonly credentialNearExpiryMs: number;

  // SG-7 (ENT-94c): distinct credential expiries already warned about (dedup near-expiry logs).
  private readonly credentialNearExpiryWarned = new Set<string>();
  // NEVER expose — the internalauth service credential.
  private readonly internalToken: string;
  private readonly dispatcher: Dispatcher;
  private readonly ownsDispatcher: boolean;

  private readonly logBuffer: LogBuffer;
  private readonly overflow: OverflowWriter;
  private readonly flusher: Flusher;
  private readonly subscriber: RevocationSubscriber | null;
  private closed = false;

  constructor(config: SigilClientConfig = {}) {
    this.baseUrl = (
      config.baseUrl ||
      process.env["SIGIL_CORE_URL"] ||
      "http://sigil-core:8120"
    ).replace(/\/+$/, "");
    this.internalToken = config.internalToken || process.env["SIGIL_SDK_TOKEN"] || "";
    // Default is the "sigil-python-sdk" account because that is the ONLY SDK
    // service account currently registered in sigil-core's INTERNAL_SERVICE_ACCOUNTS.
    // Defaulting to an unregistered "sigil-node-sdk" would make every request 401
    // until that account is provisioned in compose (a backend change out of ENT-78
    // scope). Once a dedicated node-sdk account exists, set SIGIL_SERVICE_ACCOUNT
    // (or the serviceAccount config) to it for a distinct audit identity.
    const serviceAccountExplicit =
      config.serviceAccount || process.env["SIGIL_SERVICE_ACCOUNT"] || "";
    this.serviceAccount = serviceAccountExplicit || "sigil-python-sdk";
    this.tenantId = config.tenantId || process.env["SIGIL_TENANT_ID"] || "";
    this.agentId = config.agentId || process.env["SIGIL_AGENT_ID"] || "";
    this.serviceAccountId =
      config.serviceAccountId || process.env["SIGIL_SERVICE_ACCOUNT_ID"] || "";
    this.failMode = (config.failMode || process.env["SIGIL_FAIL_MODE"] || "closed") as
      | "closed"
      | "open";
    this.biscuitKeyring = config.biscuitKeyring ?? parseBiscuitKeyringFromEnv();
    this.activeKid = config.activeKid || process.env["SIGIL_BISCUIT_ACTIVE_KID"] || "";
    const envTimeout = process.env["SIGIL_TIMEOUT_MS"];
    this.timeoutMs = config.timeoutMs ?? (envTimeout ? parseInt(envTimeout, 10) : 5000);
    const envApTimeout = process.env["SIGIL_APPROVAL_TIMEOUT_MS"];
    this.approvalTimeoutMs =
      config.approvalTimeoutMs ?? (envApTimeout ? parseInt(envApTimeout, 10) : 300000);
    const envApInterval = process.env["SIGIL_APPROVAL_POLL_INTERVAL_MS"];
    this.approvalPollIntervalMs =
      config.approvalPollIntervalMs ?? (envApInterval ? parseInt(envApInterval, 10) : 2000);
    const envNearExpiry = process.env["SIGIL_CREDENTIAL_NEAR_EXPIRY_MS"];
    // Use Number() rather than parseInt(): parseInt("1e9") is 1 (silent truncation), which would
    // quietly suppress every near-expiry warning. Number("1e9") is 1e9; a non-numeric string is
    // NaN, caught by the finite check below and surfaced as a construction error (fail-safe).
    this.credentialNearExpiryMs =
      config.credentialNearExpiryMs ?? (envNearExpiry ? Number(envNearExpiry) : 604800000);

    if (this.failMode !== "closed" && this.failMode !== "open") {
      throw new Error('SigilClient: failMode must be "closed" or "open"');
    }
    // Number.isFinite rejects NaN AND Infinity — either would make the poll loop never
    // time out (a hung, ungated tool call).
    if (!Number.isFinite(this.approvalTimeoutMs) || this.approvalTimeoutMs <= 0) {
      throw new Error("SigilClient: approvalTimeoutMs must be a finite number > 0");
    }
    if (!Number.isFinite(this.approvalPollIntervalMs) || this.approvalPollIntervalMs <= 0) {
      throw new Error("SigilClient: approvalPollIntervalMs must be a finite number > 0");
    }
    if (!Number.isFinite(this.credentialNearExpiryMs) || this.credentialNearExpiryMs < 0) {
      throw new Error("SigilClient: credentialNearExpiryMs must be a finite number >= 0");
    }
    if (!this.internalToken) {
      throw new Error(
        "SigilClient: internalToken is required. Pass it directly or set SIGIL_SDK_TOKEN.",
      );
    }

    // Warn on plaintext HTTP to a non-loopback host.
    try {
      const u = new URL(this.baseUrl);
      if (u.protocol === "http:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1") {
        // eslint-disable-next-line no-console
        console.warn(
          `sigil: baseUrl ${this.baseUrl} uses http:// with a non-localhost host; use https:// in production.`,
        );
      }
    } catch {
      /* invalid URL surfaces on first request */
    }

    if (this.failMode === "open") {
      // eslint-disable-next-line no-console
      console.warn(
        "sigil: failMode='open' — tool calls will be ALLOWED when sigil-core is unreachable. " +
          "This is a DEVELOPMENT-ONLY setting. NEVER deploy in production.",
      );
    }

    if (!serviceAccountExplicit) {
      // eslint-disable-next-line no-console
      console.warn(
        "sigil: serviceAccount defaulted to 'sigil-python-sdk' (the only account currently " +
          "registered in sigil-core). Set SIGIL_SERVICE_ACCOUNT once a dedicated node-sdk " +
          "account is provisioned so audit records attribute this SDK correctly.",
      );
    }

    if (config.dispatcher) {
      this.dispatcher = config.dispatcher;
      this.ownsDispatcher = false;
    } else {
      this.dispatcher = new Agent({
        headersTimeout: this.timeoutMs,
        bodyTimeout: this.timeoutMs,
      });
      this.ownsDispatcher = true;
    }

    // Audit pipeline.
    this.logBuffer = new LogBuffer();
    this.overflow = new OverflowWriter(config.overflowDir, this.agentId);
    this.flusher = new Flusher(this.logBuffer, this, this.overflow);
    this.flusher.start();

    // Kill-switch subscriber — only when a Redis URL and tenant are configured.
    const redisUrl = config.redisUrl || process.env["SIGIL_REDIS_URL"] || "";
    if (redisUrl && this.tenantId) {
      this.subscriber = new RevocationSubscriber(this.tenantId, this.agentId, redisUrl);
      void this.subscriber.start();
    } else {
      this.subscriber = null;
    }
  }

  // ── Lifecycle ──────────────────────────────────────────────────────────────

  /** Stop background work and do a final synchronous flush. Idempotent. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.subscriber?.stop();
    this.flusher.stop();
    try {
      await this.flusher.flushAll();
    } catch {
      // eslint-disable-next-line no-console
      console.warn("sigil: final flush on close() raised; some events may be lost");
    }
    if (this.ownsDispatcher) {
      try {
        await this.dispatcher.close();
      } catch {
        /* ignore */
      }
    }
  }

  // ── Revocation (used by decorators) ─────────────────────────────────────────

  /** True if `agentId`/`taskId` is revoked. No network; false if subscriber off. */
  isRevoked(agentId: string, taskId: string | undefined): boolean {
    return this.subscriber?.isRevoked(agentId, taskId) ?? false;
  }

  /** @internal — buffer one audit event for the background flusher. */
  pushAudit(event: AuditEvent): void {
    this.logBuffer.push(event);
  }

  /** @internal — write one event straight to disk overflow (fail-closed denials). */
  overflowWrite(event: AuditEvent): void {
    this.overflow.write(event);
  }

  /** @internal — drain buffered audit events now (task exit). */
  async flush(): Promise<void> {
    await this.flusher.flushAll();
  }

  // ── Header helpers ──────────────────────────────────────────────────────────

  private baseHeaders(): Record<string, string> {
    return {
      "content-type": "application/json",
      "x-internal-service-token": this.internalToken,
      "x-internal-service-account": this.serviceAccount,
      "x-tenant-id": this.tenantId,
    };
  }

  private toolgateHeaders(agentId?: string): Record<string, string> {
    const h = this.baseHeaders();
    const id = agentId || this.agentId;
    if (id) h["x-sigil-agent-id"] = id;
    return h;
  }

  private async post(
    path: string,
    headers: Record<string, string>,
    body: unknown,
  ): Promise<{ statusCode: number; text: string }> {
    let res: Dispatcher.ResponseData;
    try {
      res = await this.dispatcher.request({
        origin: this.baseUrl,
        path,
        method: "POST",
        headers,
        body: JSON.stringify(body),
        headersTimeout: this.timeoutMs,
        bodyTimeout: this.timeoutMs,
      });
    } catch (e) {
      throw new SigilTransportError("transport error reaching sigil-core", {
        method: "POST",
        url: `${this.baseUrl}${path}`,
      });
    }
    // The bodyTimeout (and any mid-stream reset) fires here, not on request().
    // Route a body-read failure through the same fail-mode path as a connect
    // failure so it never escapes governanceCheck as a raw undici error.
    let text: string;
    try {
      text = await res.body.text();
    } catch (e) {
      throw new SigilTransportError("transport error reading sigil-core response body", {
        method: "POST",
        url: `${this.baseUrl}${path}`,
      });
    }
    return { statusCode: res.statusCode, text };
  }

  private async get(
    path: string,
    headers: Record<string, string>,
  ): Promise<{ statusCode: number; text: string }> {
    let res: Dispatcher.ResponseData;
    try {
      res = await this.dispatcher.request({
        origin: this.baseUrl,
        path,
        method: "GET",
        headers,
        headersTimeout: this.timeoutMs,
        bodyTimeout: this.timeoutMs,
      });
    } catch (e) {
      throw new SigilTransportError("transport error reaching sigil-core", {
        method: "GET",
        url: `${this.baseUrl}${path}`,
      });
    }
    let text: string;
    try {
      text = await res.body.text();
    } catch (e) {
      throw new SigilTransportError("transport error reading sigil-core response body", {
        method: "GET",
        url: `${this.baseUrl}${path}`,
      });
    }
    return { statusCode: res.statusCode, text };
  }

  // ── Endpoints ───────────────────────────────────────────────────────────────

  /** POST /internal/v1/sigil/tokens/issue → 201. */
  async issueToken(params: IssueTokenParams): Promise<IssueTokenResponse> {
    const body: Record<string, unknown> = {
      agent_id: params.agentId,
      service_account_id: params.serviceAccountId,
      task_id: params.taskId,
      tool_allowlist: params.toolAllowlist,
      ttl_seconds: params.ttlSeconds,
    };
    if (params.attenuationRoot !== undefined) body["attenuation_root"] = params.attenuationRoot;

    const { statusCode, text } = await this.post(
      "/internal/v1/sigil/tokens/issue",
      this.baseHeaders(),
      body,
    );
    if (statusCode !== 201) {
      // SG-7 (ENT-94c): a 422 with code="credential_rejected" means the agent's credential has
      // been rotated past its grace window or expired under enforcement. Surface a distinct
      // TERMINAL error so retry wrappers stop and the operator rotates the config.
      if (statusCode === 422) {
        let code: unknown;
        try {
          code = (JSON.parse(text) as { code?: unknown }).code;
        } catch {
          /* not JSON — fall through to the generic error */
        }
        if (code === "credential_rejected") {
          throw new CredentialRotatedError(
            "issueToken: credential rejected — it has been rotated or expired; obtain the new " +
              "serviceAccountId/credential and reconfigure the client",
            { statusCode },
          );
        }
      }
      throw new SigilApiError(`issueToken: expected 201, got ${statusCode}`, { statusCode });
    }
    const result = this.parseJson<IssueTokenResponse>(text, statusCode, "issueToken");
    this.warnIfCredentialNearExpiry(result);
    return result;
  }

  /**
   * SG-7 (ENT-94c): emit a one-time console.warn per distinct credential expiry when a token-issue
   * response's `credential_expires_at` is within `credentialNearExpiryMs`. Best-effort and
   * non-fatal — a missing/malformed field is silently ignored so a governed call is never broken.
   */
  private warnIfCredentialNearExpiry(result: IssueTokenResponse): void {
    const raw = result.credential_expires_at;
    if (!raw || this.credentialNearExpiryWarned.has(raw)) return;
    const expiresMs = Date.parse(raw);
    if (Number.isNaN(expiresMs)) return;
    const msLeft = expiresMs - Date.now();
    if (msLeft <= this.credentialNearExpiryMs) {
      this.credentialNearExpiryWarned.add(raw);
      // Log the normalized (re-serialized) timestamp, never the raw server string, so a
      // rogue/MITM'd sigil-core cannot inject newlines/escape sequences into the log line.
      // Clamp days-left at 0: an already-expired credential (accepted in observe mode) must not
      // print a misleading negative "days left".
      const daysLeft = Math.max(0, msLeft / 86_400_000);
      // eslint-disable-next-line no-console
      console.warn(
        `sigil: agent credential is near expiry (valid until ${new Date(expiresMs).toISOString()}, ` +
          `~${daysLeft.toFixed(1)} days left); rotate the credential before it stops working.`,
      );
    }
  }

  /** POST /internal/v1/sigil/toolgate/preflight → 200. */
  async preflight(params: PreflightParams): Promise<PreflightResponse> {
    const body: Record<string, unknown> = {
      token: params.token,
      tool_namespace: params.toolNamespace,
      tool_name: params.toolName,
      args_hash: params.argsHash,
    };
    const effectiveAgent = params.agentId || this.agentId;
    if (effectiveAgent) body["agent_id"] = effectiveAgent;
    if (params.taskId) body["task_id"] = params.taskId;

    const { statusCode, text } = await this.post(
      "/internal/v1/sigil/toolgate/preflight",
      this.toolgateHeaders(params.agentId),
      body,
    );
    if (statusCode !== 200) {
      throw new SigilApiError(`preflight: expected 200, got ${statusCode}`, { statusCode });
    }
    return this.parseJson<PreflightResponse>(text, statusCode, "preflight");
  }

  /**
   * GET /internal/v1/sigil/toolgate/approval/:id → 200 {status}. ENT-81/SG-4.
   *
   * Polls a pending approval's status. The tenant is derived server-side from
   * sigil-core's verified context (this SDK's scoped token), so a caller can only
   * read approvals in its own tenant. Any non-200 (incl. 404 for an unknown /
   * cross-tenant id) throws SigilApiError; transport failures throw
   * SigilTransportError. Callers MUST fail closed (deny) on either.
   */
  async approvalStatus(approvalId: string): Promise<string> {
    const { statusCode, text } = await this.get(
      `/internal/v1/sigil/toolgate/approval/${encodeURIComponent(approvalId)}`,
      this.toolgateHeaders(),
    );
    if (statusCode !== 200) {
      throw new SigilApiError(`approvalStatus: expected 200, got ${statusCode}`, { statusCode });
    }
    const parsed = this.parseJson<{ status?: string }>(text, statusCode, "approvalStatus");
    const status = parsed.status ?? "";
    if (!status) {
      // A missing/empty status must fail fast (→ fail-closed deny at the poll site)
      // rather than looking like "pending" and stalling the poll for the full timeout.
      throw new SigilApiError("approvalStatus: response missing 'status' field", { statusCode });
    }
    return status;
  }

  /**
   * POST /internal/v1/sigil/toolgate/approval/:id/redeem → 200
   * {one_shot_token, revocation_id, expires_at, tool_name}. ENT-82/SG-4.
   *
   * Call exactly once after {@link approvalStatus} returns "approved". sigil-core derives
   * the approved tool + agent from the approval record (never from this call), verifies
   * `token` authorizes that tool and belongs to that agent, and atomically consumes a
   * single-use nonce before minting the one-shot token. The `revocation_id` is proof the
   * call ran under a fresh, human-approved, single-use grant.
   *
   * Throws {@link SigilApiError} on any non-200 (409 = already redeemed; the `statusCode`
   * distinguishes it) or {@link SigilTransportError} on network failure. The caller MUST
   * fail closed on either.
   */
  async redeemApproval(approvalId: string, token: string): Promise<Record<string, unknown>> {
    const { statusCode, text } = await this.post(
      `/internal/v1/sigil/toolgate/approval/${encodeURIComponent(approvalId)}/redeem`,
      this.toolgateHeaders(),
      { token },
    );
    if (statusCode !== 200) {
      throw new SigilApiError(`redeemApproval: expected 200, got ${statusCode}`, { statusCode });
    }
    const parsed = this.parseJson<{ revocation_id?: string }>(text, statusCode, "redeemApproval");
    if (!parsed.revocation_id) {
      throw new SigilApiError("redeemApproval: response missing 'revocation_id'", { statusCode });
    }
    return parsed as Record<string, unknown>;
  }

  /** POST /internal/v1/sigil/toolgate/log-batch → 202. */
  async logBatch(events: AuditEvent[]): Promise<{ accepted: number }> {
    if (events.length > MAX_BATCH_SIZE) {
      throw new Error(
        `logBatch: batch size ${events.length} exceeds the maximum of ${MAX_BATCH_SIZE} events per call`,
      );
    }
    const { statusCode, text } = await this.post(
      "/internal/v1/sigil/toolgate/log-batch",
      this.toolgateHeaders(),
      { events },
    );
    if (statusCode !== 202) {
      throw new SigilApiError(`logBatch: expected 202, got ${statusCode}`, { statusCode });
    }
    return this.parseJson<{ accepted: number }>(text, statusCode, "logBatch");
  }

  /** Returns a `SigilTaskContext` for the given tool allowlist. Use `.run(fn)`. */
  task(toolAllowlist: string[], opts: TaskOptions = {}): SigilTaskContext {
    return new SigilTaskContext(
      this,
      toolAllowlist,
      opts.agentId,
      opts.serviceAccountId,
      opts.ttlSeconds ?? 3600,
    );
  }

  private parseJson<T>(text: string, statusCode: number, op: string): T {
    try {
      return JSON.parse(text) as T;
    } catch {
      // A success status with a non-JSON body (WAF/nginx HTML) → SigilApiError so
      // it routes through the fail-mode path instead of escaping as a parse error.
      throw new SigilApiError(`${op}: response body is not valid JSON (status=${statusCode})`, {
        statusCode,
      });
    }
  }
}
