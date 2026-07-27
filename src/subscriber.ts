/**
 * Redis kill-switch subscriber (OPTIONAL dependency).
 *
 * Faithful port of sigil-py's `sigil/_subscriber.py`.
 *
 * Subscribes to the per-tenant channel `drm:revocation-events:{tenantId}` and
 * maintains a thread-safe in-memory revocation registry keyed by agent_id or
 * task_id. Decorators check `client.isRevoked(agentId, taskId)` before every
 * tool call — no network round-trip required.
 *
 * Optional dependency: `ioredis` must be installed. If SIGIL_REDIS_URL is unset
 * or `ioredis` is not importable, the subscriber simply does not start and the
 * SDK continues to work normally (fail-mode governs tool calls in the absence
 * of a live revocation signal). ioredis is loaded via a runtime dynamic import
 * so it is NOT a hard dependency of the package.
 */

// Channel prefix — matches drm-service stream_writer.go DefaultRevocationChannel
// plus the :{tenantID} suffix added by PublishRevocation.
const CHANNEL_PREFIX = "drm:revocation-events";

// Cap the revocation registry to prevent unbounded memory growth if the channel
// is flooded. Oldest entries are evicted FIFO (Map preserves insertion order).
const REVOKED_MAX = 10_000;

interface RevocationPayload {
  scope?: string;
  reason?: string;
  agent_id?: string;
  task_id?: string;
  tenant_id?: string;
}

export class RevocationSubscriber {
  private readonly channel: string;
  private readonly revoked = new Map<string, string>();
  private stopped = false;
  // Typed as unknown because ioredis is an optional, dynamically-imported dep.
  private redis: { disconnect: () => void } | null = null;

  constructor(
    private readonly tenantId: string,
    private readonly agentId: string,
    private readonly redisUrl: string,
  ) {
    this.channel = `${CHANNEL_PREFIX}:${tenantId}`;
  }

  /**
   * Connect to Redis and subscribe. Best-effort: on any failure (ioredis not
   * installed, connection refused) it logs and no-ops. Safe to call fire-and-
   * forget from the client constructor.
   */
  async start(): Promise<void> {
    let RedisCtor: new (url: string, opts?: unknown) => IoredisLike;
    try {
      // Variable specifier keeps ioredis out of the static dependency graph so
      // tsc does not require its types and bundlers do not force-include it.
      const specifier = "ioredis";
      const mod = (await import(specifier)) as { default?: unknown } & Record<string, unknown>;
      RedisCtor = (mod.default ?? mod) as new (url: string, opts?: unknown) => IoredisLike;
    } catch {
      // eslint-disable-next-line no-console
      console.info(
        "sigil: 'ioredis' not installed — kill-switch subscriber disabled. " +
          "Install it to enable sub-second revocation: npm install ioredis",
      );
      return;
    }

    if (this.stopped) return;

    try {
      const redis = new RedisCtor(this.redisUrl, {
        // Cap reconnection backoff at 30 s, retry forever (matches Python).
        retryStrategy: (times: number) => Math.min(times * 500, 30_000),
        maxRetriesPerRequest: null,
        lazyConnect: false,
      });
      this.redis = redis;
      // stop() may have fired during the dynamic import / construction above and
      // seen this.redis === null; re-check so we don't leave a live subscription
      // dangling past shutdown.
      if (this.stopped) {
        redis.disconnect();
        this.redis = null;
        return;
      }
      // Never let a Redis connection error crash the host application.
      redis.on("error", () => {
        /* swallow — retryStrategy handles reconnection */
      });
      redis.on("message", (_channel: string, message: string) => {
        try {
          this.apply(JSON.parse(message) as RevocationPayload);
        } catch {
          // ignore malformed messages
        }
      });
      await redis.subscribe(this.channel);
    } catch {
      // Connection/subscribe failed — leave subscriber inert.
    }
  }

  /** Disconnect the subscriber. */
  stop(): void {
    this.stopped = true;
    try {
      this.redis?.disconnect();
    } catch {
      /* ignore */
    }
    this.redis = null;
  }

  /** True if `agentId` or `taskId` appears in the revocation registry. */
  isRevoked(agentId: string, taskId: string | undefined): boolean {
    if (agentId && this.revoked.has(agentId)) return true;
    return !!(taskId && this.revoked.has(taskId));
  }

  private setRevoked(key: string, reason: string): void {
    this.revoked.set(key, reason);
    // Evict oldest entries FIFO once over cap.
    while (this.revoked.size > REVOKED_MAX) {
      const oldest = this.revoked.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.revoked.delete(oldest);
    }
  }

  /**
   * Parse a RevocationPayload and update the in-memory registry.
   *
   * Scope semantics (mirror the RevocationPayload struct in stream_writer.go):
   *   "tenant"          — revoke all agents under this tenant (flag our own).
   *   "agent"           — revoke a specific agent; recorded only if it is OURS.
   *   "task" / "single" — revoke a task; recorded only if it belongs to OUR agent.
   *
   * Tenant guard: a non-empty payload tenant_id must match ours (absent is
   * allowed for backward compat). Self-agent filter: this SDK only records
   * revocations for its OWN agent so a flood of foreign-agent revocations
   * cannot FIFO-evict our own revocation from the bounded registry.
   */
  private apply(payload: RevocationPayload): void {
    const scope = payload.scope ?? "";
    const reason = payload.reason || "agent_revoked";
    const paId = payload.agent_id ?? "";
    const ptId = payload.task_id ?? "";
    const pTenant = payload.tenant_id ?? "";

    const tenantOk = !pTenant || pTenant === this.tenantId;

    if (scope === "tenant") {
      if (pTenant === this.tenantId && this.agentId) {
        this.setRevoked(this.agentId, reason);
      }
    } else if (scope === "agent") {
      if (paId === this.agentId && tenantOk) {
        this.setRevoked(paId, reason);
      }
    } else if (scope === "task" || scope === "single") {
      if (tenantOk && paId === this.agentId && ptId) {
        this.setRevoked(ptId, reason);
      }
      // Also revoke the agent to cease all active work.
      if (tenantOk && paId === this.agentId) {
        this.setRevoked(paId, reason);
      }
    }
  }
}

/** Minimal structural type for the ioredis client surface we use. */
interface IoredisLike {
  on(event: "error", cb: () => void): void;
  on(event: "message", cb: (channel: string, message: string) => void): void;
  subscribe(channel: string): Promise<unknown>;
  disconnect(): void;
}
