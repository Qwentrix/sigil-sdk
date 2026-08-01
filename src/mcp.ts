/** MCP token-exchange result type, error types, and the cache key. */
import { SigilApiError } from "./errors.js";
import { DpopKey, athFor } from "./dpop.js";

const MAX_DESC = 256;

export class SigilTokenExchangeError extends SigilApiError {
  public readonly errorCode: string;
  public readonly errorDescription: string;
  constructor(errorCode: string, errorDescription = "", opts: { statusCode?: number } = {}) {
    super(`mcpToken: token exchange failed (${errorCode})`, opts);
    this.name = "SigilTokenExchangeError";
    this.errorCode = errorCode;
    this.errorDescription = (errorDescription || "").slice(0, MAX_DESC);
    // Restore the prototype chain (TS `extends Error` down-level bug) so `instanceof` works in
    // bundled/transpiled output — the convention every error class in errors.ts follows.
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** Terminal: the agent is revoked/quarantined (access_denied). Retrying will not help. */
export class SigilTokenExchangeDeniedError extends SigilTokenExchangeError {
  constructor(errorCode: string, errorDescription = "", opts: { statusCode?: number } = {}) {
    super(errorCode, errorDescription, opts);
    this.name = "SigilTokenExchangeDeniedError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface McpTokenData {
  accessToken: string;
  tokenType: "Bearer" | "DPoP";
  scope: string[];
  expiresIn: number;
  expiresAt: number; // epoch seconds (UTC) = mint_time + expiresIn
  resource: string;
}

export class McpToken implements McpTokenData {
  readonly tokenType: "Bearer" | "DPoP";
  readonly scope: string[];
  readonly expiresIn: number;
  readonly expiresAt: number;
  readonly resource: string;
  // True JS private fields (#): non-enumerable by spec, so `{...token}`, Object.keys, and
  // JSON.stringify never expose the bearer token or the EC private key. `private` (compile-time
  // only) would still be spread at runtime — hence `#`.
  #accessTokenValue: string;
  #dpopKey?: DpopKey;

  constructor(data: McpTokenData, dpopKey?: DpopKey) {
    this.#accessTokenValue = data.accessToken;
    this.tokenType = data.tokenType;
    this.scope = data.scope;
    this.expiresIn = data.expiresIn;
    this.expiresAt = data.expiresAt;
    this.resource = data.resource;
    this.#dpopKey = dpopKey;
  }

  /** The bearer access token. Read it explicitly — it is NOT part of spread/JSON/inspect output. */
  get accessToken(): string {
    return this.#accessTokenValue;
  }

  /** DPoP proof for a downstream resource request (adds the ath binding). Sync: node:crypto signs synchronously. */
  proofFor(htu: string, htm = "POST"): string {
    if (!this.#dpopKey) {
      throw new Error("proofFor: this is a Bearer token (call mcpToken with dpop:true for DPoP)");
    }
    return this.#dpopKey.proof(htu, htm, athFor(this.#accessTokenValue));
  }

  /** Never serialize the access token (avoids leaking it into logs). */
  toJSON(): Record<string, unknown> {
    return { tokenType: this.tokenType, resource: this.resource, scope: this.scope, expiresAt: this.expiresAt };
  }

  /**
   * util.inspect hook — keeps the access token out of console.log(token) / util.inspect output
   * (toJSON only covers JSON.stringify). The token is still readable via `token.accessToken`.
   */
  [Symbol.for("nodejs.util.inspect.custom")](): Record<string, unknown> {
    return this.toJSON();
  }
}

/**
 * Cache key for a (biscuit, resource, scope, dpop) tuple; scope order-independent. The biscuit
 * FINGERPRINT (not the token) partitions the cache per-agent so two callers with different
 * subject tokens never share a token.
 */
export function mcpCacheKey(
  biscuitFp: string,
  resource: string,
  scope: string[] | undefined,
  dpop: boolean,
): string {
  return JSON.stringify([biscuitFp, resource, [...(scope ?? [])].sort(), dpop]);
}
