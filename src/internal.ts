/**
 * Package-private storage for capability biscuit tokens.
 *
 * The raw biscuit token must flow from SigilTaskContext (client.ts) to the
 * governance check (decorators.ts) WITHOUT being reachable by SDK consumers —
 * a public getter on the exported SigilTaskContext would let a consumer read or
 * accidentally log the token. A module-level WeakMap keyed by the context
 * instance keeps the token accessible only to code that imports this module
 * (client.ts sets it, decorators.ts reads it) and lets it be GC'd with the
 * context. This is the TS equivalent of Python's single-underscore convention,
 * but with actual access control rather than convention.
 */

const biscuitTokens = new WeakMap<object, string>();

/** Associate a biscuit token with a task context (called by client.ts). */
export function setBiscuitToken(ctx: object, token: string): void {
  biscuitTokens.set(ctx, token);
}

/** Read the biscuit token for a task context (called by decorators.ts). */
export function getBiscuitToken(ctx: object): string | undefined {
  return biscuitTokens.get(ctx);
}
