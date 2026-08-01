/**
 * @qwentrix/sigil — Micelium Sigil TypeScript/Node.js SDK.
 *
 * Embeds AI-agent governance (capability tokens, tool-gate preflight, DLP audit,
 * kill-switch) into Node agents. Parity port of the Python SDK (sigil-py).
 *
 * @example
 * ```ts
 * import { SigilClient, instrumentedTool, SigilDeniedError } from "@qwentrix/sigil";
 *
 * const client = new SigilClient(); // config from env (SIGIL_SDK_TOKEN, ...)
 *
 * const search = instrumentedTool("zep", "search", async (q: string) => {
 *   return await realSearch(q);
 * }, { riskTier: "low" });
 *
 * await client.task(["zep.search"], { ttlSeconds: 600 }).run(async () => {
 *   const hits = await search("Q4 results");
 *   console.log(hits);
 * });
 * ```
 */

export { SigilClient, SigilTaskContext } from "./client.js";
export type {
  SigilClientConfig,
  TaskOptions,
  AuditEvent,
  IssueTokenParams,
  IssueTokenResponse,
  PreflightParams,
  PreflightResponse,
} from "./client.js";

export { instrumentedTool, instrumentedLlm, shannonEntropy } from "./decorators.js";
export type { InstrumentedToolOptions, InstrumentedLlmOptions, RiskTier } from "./decorators.js";

export {
  SigilDeniedError,
  SigilUnreachableDeniedError,
  AgentQuarantinedError,
  CredentialRotatedError,
  TERMINAL_QUARANTINE_REASONS,
  SigilTransportError,
  SigilApiError,
} from "./errors.js";

export { verifyLocal } from "./verify.js";
export type { VerifyResult, VerifyReason, VerifyLocalOptions } from "./verify.js";

export { redactArgs, redact, redactSafe, argsHash, canonicalJson } from "./redaction.js";
export type { RedactionResult, DlpCategory } from "./redaction.js";

export { McpToken, SigilTokenExchangeError, SigilTokenExchangeDeniedError } from "./mcp.js";
export type { McpTokenData } from "./mcp.js";
