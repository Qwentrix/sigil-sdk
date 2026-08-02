/**
 * SG-9 SP-1 (ENT-91) — Task-Replay prompt-log lane (@qwentrix/sigil).
 *
 * Mirrors sigil-py's tests/test_prompt_log.py:
 *  - client.logPrompt transport (success / non-202 / transport error).
 *  - buffer routing: partitionEvents + the Flusher splitting a mixed page into logBatch
 *    (tool) + logPrompt (prompt), with overflow-on-transport-failure.
 *  - overflow replay routing: a file with both kinds replays each to the right endpoint.
 *  - instrumentedLlm emit: buffers a prompt-log on success (hashes, model resolution, token
 *    counts, latency, DLP-redacted samples); instrumentedTool does NOT; error path emits none.
 */
import { describe, it, expect, afterEach, vi } from "vitest";
import * as os from "os";
import * as path from "path";
import * as fs from "fs";
import nacl from "tweetnacl";
import { MockAgent, type MockAgent as MockAgentType } from "undici";
import {
  SigilClient,
  SigilApiError,
  SigilTransportError,
  instrumentedTool,
  instrumentedLlm,
  type AuditEvent,
} from "../src/index.js";
import {
  LogBuffer,
  Flusher,
  partitionEvents,
  isPromptLog,
  PROMPT_LOG_KIND,
  type PromptLogEvent,
} from "../src/buffer.js";
import { OverflowWriter } from "../src/overflow.js";
import { createHash } from "crypto";

const ORIGIN = "http://sigil-core:8120";
const TENANT = "tenant-1";
const KID = "k1";
const kp = nacl.sign.keyPair();
const keyring: Record<string, Uint8Array> = { [KID]: kp.publicKey };
const OVERFLOW_DIR = path.join(os.tmpdir(), "sigil-node-sdk-promptlog-overflow");

const openClients: SigilClient[] = [];
const openAgents: MockAgentType[] = [];

afterEach(async () => {
  for (const c of openClients) await c.close();
  for (const a of openAgents) await a.close();
  openClients.length = 0;
  openAgents.length = 0;
});

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function mintBiscuit(tools: string[]): string {
  const facts = [
    `agent("agent-1")`,
    `task("task-x")`,
    `tenant("${TENANT}")`,
    ...tools.map((t) => `tool("${t}")`),
  ];
  const payload = { v: 1, kid: KID, blocks: [{ facts, checks: [], rid: "r0", idx: 0 }] };
  const pb = new Uint8Array(Buffer.from(JSON.stringify(payload), "utf8"));
  const sig = nacl.sign.detached(pb, kp.secretKey);
  return `${b64url(pb)}.${b64url(sig)}`;
}

/** MockAgent that issues `biscuit`, captures tool events (logBatch) AND prompt-logs (logPrompt). */
function buildMock(biscuit: string): {
  mockAgent: MockAgentType;
  logged: AuditEvent[];
  prompts: Array<Record<string, unknown>>;
} {
  const mockAgent = new MockAgent();
  mockAgent.disableNetConnect();
  openAgents.push(mockAgent);
  const pool = mockAgent.get(ORIGIN);
  pool
    .intercept({ path: "/internal/v1/sigil/tokens/issue", method: "POST" })
    .reply(201, {
      grant_id: "g",
      biscuit_token: biscuit,
      revocation_id: "rev",
      expires_at: "2030-01-01T00:00:00Z",
    })
    .persist();
  const logged: AuditEvent[] = [];
  pool
    .intercept({ path: "/internal/v1/sigil/toolgate/log-batch", method: "POST" })
    .reply((opts) => {
      const body = JSON.parse(opts.body as string) as { events: AuditEvent[] };
      logged.push(...body.events);
      return { statusCode: 202, data: { accepted: body.events.length } };
    })
    .persist();
  const prompts: Array<Record<string, unknown>> = [];
  pool
    .intercept({ path: (p: string) => p.endsWith("/log-prompt"), method: "POST" })
    .reply((opts) => {
      prompts.push(JSON.parse(opts.body as string) as Record<string, unknown>);
      return { statusCode: 202, data: { status: "accepted" } };
    })
    .persist();
  return { mockAgent, logged, prompts };
}

function mkClient(mockAgent: MockAgentType): SigilClient {
  const c = new SigilClient({
    baseUrl: ORIGIN,
    internalToken: "tok",
    tenantId: TENANT,
    agentId: "agent-1",
    serviceAccountId: "sa-1",
    biscuitKeyring: keyring,
    activeKid: KID,
    overflowDir: OVERFLOW_DIR,
    dispatcher: mockAgent,
  });
  openClients.push(c);
  return c;
}

const LLM_RESULT = {
  choices: [{ message: { content: "hi there, here is the summary" } }],
  usage: { prompt_tokens: 11, completion_tokens: 7 },
  model: "gpt-4o-mini",
};
const RESPONSE_TEXT = "hi there, here is the summary";
const sha256Hex = (t: string): string => createHash("sha256").update(t, "utf8").digest("hex");

function promptEvent(taskId = "t1"): PromptLogEvent {
  return {
    _sigilKind: PROMPT_LOG_KIND,
    task_id: taskId,
    agent_id: "a1",
    prompt_hash: "p".repeat(64),
    prompt_redacted: { args: ["q"] },
    response_hash: "r".repeat(64),
    response_sampled: { text: "resp" },
    model: "gpt-4o",
    model_provider: "openai",
    token_count_input: 5,
    token_count_output: 6,
    latency_ms: 9,
  };
}

// ── client.logPrompt transport ────────────────────────────────────────────────

describe("client.logPrompt", () => {
  it("POSTs the per-task endpoint and returns the body", async () => {
    const { mockAgent, prompts } = buildMock(mintBiscuit([]));
    const client = mkClient(mockAgent);
    const out = await client.logPrompt(promptEvent("task-123"));
    expect(out).toEqual({ status: "accepted" });
    expect(prompts).toHaveLength(1);
    expect(prompts[0]["agent_id"]).toBe("a1");
    expect(prompts[0]["model"]).toBe("gpt-4o");
    expect(prompts[0]["token_count_input"]).toBe(5);
  });

  it("throws SigilApiError on a non-202", async () => {
    const mockAgent = new MockAgent();
    mockAgent.disableNetConnect();
    openAgents.push(mockAgent);
    mockAgent
      .get(ORIGIN)
      .intercept({ path: (p: string) => p.endsWith("/log-prompt"), method: "POST" })
      .reply(500, {});
    const client = mkClient(mockAgent);
    await expect(client.logPrompt(promptEvent())).rejects.toBeInstanceOf(SigilApiError);
  });
});

// ── buffer routing ────────────────────────────────────────────────────────────

describe("buffer partition + flusher routing", () => {
  it("partitionEvents splits by kind", () => {
    const toolEv = { tool_name: "ns.x", outcome: "allowed" } as unknown as AuditEvent;
    const { tool, prompts } = partitionEvents([toolEv, promptEvent(), toolEv]);
    expect(tool).toHaveLength(2);
    expect(prompts).toHaveLength(1);
    expect(isPromptLog(prompts[0])).toBe(true);
  });

  it("Flusher routes each kind to its endpoint", async () => {
    const buf = new LogBuffer();
    buf.push({ tool_name: "ns.x", outcome: "allowed" } as unknown as AuditEvent);
    buf.push(promptEvent());
    const client = { logBatch: vi.fn().mockResolvedValue({ accepted: 1 }), logPrompt: vi.fn().mockResolvedValue({ status: "accepted" }) };
    const overflow = { write: vi.fn(), replay: vi.fn().mockResolvedValue(undefined) };
    const flusher = new Flusher(buf, client as unknown as SigilClient, overflow as unknown as OverflowWriter);
    await flusher.flushAll();
    expect(client.logBatch).toHaveBeenCalledTimes(1);
    expect(client.logBatch.mock.calls[0][0]).toEqual([{ tool_name: "ns.x", outcome: "allowed" }]);
    expect(client.logPrompt).toHaveBeenCalledTimes(1);
    expect(client.logPrompt.mock.calls[0][0].task_id).toBe("t1");
    expect(overflow.write).not.toHaveBeenCalled();
  });

  it("Flusher persists a prompt-log to overflow on transport failure", async () => {
    const buf = new LogBuffer();
    const pe = promptEvent();
    buf.push(pe);
    const client = {
      logBatch: vi.fn(),
      logPrompt: vi.fn().mockRejectedValue(new SigilTransportError("down", { method: "POST", url: "u" })),
    };
    const overflow = { write: vi.fn(), replay: vi.fn().mockResolvedValue(undefined) };
    const flusher = new Flusher(buf, client as unknown as SigilClient, overflow as unknown as OverflowWriter);
    await flusher.flushAll();
    expect(overflow.write).toHaveBeenCalledWith(pe);
    expect(overflow.replay).not.toHaveBeenCalled(); // server down → no opportunistic replay
  });

  it("stops attempting the network after a prompt-log transport failure", async () => {
    const buf = new LogBuffer();
    buf.push(promptEvent("t1"));
    buf.push(promptEvent("t2"));
    buf.push(promptEvent("t3"));
    const client = {
      logBatch: vi.fn(),
      logPrompt: vi.fn().mockRejectedValue(new SigilTransportError("down", { method: "POST", url: "u" })),
    };
    const overflow = { write: vi.fn(), replay: vi.fn().mockResolvedValue(undefined) };
    const flusher = new Flusher(buf, client as unknown as SigilClient, overflow as unknown as OverflowWriter);
    await flusher.flushAll();
    expect(client.logPrompt).toHaveBeenCalledTimes(1); // only the first attempts the network
    expect(overflow.write).toHaveBeenCalledTimes(3); // all three persisted for later replay
    expect(overflow.replay).not.toHaveBeenCalled();
  });
});

// ── overflow replay routing ───────────────────────────────────────────────────

describe("overflow replay routing", () => {
  const dir = path.join(os.tmpdir(), "sigil-node-promptlog-of-test");
  afterEach(() => {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  });

  it("routes both kinds and deletes the file when all accepted", async () => {
    const w = new OverflowWriter(dir, "agent-1");
    w.write({ tool_name: "ns.x", outcome: "allowed" } as unknown as AuditEvent);
    w.write(promptEvent("task-of"));
    const client = { logBatch: vi.fn().mockResolvedValue({ accepted: 1 }), logPrompt: vi.fn().mockResolvedValue({ status: "accepted" }) };
    await w.replay(client as unknown as SigilClient);
    expect(client.logBatch).toHaveBeenCalledTimes(1);
    expect(client.logBatch.mock.calls[0][0][0].tool_name).toBe("ns.x");
    expect(client.logPrompt).toHaveBeenCalledTimes(1);
    expect(client.logPrompt.mock.calls[0][0].task_id).toBe("task-of");
    expect(fs.readdirSync(dir).filter((f) => f.endsWith(".ndjson"))).toHaveLength(0);
  });

  it("leaves the file when a prompt-log send fails", async () => {
    const w = new OverflowWriter(dir, "agent-1");
    w.write(promptEvent());
    const client = {
      logBatch: vi.fn(),
      logPrompt: vi.fn().mockRejectedValue(new SigilTransportError("down", { method: "POST", url: "u" })),
    };
    await w.replay(client as unknown as SigilClient);
    expect(fs.readdirSync(dir).filter((f) => f.endsWith(".ndjson")).length).toBeGreaterThan(0);
  });
});

// ── instrumentedLlm emit ──────────────────────────────────────────────────────

describe("instrumentedLlm prompt-log emit", () => {
  it("buffers a prompt-log on a successful call", async () => {
    const { mockAgent, prompts } = buildMock(mintBiscuit(["openai.chat"]));
    const client = mkClient(mockAgent);
    const callLlm = instrumentedLlm("openai", "chat", async (_prompt: string) => LLM_RESULT);
    await client.task(["openai.chat"]).run(async () => callLlm("summarize the Q4 report"));

    expect(prompts).toHaveLength(1);
    const ev = prompts[0];
    expect(ev["agent_id"]).toBe("agent-1");
    expect(ev["prompt_hash"]).toBe(sha256Hex("summarize the Q4 report"));
    expect(ev["response_hash"]).toBe(sha256Hex(RESPONSE_TEXT));
    expect(ev["model"]).toBe("gpt-4o-mini"); // from result.model (no explicit/arg)
    expect(ev["model_provider"]).toBe("openai");
    expect(ev["token_count_input"]).toBe(11);
    expect(ev["token_count_output"]).toBe(7);
    expect((ev["response_sampled"] as { text: string }).text).toBe(RESPONSE_TEXT);
  });

  it("explicit options.model wins over result.model", async () => {
    const { mockAgent, prompts } = buildMock(mintBiscuit(["openai.chat"]));
    const client = mkClient(mockAgent);
    const callLlm = instrumentedLlm("openai", "chat", async (_p: string) => LLM_RESULT, {
      model: "claude-sonnet-x",
    });
    await client.task(["openai.chat"]).run(async () => callLlm("hi"));
    expect(prompts[0]["model"]).toBe("claude-sonnet-x");
  });

  it("redacts PII in the response sample", async () => {
    const { mockAgent, prompts } = buildMock(mintBiscuit(["openai.chat"]));
    const client = mkClient(mockAgent);
    const callLlm = instrumentedLlm("openai", "chat", async (_p: string) => "contact jane.doe@example.com");
    await client.task(["openai.chat"]).run(async () => callLlm("hi"));
    const sample = (prompts[0]["response_sampled"] as { text: string }).text;
    expect(sample).not.toContain("jane.doe@example.com");
    expect(sample).toContain("<PII:EMAIL>");
  });

  it("emits NO prompt-log on the error path", async () => {
    const { mockAgent, prompts } = buildMock(mintBiscuit(["openai.chat"]));
    const client = mkClient(mockAgent);
    const callLlm = instrumentedLlm("openai", "chat", async (_p: string) => {
      throw new Error("model down");
    });
    await expect(
      client.task(["openai.chat"]).run(async () => callLlm("hi")),
    ).rejects.toThrow("model down");
    expect(prompts).toHaveLength(0);
  });

  it("instrumentedTool emits NO prompt-log", async () => {
    const { mockAgent, prompts } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);
    const search = instrumentedTool("zep", "search", async (q: string) => [q]);
    await client.task(["zep.search"]).run(async () => search("q"));
    expect(prompts).toHaveLength(0);
  });
});
