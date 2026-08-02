/**
 * SG-9 SP-1 (ENT-91) — agent handoff producer (@qwentrix/sigil).
 *
 * Covers client.recordHandoff transport and SigilTaskContext.handoff (parent from the active
 * context; child task generated; no-task guard).
 */
import { describe, it, expect, afterEach } from "vitest";
import * as os from "os";
import * as path from "path";
import nacl from "tweetnacl";
import { MockAgent, type MockAgent as MockAgentType } from "undici";
import { SigilClient, SigilDeniedError } from "../src/index.js";

const ORIGIN = "http://sigil-core:8120";
const TENANT = "tenant-1";
const KID = "k1";
const kp = nacl.sign.keyPair();
const keyring: Record<string, Uint8Array> = { [KID]: kp.publicKey };
const OVERFLOW_DIR = path.join(os.tmpdir(), "sigil-node-sdk-handoff-overflow");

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

function buildMock(biscuit: string): {
  mockAgent: MockAgentType;
  handoffs: Array<Record<string, unknown>>;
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
  pool
    .intercept({ path: "/internal/v1/sigil/toolgate/log-batch", method: "POST" })
    .reply(202, { accepted: 0 })
    .persist();
  const handoffs: Array<Record<string, unknown>> = [];
  pool
    .intercept({ path: "/internal/v1/sigil/handoffs", method: "POST" })
    .reply((opts) => {
      handoffs.push(JSON.parse(opts.body as string) as Record<string, unknown>);
      return { statusCode: 201, data: { handoff_id: "h-1" } };
    })
    .persist();
  return { mockAgent, handoffs };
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

describe("recordHandoff transport", () => {
  it("POSTs the handoffs endpoint and returns handoff_id", async () => {
    const { mockAgent, handoffs } = buildMock(mintBiscuit([]));
    const client = mkClient(mockAgent);
    const out = await client.recordHandoff({
      parentTaskId: "t",
      parentAgentId: "a",
      childAgentId: "b",
      childTaskId: "c",
      scopeDelta: { tools: ["zep.search"] },
    });
    expect(out).toEqual({ handoff_id: "h-1" });
    expect(handoffs).toHaveLength(1);
    expect(handoffs[0]["parent_task_id"]).toBe("t");
    expect(handoffs[0]["child_agent_id"]).toBe("b");
    expect(handoffs[0]["scope_delta"]).toEqual({ tools: ["zep.search"] });
    expect(handoffs[0]).not.toHaveProperty("authorized_by_user_id");
  });
});

describe("SigilTaskContext.handoff", () => {
  it("fills parent task/agent from the active context and generates a child task", async () => {
    const { mockAgent, handoffs } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);
    const ctx = client.task(["zep.search"]);
    let out: { handoffId: string; childTaskId: string } | undefined;
    let capturedTaskId: string | null = null;
    await ctx.run(async () => {
      capturedTaskId = ctx.taskId;
      out = await ctx.handoff("child-agent", { tools: ["zep.search"] });
    });
    expect(out?.handoffId).toBe("h-1");
    expect(out?.childTaskId).toBeTruthy();
    expect(handoffs[0]["parent_task_id"]).toBe(capturedTaskId);
    expect(handoffs[0]["parent_agent_id"]).toBe("agent-1");
    expect(handoffs[0]["child_agent_id"]).toBe("child-agent");
    expect(handoffs[0]["child_task_id"]).toBe(out?.childTaskId);
  });

  it("throws SigilDeniedError when called outside an active task", async () => {
    const { mockAgent } = buildMock(mintBiscuit([]));
    const client = mkClient(mockAgent);
    const ctx = client.task(["zep.search"]); // never run() → taskId is null
    await expect(ctx.handoff("child-agent", {})).rejects.toBeInstanceOf(SigilDeniedError);
  });
});
