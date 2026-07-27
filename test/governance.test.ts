/**
 * End-to-end governance tests: instrumentedTool / instrumentedLlm run the full
 * flow (revocation → local verify → preflight → execute → audit) against a
 * minted biscuit and undici MockAgent-backed sigil-core.
 */
import { describe, it, expect, afterEach } from "vitest";
import * as os from "os";
import * as path from "path";
import nacl from "tweetnacl";
import { MockAgent, type MockAgent as MockAgentType } from "undici";
import {
  SigilClient,
  SigilDeniedError,
  SigilUnreachableDeniedError,
  instrumentedTool,
  instrumentedLlm,
  argsHash,
  type AuditEvent,
} from "../src/index.js";

const ORIGIN = "http://sigil-core:8120";
const TENANT = "tenant-1";
const KID = "k1";
const kp = nacl.sign.keyPair();
const keyring: Record<string, Uint8Array> = { [KID]: kp.publicKey };
const OVERFLOW_DIR = path.join(os.tmpdir(), "sigil-node-sdk-test-overflow");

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

function mintBiscuit(tools: string[], opts: { tenant?: string; checks?: string[] } = {}): string {
  const facts = [
    `agent("agent-1")`,
    `task("task-x")`,
    `tenant("${opts.tenant ?? TENANT}")`,
    ...tools.map((t) => `tool("${t}")`),
  ];
  const payload = {
    v: 1,
    kid: KID,
    blocks: [{ facts, checks: opts.checks ?? [], rid: "r0", idx: 0 }],
  };
  const pb = new Uint8Array(Buffer.from(JSON.stringify(payload), "utf8"));
  const sig = nacl.sign.detached(pb, kp.secretKey);
  return `${b64url(pb)}.${b64url(sig)}`;
}

/** Build a MockAgent that issues `biscuit` and captures log-batch events. */
function buildMock(biscuit: string): { mockAgent: MockAgentType; logged: AuditEvent[] } {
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
  return { mockAgent, logged };
}

function mkClient(mockAgent: MockAgentType, over: Record<string, unknown> = {}): SigilClient {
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
    ...over,
  });
  openClients.push(c);
  return c;
}

describe("governance flow", () => {
  it("allows an in-scope low-risk tool and buffers an allowed audit event", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);

    let ran = false;
    const search = instrumentedTool("zep", "search", async (q: string) => {
      ran = true;
      return `results:${q}`;
    });

    const out = await client.task(["zep.search"]).run(async () => search("q4"));
    expect(ran).toBe(true);
    expect(out).toBe("results:q4");

    const ev = logged.find((e) => e.tool_name === "zep.search");
    expect(ev?.outcome).toBe("allowed");
    expect(ev?.risk_tier).toBe("low");
  });

  it("denies an out-of-scope tool WITHOUT executing its body (async bypass guard)", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);

    let ran = false;
    const writeTool = instrumentedTool("zep", "write", async (data: string) => {
      ran = true; // must NEVER run — denial happens before the body
      return data;
    });

    await expect(client.task(["zep.write"]).run(async () => writeTool("x"))).rejects.toMatchObject({
      deniedReason: "tool_not_in_scope",
    });
    expect(ran).toBe(false);

    const ev = logged.find((e) => e.tool_name === "zep.write");
    expect(ev?.outcome).toBe("denied");
    expect(ev?.denied_reason).toBe("tool_not_in_scope");
  });

  it("high-risk tool: preflight deny raises SigilDeniedError", async () => {
    const { mockAgent } = buildMock(mintBiscuit(["danger.op"]));
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply(200, { verdict: "deny", denied_reason: "policy_x" })
      .persist();
    const client = mkClient(mockAgent);

    let ran = false;
    const op = instrumentedTool(
      "danger",
      "op",
      async () => {
        ran = true;
      },
      { riskTier: "critical" },
    );

    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "policy_x",
    });
    expect(ran).toBe(false);
  });

  it("high-risk tool: preflight allow proceeds", async () => {
    const { mockAgent } = buildMock(mintBiscuit(["danger.op"]));
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply(200, { verdict: "allow" })
      .persist();
    const client = mkClient(mockAgent);

    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    const out = await client.task(["danger.op"]).run(async () => op());
    expect(out).toBe("done");
  });

  it("high-risk tool: sigil unreachable + failMode=closed → SigilUnreachableDeniedError", async () => {
    // No preflight intercept registered → transport error.
    const { mockAgent } = buildMock(mintBiscuit(["danger.op"]));
    const client = mkClient(mockAgent, { failMode: "closed" });

    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    const err = await client
      .task(["danger.op"])
      .run(async () => op())
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SigilUnreachableDeniedError);
    // deniedReason must match the persisted overflow event ("sigil_unreachable").
    expect((err as SigilDeniedError).deniedReason).toBe("sigil_unreachable");
  });

  it("denies a revoked agent without executing the tool body", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);
    // Inject a revoked registry via the (private) subscriber slot.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (client as any).subscriber = { isRevoked: () => true, stop: () => {} };

    let ran = false;
    const search = instrumentedTool("zep", "search", async () => {
      ran = true;
      return "x";
    });
    await expect(client.task(["zep.search"]).run(async () => search())).rejects.toMatchObject({
      deniedReason: "agent_revoked",
    });
    expect(ran).toBe(false);
    expect(logged.find((e) => e.tool_name === "zep.search")?.denied_reason).toBe("agent_revoked");
  });

  // ── ENT-81/SG-4 approval gate ─────────────────────────────────────────────

  function approveMock(
    statusReply: { code: number; body?: unknown } | null,
    // ENT-82: the approved path redeems for a one-shot grant. Default a success so
    // approved tests execute; override to assert fail-closed on redeem failure.
    redeemReply: { code: number; body?: unknown } = {
      code: 200,
      body: { revocation_id: "rev-1", one_shot_token: "os", tool_name: "danger.op" },
    },
  ): {
    mockAgent: MockAgentType;
    logged: AuditEvent[];
  } {
    const { mockAgent, logged } = buildMock(mintBiscuit(["danger.op"]));
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply(200, { verdict: "approve", approval_id: "ap-1" })
      .persist();
    if (statusReply) {
      mockAgent
        .get(ORIGIN)
        .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1", method: "GET" })
        .reply(statusReply.code, statusReply.body ?? {})
        .persist();
    }
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1/redeem", method: "POST" })
      .reply(redeemReply.code, redeemReply.body ?? {})
      .persist();
    return { mockAgent, logged };
  }

  const fastPoll = { approvalPollIntervalMs: 1, approvalTimeoutMs: 50 };

  it("approve → approved: polls status, then executes the tool", async () => {
    const { mockAgent } = approveMock({ code: 200, body: { status: "approved" } });
    const client = mkClient(mockAgent, fastPoll);
    let ran = false;
    const op = instrumentedTool(
      "danger",
      "op",
      async () => {
        ran = true;
        return "done";
      },
      { riskTier: "critical" },
    );
    const result = await client.task(["danger.op"]).run(async () => op());
    expect(result).toBe("done");
    expect(ran).toBe(true);
  });

  it("approve → redeem 409: denies (approval_replayed), tool not run", async () => {
    // ENT-82: the approval was already redeemed → single-use exhausted → fail closed.
    const { mockAgent } = approveMock({ code: 200, body: { status: "approved" } }, { code: 409 });
    const client = mkClient(mockAgent, fastPoll);
    let ran = false;
    const op = instrumentedTool(
      "danger",
      "op",
      async () => {
        ran = true;
        return "done";
      },
      { riskTier: "critical" },
    );
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_replayed",
    });
    expect(ran).toBe(false);
  });

  it("approve → redeem 502: denies (approval_token_unavailable)", async () => {
    const { mockAgent } = approveMock({ code: 200, body: { status: "approved" } }, { code: 502 });
    const client = mkClient(mockAgent, fastPoll);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "critical" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_token_unavailable",
    });
  });

  it("approve → approved: records the one-shot grant id in the audit event", async () => {
    const { mockAgent, logged } = approveMock({ code: 200, body: { status: "approved" } });
    const client = mkClient(mockAgent, fastPoll);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "critical" });
    await client.task(["danger.op"]).run(async () => op());
    const allowed = logged.find((e) => e.tool_name === "danger.op" && e.outcome === "allowed");
    expect(allowed?.approval_grant_id).toBe("rev-1");
  });

  it("approve → rejected: fails closed with approval_rejected", async () => {
    const { mockAgent } = approveMock({ code: 200, body: { status: "rejected" } });
    const client = mkClient(mockAgent, fastPoll);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_rejected",
    });
  });

  it("approve → expired: fails closed with approval_expired", async () => {
    const { mockAgent } = approveMock({ code: 200, body: { status: "expired" } });
    const client = mkClient(mockAgent, fastPoll);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_expired",
    });
  });

  it("approve → always pending: local timeout → approval_timeout", async () => {
    const { mockAgent } = approveMock({ code: 200, body: { status: "pending" } });
    const client = mkClient(mockAgent, fastPoll);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_timeout",
    });
  });

  it("approve → status endpoint errors: fails closed even with failMode=open", async () => {
    // A status-poll failure must NEVER apply failMode — an approval-gated call cannot
    // proceed ungoverned when the decision cannot be confirmed.
    const { mockAgent } = approveMock({ code: 500 });
    const client = mkClient(mockAgent, { ...fastPoll, failMode: "open" });
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_service_unavailable",
    });
  });

  it("approve → redeem fails: fails closed even with failMode=open (M-4)", async () => {
    // A post-preflight redeem failure must NEVER be treated as "preflight unreachable" and
    // routed through failMode=open — the governed call has to fail CLOSED regardless.
    const { mockAgent } = approveMock({ code: 200, body: { status: "approved" } }, { code: 502 });
    const client = mkClient(mockAgent, { ...fastPoll, failMode: "open" });
    let ran = false;
    const op = instrumentedTool(
      "danger",
      "op",
      async () => {
        ran = true;
        return "done";
      },
      { riskTier: "critical" },
    );
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_token_unavailable",
    });
    expect(ran).toBe(false);
  });

  it("approve → timeout is bounded by approvalTimeoutMs, not the poll interval", async () => {
    // pollInterval (5000ms) >> timeout (20ms): the sleep must be capped to the remaining
    // window so the wait cannot overshoot the timeout.
    const { mockAgent } = approveMock({ code: 200, body: { status: "pending" } });
    const client = mkClient(mockAgent, {
      approvalPollIntervalMs: 5000,
      approvalTimeoutMs: 20,
    });
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    const start = performance.now();
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_timeout",
    });
    expect(performance.now() - start).toBeLessThan(2000);
  });

  it("approve with no approval_id: fails closed, never polls", async () => {
    const { mockAgent } = buildMock(mintBiscuit(["danger.op"]));
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply(200, { verdict: "approve" }) // no approval_id
      .persist();
    const client = mkClient(mockAgent, fastPoll);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "critical" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "approval_service_unavailable",
    });
  });

  it("high-risk tool: unknown/empty verdict fails closed", async () => {
    const { mockAgent } = buildMock(mintBiscuit(["danger.op"]));
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply(200, { verdict: "who_knows" })
      .persist();
    const client = mkClient(mockAgent);
    const op = instrumentedTool("danger", "op", async () => "done", { riskTier: "high" });
    await expect(client.task(["danger.op"]).run(async () => op())).rejects.toMatchObject({
      deniedReason: "unknown_verdict",
    });
  });

  it("instrumentedLlm high-risk deny still records the redacted args", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["openai.chat"]));
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply(200, { verdict: "deny", denied_reason: "content_policy" })
      .persist();
    const client = mkClient(mockAgent);
    const chat = instrumentedLlm("openai", "chat", async (p: string) => p, { riskTier: "high" });
    await expect(
      client.task(["openai.chat"]).run(async () => chat("email bob@x.io")),
    ).rejects.toMatchObject({ deniedReason: "content_policy" });

    const ev = logged.find((e) => e.tool_name === "openai.chat");
    expect(ev?.outcome).toBe("denied");
    expect(JSON.stringify(ev?.args_redacted)).toContain("<PII:EMAIL>");
  });

  it("high-risk tool: sigil unreachable + failMode=open → allowed with fail_open flag", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["danger.op"]));
    const client = mkClient(mockAgent, { failMode: "open" });

    let ran = false;
    const op = instrumentedTool(
      "danger",
      "op",
      async () => {
        ran = true;
        return "done";
      },
      { riskTier: "high" },
    );
    const out = await client.task(["danger.op"]).run(async () => op());
    expect(out).toBe("done");
    expect(ran).toBe(true);

    const ev = logged.find((e) => e.tool_name === "danger.op");
    expect(ev?.outcome).toBe("allowed");
    expect(ev?.fail_open).toBe(true);
  });

  it("throws no_task when a tool is called outside client.task().run()", async () => {
    const search = instrumentedTool("zep", "search", async () => "x");
    await expect(search()).rejects.toMatchObject({ deniedReason: "no_task" });
  });

  it("instrumentedLlm redacts args in the audit copy but hashes the original", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["openai.chat"]));
    const client = mkClient(mockAgent);

    const chat = instrumentedLlm("openai", "chat", async (prompt: string) => `echo:${prompt}`);
    const secret = "my ssn is 123-45-6789";
    await client.task(["openai.chat"]).run(async () => chat(secret));

    const ev = logged.find((e) => e.tool_name === "openai.chat");
    expect(ev?.outcome).toBe("allowed");
    // Redacted copy scrubs the SSN.
    expect(JSON.stringify(ev?.args_redacted)).toContain("<PII:SSN>");
    expect(JSON.stringify(ev?.args_redacted)).not.toContain("123-45-6789");
    // Hash is over the ORIGINAL, unredacted args.
    expect(ev?.args_hash).toBe(argsHash({ args: [secret], kwargs: {} }));
  });

  it("records an outcome=error event when the tool body throws", async () => {
    const { mockAgent, logged } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);

    const boom = instrumentedTool("zep", "search", async () => {
      throw new Error("kaboom");
    });
    await expect(client.task(["zep.search"]).run(async () => boom())).rejects.toThrow("kaboom");

    const ev = logged.find((e) => e.tool_name === "zep.search");
    expect(ev?.outcome).toBe("error");
  });

  it("uses the per-task agentId override for revocation and audit attribution", async () => {
    const OVERRIDE = "agent-override";
    const { mockAgent, logged } = buildMock(mintBiscuit(["zep.search"]));
    const client = mkClient(mockAgent);
    // Revoke the OVERRIDE agent (NOT the client default). The decorator must use
    // the task's effective agent, so this call is denied and the audit event is
    // attributed to OVERRIDE.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (client as any).subscriber = { isRevoked: (a: string) => a === OVERRIDE, stop: () => {} };

    const search = instrumentedTool("zep", "search", async () => "x");
    await expect(
      client.task(["zep.search"], { agentId: OVERRIDE }).run(async () => search()),
    ).rejects.toMatchObject({ deniedReason: "agent_revoked" });

    expect(logged.find((e) => e.tool_name === "zep.search")?.agent_id).toBe(OVERRIDE);
  });

  it("rejects an invalid riskTier at decoration time", () => {
    expect(() =>
      // @ts-expect-error intentionally invalid tier
      instrumentedTool("x", "y", async () => 0, { riskTier: "medium" }),
    ).toThrow(/invalid riskTier/);
  });
});
