/**
 * Unit tests for SigilClient transport (endpoints, headers, status codes, JSON
 * handling) using undici's MockAgent as the injected dispatcher.
 */
import { describe, it, expect, afterEach } from "vitest";
import { MockAgent, type MockAgent as MockAgentType } from "undici";
import { SigilClient, SigilApiError, SigilTransportError } from "../src/index.js";

const ORIGIN = "http://sigil-core:8120";

const openClients: SigilClient[] = [];
const openAgents: MockAgentType[] = [];

afterEach(async () => {
  for (const c of openClients) await c.close();
  for (const a of openAgents) await a.close();
  openClients.length = 0;
  openAgents.length = 0;
});

function newMockAgent(): MockAgentType {
  const a = new MockAgent();
  a.disableNetConnect();
  openAgents.push(a);
  return a;
}

function mkClient(mockAgent: MockAgentType, over: Record<string, unknown> = {}): SigilClient {
  const c = new SigilClient({
    baseUrl: ORIGIN,
    internalToken: "secret-tok",
    serviceAccount: "sigil-node-sdk",
    tenantId: "tenant-1",
    agentId: "agent-1",
    serviceAccountId: "sa-1",
    dispatcher: mockAgent,
    ...over,
  });
  openClients.push(c);
  return c;
}

describe("SigilClient transport", () => {
  it("issueToken → POST /tokens/issue with internal headers, returns parsed 201", async () => {
    const mockAgent = newMockAgent();
    let captured: { headers?: Record<string, unknown>; body?: string } = {};
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/tokens/issue", method: "POST" })
      .reply((opts) => {
        captured = { headers: opts.headers as Record<string, unknown>, body: opts.body as string };
        return {
          statusCode: 201,
          data: {
            grant_id: "g1",
            biscuit_token: "payload.sig",
            revocation_id: "rev-1",
            expires_at: "2030-01-01T00:00:00Z",
          },
        };
      });

    const client = mkClient(mockAgent);
    const res = await client.issueToken({
      agentId: "agent-1",
      serviceAccountId: "sa-1",
      taskId: "task-1",
      toolAllowlist: ["zep.search"],
      ttlSeconds: 600,
    });

    expect(res.biscuit_token).toBe("payload.sig");
    expect(res.grant_id).toBe("g1");
    expect(captured.headers?.["x-internal-service-token"]).toBe("secret-tok");
    expect(captured.headers?.["x-internal-service-account"]).toBe("sigil-node-sdk");
    expect(captured.headers?.["x-tenant-id"]).toBe("tenant-1");
    // The token-issue route is NOT in the rate-limited group → no agent-id header.
    expect(captured.headers?.["x-sigil-agent-id"]).toBeUndefined();
    const body = JSON.parse(captured.body ?? "{}");
    expect(body.tool_allowlist).toEqual(["zep.search"]);
    expect(body.ttl_seconds).toBe(600);
  });

  it("issueToken throws SigilApiError on a non-201 status", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/tokens/issue", method: "POST" })
      .reply(500, { error: "boom" });
    const client = mkClient(mockAgent);
    await expect(
      client.issueToken({
        agentId: "a",
        serviceAccountId: "s",
        taskId: "t",
        toolAllowlist: [],
        ttlSeconds: 1,
      }),
    ).rejects.toBeInstanceOf(SigilApiError);
  });

  it("issueToken throws SigilApiError on a non-JSON 201 body", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/tokens/issue", method: "POST" })
      .reply(201, "<html>not json</html>");
    const client = mkClient(mockAgent);
    await expect(
      client.issueToken({
        agentId: "a",
        serviceAccountId: "s",
        taskId: "t",
        toolAllowlist: [],
        ttlSeconds: 1,
      }),
    ).rejects.toBeInstanceOf(SigilApiError);
  });

  it("preflight → POST /toolgate/preflight adds X-Sigil-Agent-ID and returns verdict", async () => {
    const mockAgent = newMockAgent();
    let captured: { headers?: Record<string, unknown> } = {};
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/preflight", method: "POST" })
      .reply((opts) => {
        captured = { headers: opts.headers as Record<string, unknown> };
        return { statusCode: 200, data: { verdict: "allow" } };
      });
    const client = mkClient(mockAgent);
    const res = await client.preflight({
      token: "payload.sig",
      toolNamespace: "zep",
      toolName: "search",
      argsHash: "deadbeef",
    });
    expect(res.verdict).toBe("allow");
    expect(captured.headers?.["x-sigil-agent-id"]).toBe("agent-1");
    expect(captured.headers?.["x-internal-service-token"]).toBe("secret-tok");
  });

  it("logBatch → POST /toolgate/log-batch expects 202", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/log-batch", method: "POST" })
      .reply(202, { accepted: 1 });
    const client = mkClient(mockAgent);
    const res = await client.logBatch([
      {
        agent_id: "agent-1",
        task_id: "t",
        tool_name: "zep.search",
        tool_namespace: "zep",
        args_hash: "h",
        latency_ms: 1,
        outcome: "allowed",
        risk_tier: "low",
      },
    ]);
    expect(res.accepted).toBe(1);
  });

  it("logBatch rejects a batch larger than 100 events", async () => {
    const mockAgent = newMockAgent();
    const client = mkClient(mockAgent);
    const events = Array.from({ length: 101 }, () => ({
      agent_id: "a",
      task_id: "t",
      tool_name: "x.y",
      tool_namespace: "x",
      args_hash: "h",
      latency_ms: 0,
      outcome: "allowed",
      risk_tier: "low",
    }));
    await expect(client.logBatch(events)).rejects.toThrow(/exceeds the maximum/);
  });

  it("wraps a connection failure in SigilTransportError", async () => {
    const mockAgent = newMockAgent(); // net disabled, no intercept registered
    const client = mkClient(mockAgent);
    await expect(
      client.issueToken({
        agentId: "a",
        serviceAccountId: "s",
        taskId: "t",
        toolAllowlist: [],
        ttlSeconds: 1,
      }),
    ).rejects.toBeInstanceOf(SigilTransportError);
  });

  it("requires an internal token", () => {
    expect(() => new SigilClient({ baseUrl: ORIGIN, internalToken: "" })).toThrow(
      /internalToken is required/,
    );
  });

  // ── ENT-81/SG-4: approvalStatus + config validation ──────────────────────

  it("approvalStatus returns the status string on 200", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1", method: "GET" })
      .reply(200, { status: "approved" });
    const client = mkClient(mockAgent);
    await expect(client.approvalStatus("ap-1")).resolves.toBe("approved");
  });

  it("approvalStatus throws SigilApiError when status is missing", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1", method: "GET" })
      .reply(200, {}); // no status field — must fail fast, not look like pending
    const client = mkClient(mockAgent);
    await expect(client.approvalStatus("ap-1")).rejects.toBeInstanceOf(SigilApiError);
  });

  it("approvalStatus throws SigilApiError on a non-200 (e.g. 404)", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/nope", method: "GET" })
      .reply(404, {});
    const client = mkClient(mockAgent);
    await expect(client.approvalStatus("nope")).rejects.toBeInstanceOf(SigilApiError);
  });

  it("rejects non-finite approval timeout/interval config", () => {
    for (const bad of [NaN, Infinity, 0, -1]) {
      expect(() => mkClient(newMockAgent(), { approvalTimeoutMs: bad })).toThrow(
        /approvalTimeoutMs/,
      );
    }
    for (const bad of [NaN, Infinity, 0]) {
      expect(() => mkClient(newMockAgent(), { approvalPollIntervalMs: bad })).toThrow(
        /approvalPollIntervalMs/,
      );
    }
  });
});

// ── ENT-82: one-shot approval redemption ───────────────────────────────────

describe("SigilClient.redeemApproval", () => {
  it("POSTs the token to .../:id/redeem and returns the parsed one-shot grant", async () => {
    const mockAgent = newMockAgent();
    let captured: { body?: string } = {};
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1/redeem", method: "POST" })
      .reply((opts) => {
        captured = { body: opts.body as string };
        return {
          statusCode: 200,
          data: {
            one_shot_token: "payload.sig",
            revocation_id: "rev-1",
            expires_at: "2030-01-01T00:00:00Z",
            tool_name: "zep.search",
          },
        };
      });

    const client = mkClient(mockAgent);
    const res = await client.redeemApproval("ap-1", "task-biscuit");
    expect(JSON.parse(captured.body ?? "{}")).toEqual({ token: "task-biscuit" });
    expect(res.revocation_id).toBe("rev-1");
    expect(res.tool_name).toBe("zep.search");
  });

  it("throws SigilApiError on 409 (already redeemed / replay), carrying the status code", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1/redeem", method: "POST" })
      .reply(409, { error: "already redeemed" });
    const client = mkClient(mockAgent);
    const err = await client.redeemApproval("ap-1", "tok").catch((e) => e);
    expect(err).toBeInstanceOf(SigilApiError);
    expect((err as SigilApiError).statusCode).toBe(409);
  });

  it("throws SigilApiError when the 200 response is missing revocation_id", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/ap-1/redeem", method: "POST" })
      .reply(200, { one_shot_token: "payload.sig", tool_name: "zep.search" }); // no revocation_id
    const client = mkClient(mockAgent);
    await expect(client.redeemApproval("ap-1", "tok")).rejects.toBeInstanceOf(SigilApiError);
  });

  it("wraps a connection failure in SigilTransportError", async () => {
    const mockAgent = newMockAgent(); // net disabled, no intercept registered
    const client = mkClient(mockAgent);
    await expect(client.redeemApproval("ap-1", "tok")).rejects.toBeInstanceOf(SigilTransportError);
  });

  it("percent-encodes the approval id in the path", async () => {
    const mockAgent = newMockAgent();
    mockAgent
      .get(ORIGIN)
      .intercept({ path: "/internal/v1/sigil/toolgate/approval/a%2Fb/redeem", method: "POST" })
      .reply(200, { revocation_id: "rev-1" });
    const client = mkClient(mockAgent);
    await expect(client.redeemApproval("a/b", "tok")).resolves.toMatchObject({
      revocation_id: "rev-1",
    });
  });
});
