import { describe, it, expect } from "vitest";
import { SigilApiError } from "../src/errors.js";
import { DpopKey, athFor } from "../src/dpop.js";
import {
  McpToken,
  SigilTokenExchangeError,
  SigilTokenExchangeDeniedError,
  mcpCacheKey,
} from "../src/mcp.js";

function payloadOf(jwt: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString());
}

describe("mcp token types", () => {
  it("error hierarchy carries the code, bounded description", () => {
    const err = new SigilTokenExchangeError("invalid_scope", "no overlap", { statusCode: 400 });
    expect(err).toBeInstanceOf(SigilApiError);
    expect(err.errorCode).toBe("invalid_scope");
    expect(err.errorDescription).toBe("no overlap");
    expect(new SigilTokenExchangeError("x", "y".repeat(1000)).errorDescription.length).toBe(256);
    expect(new SigilTokenExchangeDeniedError("access_denied")).toBeInstanceOf(SigilTokenExchangeError);
  });

  it("toJSON never leaks the access token", () => {
    const t = new McpToken({
      accessToken: "SECRET.JWT",
      tokenType: "Bearer",
      scope: ["read"],
      expiresIn: 300,
      expiresAt: 1000,
      resource: "https://t",
    });
    expect(JSON.stringify(t)).not.toContain("SECRET");
  });

  it("proofFor requires a DPoP token and binds ath (inside the encoded payload)", () => {
    const bearer = new McpToken({ accessToken: "t", tokenType: "Bearer", scope: [], expiresIn: 300, expiresAt: 1000, resource: "https://t" });
    expect(() => bearer.proofFor("https://gw/mcp")).toThrow();
    const dpop = new McpToken(
      { accessToken: "t", tokenType: "DPoP", scope: [], expiresIn: 300, expiresAt: 1000, resource: "https://t" },
      new DpopKey(),
    );
    const proof = dpop.proofFor("https://gw/mcp", "GET");
    expect(payloadOf(proof)["ath"]).toBe(athFor("t"));
    expect(payloadOf(proof)["htm"]).toBe("GET");
  });

  it("cache key is order-independent on scope and separates by biscuit/dpop", () => {
    expect(mcpCacheKey("fp1", "https://t", ["b", "a"], false)).toBe(mcpCacheKey("fp1", "https://t", ["a", "b"], false));
    expect(mcpCacheKey("fp1", "https://t", ["a"], true)).not.toBe(mcpCacheKey("fp1", "https://t", ["a"], false));
    expect(mcpCacheKey("fp2", "https://t", ["a"], false)).not.toBe(mcpCacheKey("fp1", "https://t", ["a"], false));
  });
});

import { MockAgent } from "undici";
import { SigilClient } from "../src/client.js";
import { SigilTransportError } from "../src/errors.js";

const ORIGIN = "http://sigil-core:8120";
const OK = {
  access_token: "aaa.bbb.ccc",
  issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
  token_type: "Bearer",
  expires_in: 300,
  scope: "read search",
};

function mkClient(agent: MockAgent) {
  return new SigilClient({
    baseUrl: ORIGIN,
    internalToken: "int-tok",
    tenantId: "ten-1",
    agentId: "agent-1",
    serviceAccountId: "sa-1",
    dispatcher: agent,
  });
}

describe("SigilClient.mcpToken", () => {
  it("bearer: posts form to {issuer}/oauth/token, no internal header", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let captured: { headers?: Record<string, unknown>; body?: string } = {};
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply((opts) => {
        captured = { headers: opts.headers as Record<string, unknown>, body: opts.body as string };
        return { statusCode: 200, data: OK };
      });
    const client = mkClient(agent);
    const tok = await client.mcpToken({ resource: "https://tool/mcp", scope: ["read", "search"], subjectToken: "BISCUIT" });
    expect(tok.tokenType).toBe("Bearer");
    expect(tok.scope).toEqual(["read", "search"]);
    expect(tok.expiresIn).toBe(300);
    expect(tok.expiresAt).toBeGreaterThan(Date.now() / 1000 + 290);
    expect(captured.headers?.["content-type"]).toBe("application/x-www-form-urlencoded");
    // The token endpoint is unauthenticated (RFC 8693) — NONE of the internal headers may leak.
    expect(captured.headers?.["x-internal-service-token"]).toBeUndefined();
    expect(captured.headers?.["x-tenant-id"]).toBeUndefined();
    expect(captured.headers?.["x-internal-service-account"]).toBeUndefined();
    const form = new URLSearchParams(captured.body ?? "");
    expect(form.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:token-exchange");
    expect(form.get("subject_token_type")).toBe("urn:qwentrix:biscuit");
    expect(form.get("subject_token")).toBe("BISCUIT");
    expect(form.get("resource")).toBe("https://tool/mcp");
    expect(form.get("scope")).toBe("read search");
  });

  it("dpop: sends a DPoP header and returns a DPoP token with a working proofFor", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let dpopHeader: unknown;
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply((opts) => {
        dpopHeader = (opts.headers as Record<string, unknown>)["dpop"];
        return { statusCode: 200, data: { ...OK, token_type: "DPoP" } };
      });
    const client = mkClient(agent);
    const tok = await client.mcpToken({ resource: "https://tool/mcp", dpop: true, subjectToken: "B" });
    expect(tok.tokenType).toBe("DPoP");
    expect(dpopHeader).toBeTruthy();
    expect(tok.proofFor("https://gw/mcp").split(".").length).toBe(3);
  });

  it("caches the second identical call", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let calls = 0;
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply(() => {
        calls += 1;
        return { statusCode: 200, data: OK };
      })
      .times(2);
    const client = mkClient(agent);
    await client.mcpToken({ resource: "https://tool/mcp", subjectToken: "B" });
    await client.mcpToken({ resource: "https://tool/mcp", subjectToken: "B" });
    expect(calls).toBe(1);
  });

  it("does not share a cached token across different biscuits", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let calls = 0;
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply(() => {
        calls += 1;
        return { statusCode: 200, data: OK };
      })
      .times(2);
    const client = mkClient(agent);
    await client.mcpToken({ resource: "https://tool/mcp", subjectToken: "BISCUIT-A" });
    await client.mcpToken({ resource: "https://tool/mcp", subjectToken: "BISCUIT-B" });
    expect(calls).toBe(2);
  });

  it("throws without a biscuit", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    const client = mkClient(agent);
    await expect(client.mcpToken({ resource: "https://tool/mcp" })).rejects.toThrow(/biscuit/i);
  });

  it("maps error codes to the right exception", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .reply(400, { error: "invalid_scope", error_description: "no overlap" });
    const client = mkClient(agent);
    await expect(client.mcpToken({ resource: "https://tool/mcp", subjectToken: "B" }))
      .rejects.toMatchObject({ errorCode: "invalid_scope" });

    const agent2 = new MockAgent();
    agent2.disableNetConnect();
    agent2.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .reply(403, { error: "access_denied", error_description: "revoked" });
    const client2 = mkClient(agent2);
    await expect(client2.mcpToken({ resource: "https://tool/mcp", subjectToken: "B" }))
      .rejects.toMatchObject({ name: "SigilTokenExchangeDeniedError" });
  });

  it("rejects a non-positive expires_in", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .reply(200, { ...OK, expires_in: 0 });
    const client = mkClient(agent);
    await expect(client.mcpToken({ resource: "https://tool/mcp", subjectToken: "B" }))
      .rejects.toBeInstanceOf(SigilApiError);
  });

  it("wraps transport failures", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .replyWithError(new Error("boom"));
    const client = mkClient(agent);
    await expect(client.mcpToken({ resource: "https://tool/mcp", subjectToken: "B" }))
      .rejects.toBeInstanceOf(SigilTransportError);
  });
});

describe("package exports", () => {
  it("re-exports McpToken + token-exchange errors from the package root", async () => {
    const pkg = await import("../src/index.js");
    expect(pkg.McpToken).toBe(McpToken);
    expect(pkg.SigilTokenExchangeError).toBe(SigilTokenExchangeError);
    expect(pkg.SigilTokenExchangeDeniedError).toBe(SigilTokenExchangeDeniedError);
    expect(new pkg.SigilTokenExchangeDeniedError("access_denied")).toBeInstanceOf(pkg.SigilTokenExchangeError);
  });
});

import { currentTask } from "../src/context.js";
import { setBiscuitToken } from "../src/internal.js";

describe("SigilClient.mcpToken — concurrency, cache refresh, task context, config", () => {
  it("singleflight: concurrent identical calls share one mint", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let calls = 0;
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply(() => {
        calls += 1;
        return { statusCode: 200, data: OK };
      }); // intercepted ONCE — a second mint would 404 and reject
    const client = mkClient(agent);
    const [t1, t2] = await Promise.all([
      client.mcpToken({ resource: "https://r", subjectToken: "B" }),
      client.mcpToken({ resource: "https://r", subjectToken: "B" }),
    ]);
    expect(calls).toBe(1);
    expect(t1).toBe(t2); // same in-flight promise → same object
  });

  it("re-mints when the cached token is within the leeway window", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let calls = 0;
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply(() => {
        calls += 1;
        return { statusCode: 200, data: OK };
      })
      .times(2);
    // leeway 400s > the 300s token lifetime → every call is "stale" → re-mint
    const client = new SigilClient({
      baseUrl: ORIGIN,
      internalToken: "int-tok",
      tenantId: "ten-1",
      agentId: "agent-1",
      serviceAccountId: "sa-1",
      dispatcher: agent,
      mcpTokenLeewayMs: 400_000,
    });
    await client.mcpToken({ resource: "https://r", subjectToken: "B" });
    await client.mcpToken({ resource: "https://r", subjectToken: "B" });
    expect(calls).toBe(2);
  });

  it("reads the biscuit from the current task context when no subjectToken", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let capturedBody = "";
    agent
      .get(ORIGIN)
      .intercept({ path: "/oauth/token", method: "POST" })
      .reply((opts) => {
        capturedBody = opts.body as string;
        return { statusCode: 200, data: OK };
      });
    const client = mkClient(agent);
    const task = {} as object;
    setBiscuitToken(task, "TASK-BISCUIT");
    await currentTask.run(task as never, async () => {
      await client.mcpToken({ resource: "https://r" });
    });
    expect(new URLSearchParams(capturedBody).get("subject_token")).toBe("TASK-BISCUIT");
  });

  it("rejects a non-finite mcpTokenLeewayMs at construction", () => {
    expect(
      () =>
        new SigilClient({
          baseUrl: ORIGIN,
          internalToken: "int-tok",
          tenantId: "ten-1",
          agentId: "agent-1",
          serviceAccountId: "sa-1",
          mcpTokenLeewayMs: Number.NaN,
        }),
    ).toThrow(/mcpTokenLeewayMs/);
  });
});

describe("mcpToken — review hardening (error coverage, leakage, singleflight rejection)", () => {
  for (const code of ["invalid_grant", "invalid_target", "invalid_dpop_proof", "server_error"]) {
    it(`maps ${code} to SigilTokenExchangeError (non-terminal)`, async () => {
      const agent = new MockAgent();
      agent.disableNetConnect();
      const status = code === "server_error" ? 500 : 400;
      agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
        .reply(status, { error: code, error_description: "x" });
      const client = mkClient(agent);
      await expect(client.mcpToken({ resource: "https://r", subjectToken: "B" }))
        .rejects.toMatchObject({ errorCode: code, name: "SigilTokenExchangeError" });
    });
  }

  it("never leaks the biscuit the SDK holds into the exception", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    // The server's error_description is benign; the Biscuit is a distinct secret the SDK holds.
    agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .reply(400, { error: "invalid_grant", error_description: "denied by policy" });
    const client = mkClient(agent);
    await client.mcpToken({ resource: "https://r", subjectToken: "SECRET-BISCUIT-VALUE" }).then(
      () => { throw new Error("expected rejection"); },
      (e: Error) => {
        const serialized = `${String(e)} ${(e as { errorDescription?: string }).errorDescription ?? ""}`;
        expect(serialized).not.toContain("SECRET-BISCUIT-VALUE");
      },
    );
  });

  it("spread and Object.keys do not expose accessToken or the DPoP key", () => {
    const dpop = new McpToken(
      { accessToken: "SECRET.JWT", tokenType: "DPoP", scope: [], expiresIn: 300, expiresAt: 1000, resource: "https://t" },
      new DpopKey(),
    );
    expect(JSON.stringify({ ...dpop })).not.toContain("SECRET");
    expect(Object.keys(dpop)).not.toContain("accessToken");
    expect(dpop.accessToken).toBe("SECRET.JWT"); // still readable via the explicit getter
  });

  it("singleflight: a failed shared mint rejects both callers and clears the inflight slot so a retry works", async () => {
    const agent = new MockAgent();
    agent.disableNetConnect();
    let calls = 0;
    agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .reply(() => { calls += 1; return { statusCode: 500, data: { error: "server_error" } }; });
    agent.get(ORIGIN).intercept({ path: "/oauth/token", method: "POST" })
      .reply(() => { calls += 1; return { statusCode: 200, data: OK }; }); // retry succeeds
    const client = mkClient(agent);
    const [r1, r2] = await Promise.allSettled([
      client.mcpToken({ resource: "https://r", subjectToken: "B" }),
      client.mcpToken({ resource: "https://r", subjectToken: "B" }),
    ]);
    expect(r1.status).toBe("rejected");
    expect(r2.status).toBe("rejected");
    expect(calls).toBe(1); // both shared ONE failed mint
    const ok = await client.mcpToken({ resource: "https://r", subjectToken: "B" }); // inflight cleared → retry
    expect(ok.tokenType).toBe("Bearer");
    expect(calls).toBe(2);
  });
});

describe("SigilClient config validation", () => {
  it("throws on an invalid oauthIssuer URL at construction", () => {
    expect(
      () =>
        new SigilClient({
          baseUrl: ORIGIN,
          internalToken: "int-tok",
          tenantId: "t",
          agentId: "a",
          serviceAccountId: "sa",
          oauthIssuer: "not a url",
        }),
    ).toThrow(/oauthIssuer/);
  });
});
