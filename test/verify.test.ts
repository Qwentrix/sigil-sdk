/**
 * Unit tests for the local DRM-biscuit verifier (src/verify.ts `verifyLocal`).
 *
 * Tokens are minted in-test with a tweetnacl ed25519 keypair using the exact
 * wire format sigil-core / drm-service produce:
 *   base64url_nopad(json({v, blocks:[{facts,checks,rid,idx}], kid})) "." base64url_nopad(sig)
 */
import { describe, it, expect } from "vitest";
import nacl from "tweetnacl";
import { verifyLocal } from "../src/verify.js";

// ── biscuit minting helpers ───────────────────────────────────────────────────

interface MintBlock {
  facts: string[];
  checks?: string[];
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

interface MintOpts {
  kid?: string;
  /** Sign with a DIFFERENT key than the one registered, to force a bad-sig case. */
  signWith?: Uint8Array;
}

function mintToken(
  secretKey: Uint8Array,
  blocks: MintBlock[],
  opts: MintOpts = {},
): string {
  const payload = {
    v: 1,
    kid: opts.kid ?? "",
    blocks: blocks.map((b, i) => ({
      facts: b.facts,
      checks: b.checks ?? [],
      rid: `r${i}`,
      idx: i,
    })),
  };
  const payloadBytes = new Uint8Array(Buffer.from(JSON.stringify(payload), "utf8"));
  const sig = nacl.sign.detached(payloadBytes, opts.signWith ?? secretKey);
  return `${b64url(payloadBytes)}.${b64url(sig)}`;
}

const AGENT = "11111111-1111-1111-1111-111111111111";
const TASK = "22222222-2222-2222-2222-222222222222";
const TENANT = "33333333-3333-3333-3333-333333333333";

function authorityFacts(tools: string[]): string[] {
  return [
    `agent("${AGENT}")`,
    `task("${TASK}")`,
    `tenant("${TENANT}")`,
    ...tools.map((t) => `tool("${t}")`),
  ];
}

function expiryCheck(iso: string): string {
  return `check if time($t), $t < "${iso}"`;
}

// ── tests ─────────────────────────────────────────────────────────────────────

describe("verifyLocal", () => {
  const kp = nacl.sign.keyPair();
  const KID = "kid-active";
  const keyring = { [KID]: kp.publicKey };

  it("accepts a well-formed, in-scope token", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: KID,
    });
    const r = verifyLocal(token, keyring, { requiredTool: "zep.search", expectedTenant: TENANT });
    expect(r.ok).toBe(true);
    expect(r.effectiveTools).toContain("zep.search");
    expect(r.agentId).toBe(AGENT);
    expect(r.taskId).toBe(TASK);
    expect(r.tenantId).toBe(TENANT);
    expect(r.reason).toBeUndefined();
  });

  it("rejects a tampered payload (token_invalid)", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: KID,
    });
    const [payload, sig] = token.split(".") as [string, string];
    // Flip a byte in the payload — signature no longer matches.
    const bad = payload.slice(0, -2) + (payload.slice(-2) === "AA" ? "AB" : "AA");
    const r = verifyLocal(`${bad}.${sig}`, keyring, {});
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("token_invalid");
  });

  it("rejects a signature from an unregistered key (token_invalid)", () => {
    const other = nacl.sign.keyPair();
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: KID,
      signWith: other.secretKey,
    });
    const r = verifyLocal(token, keyring, {});
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("token_invalid");
  });

  it("rejects an unknown non-empty kid (token_invalid)", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: "kid-rotated-out",
    });
    const r = verifyLocal(token, keyring, {});
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("token_invalid");
  });

  it("kid-less token verifies against activeKid only", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: "",
    });
    const ok = verifyLocal(token, keyring, { activeKid: KID, requiredTool: "zep.search" });
    expect(ok.ok).toBe(true);

    // activeKid points at a key not in the keyring → fail closed.
    const bad = verifyLocal(token, keyring, { activeKid: "missing" });
    expect(bad.ok).toBe(false);
    expect(bad.reason).toBe("token_invalid");
  });

  it("kid-less token falls back to trying all keys when no activeKid", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: "",
    });
    const r = verifyLocal(token, keyring, { requiredTool: "zep.search" });
    expect(r.ok).toBe(true);
  });

  it("rejects an expired token (task_expired)", () => {
    const past = "2000-01-01T00:00:00Z";
    const token = mintToken(
      kp.secretKey,
      [{ facts: authorityFacts(["zep.search"]), checks: [expiryCheck(past)] }],
      { kid: KID },
    );
    const r = verifyLocal(token, keyring, { requiredTool: "zep.search" });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("task_expired");
    expect(r.expiresAt?.toISOString()).toBe("2000-01-01T00:00:00.000Z");
  });

  it("honours a `now` override for expiry", () => {
    const exp = "2026-06-01T00:00:00Z";
    const token = mintToken(
      kp.secretKey,
      [{ facts: authorityFacts(["zep.search"]), checks: [expiryCheck(exp)] }],
      { kid: KID },
    );
    // Before expiry → ok.
    expect(
      verifyLocal(token, keyring, {
        requiredTool: "zep.search",
        now: new Date("2026-05-01T00:00:00Z"),
      }).ok,
    ).toBe(true);
    // After expiry → denied.
    expect(
      verifyLocal(token, keyring, { now: new Date("2026-07-01T00:00:00Z") }).reason,
    ).toBe("task_expired");
  });

  it("computes effective tools as the INTERSECTION across blocks", () => {
    // Block 0 grants {a, b, c}; attenuation block narrows to {b, c}.
    const token = mintToken(
      kp.secretKey,
      [
        { facts: authorityFacts(["ns.a", "ns.b", "ns.c"]) },
        { facts: [`tool("ns.b")`, `tool("ns.c")`] },
      ],
      { kid: KID },
    );
    const r = verifyLocal(token, keyring, {});
    expect(r.ok).toBe(true);
    expect(r.effectiveTools.sort()).toEqual(["ns.b", "ns.c"]);
    // A tool dropped by attenuation is out of scope.
    expect(verifyLocal(token, keyring, { requiredTool: "ns.a" }).reason).toBe(
      "tool_not_in_scope",
    );
    expect(verifyLocal(token, keyring, { requiredTool: "ns.b" }).ok).toBe(true);
  });

  it("uses the most-restrictive (earliest) expiry across blocks", () => {
    const token = mintToken(
      kp.secretKey,
      [
        { facts: authorityFacts(["zep.search"]), checks: [expiryCheck("2026-12-01T00:00:00Z")] },
        { facts: [`tool("zep.search")`], checks: [expiryCheck("2026-01-01T00:00:00Z")] },
      ],
      { kid: KID },
    );
    const r = verifyLocal(token, keyring, { now: new Date("2026-06-01T00:00:00Z") });
    // The earliest expiry (Jan) has passed as of June → task_expired.
    expect(r.reason).toBe("task_expired");
    expect(r.expiresAt?.toISOString()).toBe("2026-01-01T00:00:00.000Z");
  });

  it("rejects a tenant mismatch (tenant_mismatch)", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: KID,
    });
    const r = verifyLocal(token, keyring, { expectedTenant: "99999999-9999-9999-9999-999999999999" });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("tenant_mismatch");
    expect(r.tenantId).toBe(TENANT);
  });

  it("rejects a tool not in scope (tool_not_in_scope)", () => {
    const token = mintToken(kp.secretKey, [{ facts: authorityFacts(["zep.search"]) }], {
      kid: KID,
    });
    const r = verifyLocal(token, keyring, { requiredTool: "memory.store" });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("tool_not_in_scope");
    expect(r.effectiveTools).toEqual(["zep.search"]);
  });

  it("rejects malformed tokens (token_invalid)", () => {
    for (const bad of ["", "no-dot", ".onlysig", "onlypayload.", "a.b.c"]) {
      expect(verifyLocal(bad, keyring, {}).reason).toBe("token_invalid");
    }
  });

  it("rejects a token with no blocks (token_invalid)", () => {
    const token = mintToken(kp.secretKey, [], { kid: KID });
    const r = verifyLocal(token, keyring, {});
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("token_invalid");
  });

  const signPayload = (payload: unknown): string => {
    const pb = new Uint8Array(Buffer.from(JSON.stringify(payload), "utf8"));
    const sig = nacl.sign.detached(pb, kp.secretKey);
    return `${b64url(pb)}.${b64url(sig)}`;
  };

  it("rejects a payload that is JSON null without throwing (token_invalid)", () => {
    const token = `${Buffer.from("null").toString("base64url")}.AAAA`;
    expect(verifyLocal(token, keyring, {}).reason).toBe("token_invalid");
  });

  it("rejects a signed token whose blocks is not an array without throwing", () => {
    const token = signPayload({ v: 1, kid: KID, blocks: "not-an-array" });
    expect(verifyLocal(token, keyring, {}).reason).toBe("token_invalid");
  });

  it("rejects a crafted kid naming an inherited property (constructor)", () => {
    const token = signPayload({
      v: 1,
      kid: "constructor",
      blocks: [{ facts: authorityFacts(["zep.search"]), checks: [], rid: "r", idx: 0 }],
    });
    expect(verifyLocal(token, keyring, {}).reason).toBe("token_invalid");
  });
});
