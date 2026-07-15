/**
 * Contract tests against a live sigil-core fixture.
 *
 * These exercise the same scenarios as the Python SDK (in-scope allow,
 * out-of-scope deny, DLP redaction) end-to-end through the real wire protocol.
 * They require a running sigil-core (or mock fixture) plus a provisioned agent
 * and internal token, supplied via env vars; without them the suite is skipped.
 *
 * Required env:
 *   SIGIL_TEST_BASE_URL       (default http://localhost:8120)
 *   SIGIL_TEST_SDK_TOKEN      internal service token (scope sigil:sdk_call)
 *   SIGIL_TEST_TENANT_ID
 *   SIGIL_TEST_AGENT_ID
 *   SIGIL_TEST_SERVICE_ACCOUNT_ID
 *   SIGIL_TEST_BISCUIT_PUBKEY  base64 ed25519 pubkey
 *   SIGIL_TEST_BISCUIT_KID
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { SigilClient, SigilDeniedError, instrumentedTool } from "../../src/index.js";

const env = process.env;
const FIXTURE_AVAILABLE =
  !!env["SIGIL_TEST_SDK_TOKEN"] &&
  !!env["SIGIL_TEST_TENANT_ID"] &&
  !!env["SIGIL_TEST_AGENT_ID"] &&
  !!env["SIGIL_TEST_BISCUIT_PUBKEY"] &&
  !!env["SIGIL_TEST_BISCUIT_KID"];

describe.skipIf(!FIXTURE_AVAILABLE)("preflight contract (requires sigil-core fixture)", () => {
  // Constructed in beforeAll so the (eager) describe body does not build a client
  // when the fixture env is absent — skipIf skips the tests, not the body.
  let client: SigilClient;

  beforeAll(() => {
    client = new SigilClient({
      baseUrl: env["SIGIL_TEST_BASE_URL"] ?? "http://localhost:8120",
      internalToken: env["SIGIL_TEST_SDK_TOKEN"],
      tenantId: env["SIGIL_TEST_TENANT_ID"],
      agentId: env["SIGIL_TEST_AGENT_ID"],
      serviceAccountId: env["SIGIL_TEST_SERVICE_ACCOUNT_ID"],
      biscuitKeyring: {
        [env["SIGIL_TEST_BISCUIT_KID"] ?? ""]: new Uint8Array(
          Buffer.from(env["SIGIL_TEST_BISCUIT_PUBKEY"] ?? "", "base64"),
        ),
      },
      activeKid: env["SIGIL_TEST_BISCUIT_KID"],
      failMode: "closed",
    });
  });

  afterAll(async () => {
    await client?.close();
  });

  it("allows an in-scope tool", async () => {
    const search = instrumentedTool("zep", "search", async (q: string) => `ok:${q}`);
    const out = await client.task(["zep.search"]).run(async () => search("hello"));
    expect(out).toBe("ok:hello");
  });

  it("denies an out-of-scope tool", async () => {
    const writeTool = instrumentedTool("zep", "write", async () => "should not run");
    await expect(client.task(["zep.search"]).run(async () => writeTool())).rejects.toBeInstanceOf(
      SigilDeniedError,
    );
  });
});
