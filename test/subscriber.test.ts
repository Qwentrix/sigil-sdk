/**
 * Unit tests for RevocationSubscriber.apply() — the tenant guard, self-agent
 * relevance filter, and flood protection. apply() is exercised directly (no
 * Redis connection is opened; start() is never called).
 */
import { describe, it, expect } from "vitest";
import { RevocationSubscriber } from "../src/subscriber.js";

const TENANT = "tenant-1";
const AGENT = "agent-1";

interface Payload {
  scope: string;
  agent_id?: string;
  task_id?: string;
  tenant_id?: string;
  reason?: string;
}

function newSub(): RevocationSubscriber {
  return new RevocationSubscriber(TENANT, AGENT, "redis://unused:6379");
}

function apply(sub: RevocationSubscriber, p: Payload): void {
  // apply() is private; invoke it directly for a pure in-memory test.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (sub as any).apply(p);
}

describe("RevocationSubscriber.apply", () => {
  it("records an agent-scope revocation for OUR agent in OUR tenant", () => {
    const sub = newSub();
    apply(sub, { scope: "agent", agent_id: AGENT, tenant_id: TENANT });
    expect(sub.isRevoked(AGENT, undefined)).toBe(true);
  });

  it("ignores an agent-scope revocation for a DIFFERENT agent", () => {
    const sub = newSub();
    apply(sub, { scope: "agent", agent_id: "other-agent", tenant_id: TENANT });
    expect(sub.isRevoked("other-agent", undefined)).toBe(false);
    expect(sub.isRevoked(AGENT, undefined)).toBe(false);
  });

  it("ignores an agent-scope revocation from a DIFFERENT tenant", () => {
    const sub = newSub();
    apply(sub, { scope: "agent", agent_id: AGENT, tenant_id: "tenant-2" });
    expect(sub.isRevoked(AGENT, undefined)).toBe(false);
  });

  it("tenant-scope revocation flags our own agent only when the tenant matches", () => {
    const sub = newSub();
    apply(sub, { scope: "tenant", tenant_id: "tenant-2" });
    expect(sub.isRevoked(AGENT, undefined)).toBe(false);
    apply(sub, { scope: "tenant", tenant_id: TENANT });
    expect(sub.isRevoked(AGENT, undefined)).toBe(true);
  });

  it("task-scope revocation revokes both the task and our agent", () => {
    const sub = newSub();
    apply(sub, { scope: "task", agent_id: AGENT, task_id: "task-9", tenant_id: TENANT });
    expect(sub.isRevoked("nonmatching", "task-9")).toBe(true); // task key present
    expect(sub.isRevoked(AGENT, undefined)).toBe(true); // agent also ceased
  });

  it("ignores a task-scope revocation for another agent's task", () => {
    const sub = newSub();
    apply(sub, { scope: "task", agent_id: "other", task_id: "task-9", tenant_id: TENANT });
    expect(sub.isRevoked("x", "task-9")).toBe(false);
  });

  it("a flood of foreign-agent revocations cannot evict our own revocation", () => {
    const sub = newSub();
    // Our revocation first.
    apply(sub, { scope: "agent", agent_id: AGENT, tenant_id: TENANT });
    expect(sub.isRevoked(AGENT, undefined)).toBe(true);
    // 15k foreign-agent revocations — all filtered out (not recorded), so they
    // cannot FIFO-evict our own entry from the bounded registry.
    for (let i = 0; i < 15_000; i++) {
      apply(sub, { scope: "agent", agent_id: `foreign-${i}`, tenant_id: TENANT });
    }
    expect(sub.isRevoked(AGENT, undefined)).toBe(true);
  });

  it("accepts a payload with an absent tenant_id (backward compat) for our agent", () => {
    const sub = newSub();
    apply(sub, { scope: "agent", agent_id: AGENT });
    expect(sub.isRevoked(AGENT, undefined)).toBe(true);
  });
});
