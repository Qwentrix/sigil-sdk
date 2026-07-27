/**
 * Unit tests for the disk overflow writer/replayer (src/overflow.ts).
 */
import { describe, it, expect } from "vitest";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { OverflowWriter } from "../src/overflow.js";
import { SigilTransportError, type AuditEvent } from "../src/index.js";

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "sigil-of-"));
}

const EV: AuditEvent = {
  agent_id: "agent-1",
  task_id: "t",
  tool_name: "zep.search",
  tool_namespace: "zep",
  args_hash: "h",
  latency_ms: 1,
  outcome: "denied",
  risk_tier: "low",
};

function ndjsonFiles(dir: string): string[] {
  return fs.readdirSync(dir).filter((f) => f.endsWith(".ndjson"));
}

describe("OverflowWriter", () => {
  it("writes NDJSON with 0600 permissions", () => {
    const dir = tmpDir();
    const w = new OverflowWriter(dir, "agent-1");
    w.write(EV);

    const files = ndjsonFiles(dir);
    expect(files.length).toBe(1);
    const full = path.join(dir, files[0]!);
    const parsed = JSON.parse(fs.readFileSync(full, "utf8").trim()) as AuditEvent;
    expect(parsed.tool_name).toBe("zep.search");
    // POSIX permission bits on the created file.
    expect(fs.statSync(full).mode & 0o777).toBe(0o600);
  });

  it("replays all events then deletes the file on full success", async () => {
    const dir = tmpDir();
    const w = new OverflowWriter(dir, "agent-1");
    w.write(EV);
    w.write(EV);

    const batches: AuditEvent[][] = [];
    const fakeClient = {
      async logBatch(events: AuditEvent[]) {
        batches.push(events);
        return { accepted: events.length };
      },
    };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await w.replay(fakeClient as any);

    expect(batches.flat().length).toBe(2);
    expect(ndjsonFiles(dir).length).toBe(0); // deleted after full replay
  });

  it("leaves the file intact when replay hits a transport error", async () => {
    const dir = tmpDir();
    const w = new OverflowWriter(dir, "agent-1");
    w.write(EV);

    const failClient = {
      async logBatch(): Promise<{ accepted: number }> {
        throw new SigilTransportError("sigil-core down");
      },
    };
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await w.replay(failClient as any);

    expect(ndjsonFiles(dir).length).toBe(1); // kept for the next attempt
  });
});
