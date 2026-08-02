/**
 * Disk overflow writer + replayer for audit events.
 *
 * Faithful port of sigil-py's `sigil/_overflow.py`.
 *
 * Events are written here when sigil-core is unreachable during a flush, when
 * the ring buffer is full, or on a fail-closed denial (for later replay). Each
 * overflow file is newline-delimited JSON (NDJSON), one event per line, named
 * `{agentId}_{YYYY-MM-DD}.ndjson` under SIGIL_OVERFLOW_DIR (default
 * `~/.sigil/overflow/`). On a subsequent successful flush the writer drains and
 * replays the files in chronological order, chunking to ≤100 events per call.
 *
 * Security / disk bounds: the directory is created 0o700 (owner-only) and files
 * 0o600 (owner read/write). Once a daily file reaches 50 MiB new events are
 * dropped (counted in `dropCount`) rather than growing without bound.
 */
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import type { SigilClient } from "./client.js";
import { partitionEvents, type BufferedEvent } from "./buffer.js";

const DEFAULT_OVERFLOW_DIR = path.join(os.homedir(), ".sigil", "overflow");
const MAX_OVERFLOW_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB
const REPLAY_CHUNK = 100;

export class OverflowWriter {
  private readonly dir: string;
  private readonly agentId: string;
  private readonly writable: boolean;
  private _dropCount = 0;

  constructor(overflowDir: string | undefined, agentId: string) {
    this.dir = overflowDir || process.env["SIGIL_OVERFLOW_DIR"] || DEFAULT_OVERFLOW_DIR;
    this.agentId = agentId || "unknown";
    this.writable = this.initDir();
  }

  /** Number of events dropped because the overflow file hit the size cap. */
  get dropCount(): number {
    return this._dropCount;
  }

  /** Configured overflow directory (may or may not be writable). */
  get directory(): string {
    return this.dir;
  }

  private initDir(): boolean {
    try {
      // Owner-only directory (0o700). recursive:true is a no-op if it exists.
      fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      return true;
    } catch {
      // eslint-disable-next-line no-console
      console.warn(
        `sigil: overflow dir ${this.dir} is not writable — disk overflow disabled; ` +
          "events may be lost when sigil-core is unreachable",
      );
      return false;
    }
  }

  private currentPath(): string {
    const today = new Date().toISOString().slice(0, 10); // UTC YYYY-MM-DD
    // Sanitize the agent id so a hostile/misconfigured SIGIL_AGENT_ID (e.g.
    // "../../etc/x") cannot escape the overflow directory via path.join.
    const safeId = this.agentId.replace(/[^A-Za-z0-9_-]/g, "_");
    return path.join(this.dir, `${safeId}_${today}.ndjson`);
  }

  /** Append one event to the current day's overflow file (best-effort). */
  write(event: BufferedEvent): void {
    if (!this.writable) return;
    try {
      const p = this.currentPath();
      // Enforce the per-file size cap. The flusher is the single writer, so the
      // stat→write sequence is a benign race (worst case: a slightly oversized file).
      try {
        if (fs.statSync(p).size >= MAX_OVERFLOW_FILE_BYTES) {
          // eslint-disable-next-line no-console
          console.warn(
            `sigil: overflow file ${p} is full (>= ${MAX_OVERFLOW_FILE_BYTES} bytes); ` +
              "event dropped — sigil-core has been unreachable too long",
          );
          this._dropCount += 1;
          return;
        }
      } catch {
        // file does not exist yet — proceed normally
      }
      // Create / append with restricted permissions (0o600).
      const line = JSON.stringify(event) + "\n";
      const fd = fs.openSync(p, "a", 0o600);
      try {
        fs.writeSync(fd, line);
      } finally {
        fs.closeSync(fd);
      }
    } catch {
      // graceful degradation — never crash the host app
    }
  }

  /**
   * Drain all overflow files and send to sigil-core (best-effort). Called after
   * a successful log_batch. A file is deleted only when ALL its events are
   * accepted; a partial-replay failure leaves it intact for the next attempt.
   */
  async replay(client: SigilClient): Promise<void> {
    if (!this.writable) return;
    let entries: string[];
    try {
      entries = fs
        .readdirSync(this.dir)
        .filter((e) => e.endsWith(".ndjson"))
        .sort();
    } catch {
      return;
    }
    for (const filename of entries) {
      await this.replayFile(path.join(this.dir, filename), client);
    }
  }

  private async replayFile(p: string, client: SigilClient): Promise<void> {
    let lines: string[];
    try {
      lines = fs
        .readFileSync(p, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
    } catch {
      return;
    }
    if (lines.length === 0) {
      try {
        fs.unlinkSync(p);
      } catch {
        /* ignore */
      }
      return;
    }

    const events: BufferedEvent[] = [];
    for (const line of lines) {
      try {
        events.push(JSON.parse(line) as BufferedEvent);
      } catch {
        // skip corrupt lines
      }
    }

    // SG-9 SP-1: a file may hold both tool-invocation events (→ logBatch) and prompt-log
    // events (→ logPrompt). Route each kind to its own endpoint; a prompt-log replayed
    // through logBatch would be a malformed tool event.
    const { tool, prompts } = partitionEvents(events);

    let allOk = true;
    for (let i = 0; i < tool.length; i += REPLAY_CHUNK) {
      try {
        await client.logBatch(tool.slice(i, i + REPLAY_CHUNK));
      } catch {
        // Any delivery failure (transport, unexpected status, or otherwise)
        // leaves the file intact for the next successful connection.
        allOk = false;
        break;
      }
    }
    if (allOk) {
      for (const ev of prompts) {
        try {
          await client.logPrompt(ev);
        } catch {
          allOk = false;
          break;
        }
      }
    }

    if (allOk) {
      try {
        fs.unlinkSync(p);
      } catch {
        /* ignore */
      }
    }
  }
}
