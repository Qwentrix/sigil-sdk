/**
 * Bounded ring buffer + background flusher for audit events.
 *
 * Faithful port of sigil-py's `sigil/_buffer.py`, adapted to Node's single-
 * threaded event loop (a `setInterval` timer replaces the Python daemon thread).
 *
 * - LogBuffer: bounded array (cap 1000; oldest evicted when full). Fires an
 *   immediate-flush callback when it reaches 50 events so the flusher does not
 *   wait for the 500 ms timer.
 * - Flusher: drains the buffer every 500 ms (or immediately on the 50-event
 *   signal), calls client.logBatch in chunks of ≤100, and falls back to disk
 *   overflow on a transport error. A re-entrancy guard prevents overlapping
 *   flushes.
 */
import type { SigilClient, AuditEvent } from "./client.js";
import type { OverflowWriter } from "./overflow.js";
import { SigilTransportError, SigilApiError } from "./errors.js";

const FLUSH_THRESHOLD = 50; // events — immediate flush trigger
const FLUSH_INTERVAL_MS = 500; // timer-based flush
const MAX_SEND_BATCH = 100; // mirrors _MAX_BATCH_SIZE in client.ts
const RING_CAP = 1000; // bounded ring — oldest silently evicted

/**
 * SG-9 SP-1 (ENT-91): the buffer carries two event kinds. Tool-invocation events
 * (AuditEvent) keep their exact on-wire shape and have NO kind key. Prompt-log
 * events (`@instrumentedLlm` enrichment) are tagged `_sigilKind` so the flusher and
 * the overflow replayer route them to `client.logPrompt` instead of `client.logBatch`.
 * Defined here (the routing owner) so client/decorators import them without a cycle.
 */
export const PROMPT_LOG_KIND = "prompt_log" as const;

/** A buffered prompt-log row for the Task-Replay prompt lane (hashes + redacted samples only). */
export interface PromptLogEvent {
  _sigilKind: typeof PROMPT_LOG_KIND;
  task_id: string;
  agent_id: string;
  prompt_hash: string;
  prompt_redacted: unknown;
  response_hash: string;
  response_sampled: unknown;
  model: string;
  model_provider: string;
  token_count_input: number;
  token_count_output: number;
  latency_ms: number | null;
}

/** The union of everything the ring buffer / overflow can hold. */
export type BufferedEvent = AuditEvent | PromptLogEvent;

/** Type guard: is this buffered event a prompt-log (vs a tool-invocation) event? */
export function isPromptLog(ev: BufferedEvent): ev is PromptLogEvent {
  return (ev as Partial<PromptLogEvent>)._sigilKind === PROMPT_LOG_KIND;
}

/** Split drained/overflow events into tool events (→ logBatch) and prompt-logs (→ logPrompt). */
export function partitionEvents(events: BufferedEvent[]): {
  tool: AuditEvent[];
  prompts: PromptLogEvent[];
} {
  const tool: AuditEvent[] = [];
  const prompts: PromptLogEvent[] = [];
  for (const ev of events) {
    if (isPromptLog(ev)) prompts.push(ev);
    else tool.push(ev);
  }
  return { tool, prompts };
}

export class LogBuffer {
  private buf: BufferedEvent[] = [];
  private onThreshold?: () => void;

  /** Register the flusher's immediate-flush callback (fired at the threshold). */
  setThresholdCallback(cb: () => void): void {
    this.onThreshold = cb;
  }

  /** Append an event; evict oldest if over cap; signal the flusher at threshold. */
  push(event: BufferedEvent): void {
    this.buf.push(event);
    if (this.buf.length > RING_CAP) {
      this.buf.shift(); // oldest evicted
    }
    // Fire exactly on the crossing (=== not >=) so the flusher is signalled once
    // per fill cycle rather than on every push while the buffer sits ≥ threshold.
    if (this.buf.length === FLUSH_THRESHOLD) {
      this.onThreshold?.();
    }
  }

  /** Remove and return up to `n` events (FIFO). */
  drain(n: number): BufferedEvent[] {
    return this.buf.splice(0, Math.min(n, this.buf.length));
  }

  size(): number {
    return this.buf.length;
  }
}

export class Flusher {
  private timer: ReturnType<typeof setInterval> | null = null;
  private flushing = false;

  constructor(
    private readonly buffer: LogBuffer,
    private readonly client: SigilClient,
    private readonly overflow: OverflowWriter,
  ) {}

  /** Start the periodic flush timer and wire the threshold callback. */
  start(): void {
    this.buffer.setThresholdCallback(() => void this.doFlush());
    this.timer = setInterval(() => void this.doFlush(), FLUSH_INTERVAL_MS);
    // Do not keep the Node process alive solely for the flush timer.
    if (typeof this.timer.unref === "function") this.timer.unref();
  }

  /** Synchronously drain all buffered events (task exit / client close). */
  async flushAll(): Promise<void> {
    await this.doFlush();
  }

  /** Stop the timer; a final flush should be awaited separately via flushAll(). */
  stop(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  private async doFlush(): Promise<void> {
    if (this.flushing) return; // re-entrancy guard
    this.flushing = true;
    try {
      for (;;) {
        const events = this.buffer.drain(MAX_SEND_BATCH);
        if (events.length === 0) break;
        // SG-9 SP-1: a drained page may mix tool-invocation events (→ logBatch) and
        // prompt-log events (→ logPrompt, one call each). Each kind persists its own
        // failures to overflow. Preserve the original loop semantics: stop draining on
        // ANY failure, and only opportunistically replay overflow after a clean page.
        const { tool, prompts } = partitionEvents(events);
        let ok = true;
        if (tool.length > 0 && !(await this.flushToolEvents(tool))) ok = false;
        // Once a prompt-log hits a transport error, sigil-core is unreachable — persist the
        // rest of the page straight to overflow without hammering the network with more
        // per-event calls (each up to the client timeout).
        let promptDown = false;
        for (const ev of prompts) {
          if (promptDown) {
            this.overflow.write(ev);
            ok = false;
            continue;
          }
          const status = await this.flushOnePromptLog(ev);
          if (status === "down") {
            promptDown = true;
            ok = false;
          } else if (status === "drop") {
            ok = false;
          }
        }
        if (!ok) break;
        await this.overflow.replay(this.client);
      }
    } finally {
      this.flushing = false;
    }
  }

  /** Send a batch of tool-invocation events. Returns true on clean delivery. */
  private async flushToolEvents(events: AuditEvent[]): Promise<boolean> {
    try {
      await this.client.logBatch(events);
      return true;
    } catch (e) {
      if (e instanceof SigilTransportError) {
        // sigil-core unreachable — persist to disk for later replay.
        for (const ev of events) this.overflow.write(ev);
        return false;
      }
      if (e instanceof SigilApiError) {
        // eslint-disable-next-line no-console
        console.warn(
          `sigil: log_batch returned unexpected HTTP status; ${events.length} event(s) dropped`,
        );
        return false;
      }
      return false;
    }
  }

  /**
   * Send one prompt-log event (SG-9 SP-1). Returns true on clean delivery. A transport
   * error persists it to overflow (retried on a later clean flush); an unexpected status
   * is dropped. A prompt-log is enrichment atop the authoritative tool-invocation event,
   * so a dropped one never means the call went unaudited.
   */
  private async flushOnePromptLog(ev: PromptLogEvent): Promise<"ok" | "down" | "drop"> {
    try {
      await this.client.logPrompt(ev);
      return "ok";
    } catch (e) {
      if (e instanceof SigilTransportError) {
        // sigil-core unreachable — persist and signal the caller to stop attempting the network.
        this.overflow.write(ev);
        return "down";
      }
      if (e instanceof SigilApiError) {
        // eslint-disable-next-line no-console
        console.warn("sigil: log_prompt returned unexpected HTTP status; 1 prompt-log dropped");
        return "drop";
      }
      return "drop";
    }
  }
}
