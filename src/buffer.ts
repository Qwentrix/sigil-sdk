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

export class LogBuffer {
  private buf: AuditEvent[] = [];
  private onThreshold?: () => void;

  /** Register the flusher's immediate-flush callback (fired at the threshold). */
  setThresholdCallback(cb: () => void): void {
    this.onThreshold = cb;
  }

  /** Append an event; evict oldest if over cap; signal the flusher at threshold. */
  push(event: AuditEvent): void {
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
  drain(n: number): AuditEvent[] {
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
        try {
          await this.client.logBatch(events);
          // On success, try to drain any previously-overflowed events.
          await this.overflow.replay(this.client);
        } catch (e) {
          if (e instanceof SigilTransportError) {
            // sigil-core unreachable — persist to disk for later replay.
            for (const ev of events) this.overflow.write(ev);
            break;
          }
          if (e instanceof SigilApiError) {
            // Unexpected status — not retryable; log and drop.
            // eslint-disable-next-line no-console
            console.warn(
              `sigil: log_batch returned unexpected HTTP status; ${events.length} event(s) dropped`,
            );
            break;
          }
          break;
        }
      }
    } finally {
      this.flushing = false;
    }
  }
}
