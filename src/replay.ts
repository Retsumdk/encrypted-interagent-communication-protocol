import { ProtocolError } from "./errors.js";
import type { PersistedNonces } from "./types.js";

/**
 * Replay protection: freshness window + seen-nonce registry.
 *
 * `check` must be called before a message is accepted. Stale timestamps
 * (outside the skew window) are rejected first so an attacker cannot flood
 * the registry with ancient nonces; seen nonces within the window are
 * rejected second; accepted nonces are recorded with an expiry of
 * `ts + windowMs + skewMs` so they stay recorded for as long as a delayed
 * duplicate could still pass the freshness check.
 */
export class ReplayGuard {
  private seen = new Map<string, number>();
  private readonly windowMs: number;
  private readonly skewMs: number;
  private readonly now: () => number;

  constructor(windowMs: number, skewMs: number, now: () => number = Date.now) {
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new ProtocolError("CONFIG", "replay windowMs must be a positive number");
    }
    if (!Number.isFinite(skewMs) || skewMs < 0) {
      throw new ProtocolError("CONFIG", "replay skewMs must be a non-negative number");
    }
    this.windowMs = windowMs;
    this.skewMs = skewMs;
    this.now = now;
  }

  check(nonce: string, ts: number): void {
    const nowMs = this.now();
    if (ts > nowMs + this.skewMs) {
      throw new ProtocolError("STALE", `message timestamp ${ts} is in the future beyond the ${this.skewMs}ms skew`);
    }
    if (ts < nowMs - this.skewMs) {
      throw new ProtocolError("STALE", `message timestamp ${ts} is older than the ${this.skewMs}ms freshness window`);
    }
    if (this.seen.has(nonce)) {
      throw new ProtocolError("REPLAY", "nonce has already been accepted");
    }
    this.seen.set(nonce, ts + this.windowMs + this.skewMs);
  }

  /** Drop expired nonce records. Returns how many were removed. */
  prune(): number {
    const nowMs = this.now();
    let removed = 0;
    for (const [nonce, expiresAt] of this.seen) {
      if (expiresAt < nowMs) {
        this.seen.delete(nonce);
        removed += 1;
      }
    }
    return removed;
  }

  size(): number {
    return this.seen.size;
  }

  /** Hydrate from persisted state; entries already expired are dropped. */
  restore(entries: PersistedNonces[]): void {
    const nowMs = this.now();
    for (const entry of entries) {
      if (entry.expiresAt >= nowMs) {
        this.seen.set(entry.nonce, entry.expiresAt);
      }
    }
  }

  export(): PersistedNonces[] {
    return [...this.seen.entries()].map(([nonce, expiresAt]) => ({ nonce, expiresAt }));
  }
}
