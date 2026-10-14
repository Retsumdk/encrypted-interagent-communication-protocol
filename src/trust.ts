import { ProtocolError } from "./errors.js";
import { fingerprintOf } from "./keys.js";
import type { PublicIdentity } from "./types.js";

export interface PinOptions {
  /** Replace an existing pin with different keys (key rotation). */
  force?: boolean;
  /** Epoch-ms override for pinnedAt; defaults to the trust store's clock. */
  pinnedAt?: number;
}

/**
 * Trust store: the set of agent ids whose public keys are accepted.
 *
 * Pins are explicit. A re-pin with *different* keys is rejected unless
 * `force` is set, so an attacker who can inject registrations cannot
 * silently rotate a victim's keys.
 */
export class TrustStore {
  private pinned = new Map<string, PublicIdentity>();
  private readonly now: () => number;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  pin(input: Omit<PublicIdentity, "fingerprint" | "pinnedAt"> & { fingerprint?: string }, opts: PinOptions = {}): PublicIdentity {
    if (typeof input.id !== "string" || input.id.trim().length === 0) {
      throw new ProtocolError("VALIDATION", "identity id must be a non-empty string");
    }
    if (typeof input.sign !== "string" || input.sign.length === 0) {
      throw new ProtocolError("VALIDATION", `trust entry ${input.id} is missing a sign key`);
    }
    if (typeof input.ecdh !== "string" || input.ecdh.length === 0) {
      throw new ProtocolError("VALIDATION", `trust entry ${input.id} is missing an ecdh key`);
    }
    const fingerprint = fingerprintOf(input.sign, input.ecdh);
    const existing = this.pinned.get(input.id);
    if (existing && existing.fingerprint !== fingerprint && !opts.force) {
      throw new ProtocolError(
        "KEYCONFLICT",
        `trust entry ${input.id} already exists with a different fingerprint; pass force to rotate`,
      );
    }
    const entry: PublicIdentity = {
      id: input.id,
      sign: input.sign,
      ecdh: input.ecdh,
      fingerprint,
      pinnedAt: opts.pinnedAt ?? this.now(),
    };
    this.pinned.set(input.id, entry);
    return entry;
  }

  lookup(id: string): PublicIdentity | undefined {
    return this.pinned.get(id);
  }

  require(id: string): PublicIdentity {
    const entry = this.pinned.get(id);
    if (!entry) {
      throw new ProtocolError("UNTRUSTED", `no pinned public keys for agent ${id}`);
    }
    return entry;
  }

  remove(id: string): boolean {
    return this.pinned.delete(id);
  }

  list(): PublicIdentity[] {
    return [...this.pinned.values()].sort((a, b) => a.id.localeCompare(b.id));
  }

  size(): number {
    return this.pinned.size;
  }
}
