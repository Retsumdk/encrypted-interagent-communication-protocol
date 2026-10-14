import { ProtocolError } from "./errors.js";
import { createIdentity } from "./keys.js";
import type { StoredIdentity } from "./types.js";

/** The local identities this process can send from and receive as. */
export class KeyStore {
  private identities = new Map<string, StoredIdentity>();

  create(id: string, nowMs: number = Date.now()): StoredIdentity {
    if (this.identities.has(id)) {
      throw new ProtocolError("CONFLICT", `identity ${id} already exists`);
    }
    const identity = createIdentity(id, nowMs);
    this.identities.set(id, identity);
    return identity;
  }

  get(id: string): StoredIdentity {
    const identity = this.identities.get(id);
    if (!identity) {
      throw new ProtocolError("NOT_FOUND", `no local identity ${id}; run keygen first`);
    }
    return identity;
  }

  has(id: string): boolean {
    return this.identities.has(id);
  }

  remove(id: string): boolean {
    return this.identities.delete(id);
  }

  list(): StoredIdentity[] {
    return [...this.identities.values()].sort((a, b) => a.id.localeCompare(b.id));
  }

  size(): number {
    return this.identities.size;
  }

  static fromIdentities(identities: StoredIdentity[]): KeyStore {
    const store = new KeyStore();
    for (const identity of identities) {
      store.identities.set(identity.id, identity);
    }
    return store;
  }
}
