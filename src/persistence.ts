import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { ProtocolError } from "./errors.js";
import type { PersistedState, PersistedNonces, PublicIdentity, StoredIdentity } from "./types.js";

const STATE_VERSION = 1 as const;

function emptyState(): PersistedState {
  return { version: STATE_VERSION, identities: [], trust: [], nonces: [] };
}

function asStoredIdentity(value: unknown, index: number): StoredIdentity {
  if (typeof value !== "object" || value === null) {
    throw new ProtocolError("CORRUPTION", `state identities[${index}] is not an object`);
  }
  const v = value as Record<string, unknown>;
  for (const key of ["id", "sign", "ecdh", "signPrivate", "ecdhPrivate", "fingerprint", "pinnedAt", "createdAt"]) {
    if (typeof v[key] !== "string" && typeof v[key] !== "number") {
      throw new ProtocolError("CORRUPTION", `state identities[${index}] is missing field ${key}`);
    }
  }
  return v as unknown as StoredIdentity;
}

function asPublicIdentity(value: unknown, index: number): PublicIdentity {
  if (typeof value !== "object" || value === null) {
    throw new ProtocolError("CORRUPTION", `state trust[${index}] is not an object`);
  }
  const v = value as Record<string, unknown>;
  for (const key of ["id", "sign", "ecdh", "fingerprint", "pinnedAt"]) {
    if (typeof v[key] !== "string" && typeof v[key] !== "number") {
      throw new ProtocolError("CORRUPTION", `state trust[${index}] is missing field ${key}`);
    }
  }
  return v as unknown as PublicIdentity;
}

function asNonce(value: unknown, index: number): PersistedNonces {
  if (typeof value !== "object" || value === null) {
    throw new ProtocolError("CORRUPTION", `state nonces[${index}] is not an object`);
  }
  const v = value as Record<string, unknown>;
  if (typeof v.nonce !== "string" || typeof v.expiresAt !== "number") {
    throw new ProtocolError("CORRUPTION", `state nonces[${index}] is malformed`);
  }
  return { nonce: v.nonce, expiresAt: v.expiresAt };
}

/** Atomic save: write to a tmp sibling, fsync-free rename into place. */
export function saveState(path: string, state: PersistedState): void {
  if (state.version !== STATE_VERSION) {
    throw new ProtocolError("CONFIG", `cannot persist state version ${String(state.version)}`);
  }
  const dir = dirname(path);
  if (dir && dir !== ".") {
    mkdirSync(dir, { recursive: true });
  }
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
  renameSync(tmp, path);
}

/** Load state; a missing file yields an empty default. Malformed files are CORRUPTION. */
export function loadState(path: string): PersistedState {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return emptyState();
    }
    throw new ProtocolError("CORRUPTION", `cannot read state file ${path}: ${String(error)}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ProtocolError("CORRUPTION", `state file ${path} is not valid JSON`);
  }
  if (typeof parsed !== "object" || parsed === null) {
    throw new ProtocolError("CORRUPTION", `state file ${path} is not a JSON object`);
  }
  const state = parsed as Record<string, unknown>;
  if (state.version !== STATE_VERSION) {
    throw new ProtocolError("CORRUPTION", `state file ${path} has unsupported version ${String(state.version)}`);
  }
  if (!Array.isArray(state.identities) || !Array.isArray(state.trust) || !Array.isArray(state.nonces)) {
    throw new ProtocolError("CORRUPTION", `state file ${path} is missing identities/trust/nonces arrays`);
  }
  return {
    version: STATE_VERSION,
    identities: state.identities.map(asStoredIdentity),
    trust: state.trust.map(asPublicIdentity),
    nonces: state.nonces.map(asNonce),
  };
}

export { STATE_VERSION, emptyState };
