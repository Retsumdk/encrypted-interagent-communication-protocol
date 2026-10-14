import { ProtocolError } from "./errors.js";
import { ALG_ID, b64uDecode, signBytes, verifyBytes } from "./keys.js";
import type { Envelope, EnvelopeHeader } from "./types.js";

const HEADER_KEYS = ["v", "alg", "from", "to", "ts", "nonce", "epk", "topic", "ct", "tag"] as const;

/**
 * Canonical header serialization. The header object is built with fixed key
 * order everywhere, so `JSON.stringify` output is deterministic across
 * runtimes and the signature covers an unambiguous byte string.
 */
export function canonicalHeader(header: EnvelopeHeader): Uint8Array {
  const ordered: Record<string, unknown> = {};
  for (const key of HEADER_KEYS) {
    if (key === "topic" && header.topic === undefined) continue;
    ordered[key] = header[key];
  }
  return new TextEncoder().encode(JSON.stringify(ordered));
}

/** Structural validation. Throws VALIDATION on anything malformed. */
export function validateEnvelope(value: unknown): Envelope {
  if (typeof value !== "object" || value === null) {
    throw new ProtocolError("VALIDATION", "envelope must be a JSON object");
  }
  const env = value as Record<string, unknown>;
  for (const key of ["v", "alg", "from", "to", "ts", "nonce", "epk", "ct", "tag", "sig"]) {
    if (!(key in env)) {
      throw new ProtocolError("VALIDATION", `envelope is missing field ${key}`);
    }
  }
  if (env.v !== 1) {
    throw new ProtocolError("VALIDATION", `unsupported envelope version ${String(env.v)}`);
  }
  if (env.alg !== ALG_ID) {
    throw new ProtocolError("VALIDATION", `unsupported algorithm ${String(env.alg)}`);
  }
  for (const key of ["from", "to"]) {
    if (typeof env[key] !== "string" || (env[key] as string).trim().length === 0) {
      throw new ProtocolError("VALIDATION", `envelope field ${key} must be a non-empty string`);
    }
  }
  if (typeof env.ts !== "number" || !Number.isFinite(env.ts) || env.ts <= 0) {
    throw new ProtocolError("VALIDATION", "envelope field ts must be a positive epoch-ms number");
  }
  if (env.topic !== undefined && (typeof env.topic !== "string" || env.topic.length > 128)) {
    throw new ProtocolError("VALIDATION", "envelope field topic must be a string of at most 128 chars");
  }
  for (const key of ["nonce", "epk", "ct", "tag", "sig"]) {
    if (typeof env[key] !== "string" || (env[key] as string).length === 0) {
      throw new ProtocolError("VALIDATION", `envelope field ${key} must be a non-empty base64url string`);
    }
  }
  b64uDecode(env.nonce as string, "nonce");
  b64uDecode(env.ct as string, "ciphertext");
  b64uDecode(env.tag as string, "auth tag");
  b64uDecode(env.sig as string, "signature");
  return env as unknown as Envelope;
}

export function sealEnvelope(
  header: Omit<EnvelopeHeader, "v" | "alg">,
  signPrivateJwk: string,
): Envelope {
  const full: EnvelopeHeader = { v: 1, alg: ALG_ID, ...header };
  const headerBytes = canonicalHeader(full);
  const sig = signBytes(signPrivateJwk, headerBytes);
  return { ...full, sig };
}

/** Verify the envelope signature against the sender's pinned Ed25519 key. Throws TAMPER. */
export function verifyEnvelope(env: Envelope, signPublicJwk: string): void {
  const headerBytes = canonicalHeader({
    v: env.v,
    alg: env.alg,
    from: env.from,
    to: env.to,
    ts: env.ts,
    nonce: env.nonce,
    epk: env.epk,
    topic: env.topic,
    ct: env.ct,
    tag: env.tag,
  });
  if (!verifyBytes(signPublicJwk, headerBytes, env.sig)) {
    throw new ProtocolError("TAMPER", "envelope signature verification failed");
  }
}
