/**
 * encrypted-interagent-communication-protocol
 *
 * Secure communication protocol for agents with end-to-end encryption and
 * authentication: Ed25519 signatures, X25519 ephemeral ECDH + HKDF-SHA256
 * into AES-256-GCM, explicit trust pinning, replay protection, and an
 * optional single-office HTTP server.
 *
 * Built by Retsumdk
 */

export { ProtocolError, httpStatusFor } from "./errors.js";
export type { ErrorCode } from "./errors.js";
export * from "./types.js";
export { KeyStore } from "./keystore.js";
export { TrustStore, type PinOptions } from "./trust.js";
export { ReplayGuard } from "./replay.js";
export { Post, MAX_PLAINTEXT_BYTES, type PostOptions, type SendOptions } from "./post.js";
export { sealTo, openFrom, type SealedBytes, type OpenInput } from "./cipher.js";
export {
  canonicalHeader,
  validateEnvelope,
  sealEnvelope,
  verifyEnvelope,
} from "./envelope.js";
export {
  ALG_ID,
  SIGN_ALG,
  ECDH_ALG,
  createIdentity,
  publicOf,
  fingerprintOf,
  signBytes,
  verifyBytes,
  ecdhShared,
  deriveKey,
} from "./keys.js";
export { saveState, loadState, STATE_VERSION, emptyState } from "./persistence.js";
export { startServer, DEFAULT_REPLAY_WINDOW_MS, DEFAULT_REPLAY_SKEW_MS } from "./server.js";
export type { ServerOptions, RunningServer } from "./server.js";
