/**
 * Shared types for the encrypted inter-agent communication protocol.
 */

/** A key pair stored as JWK JSON strings (private JWK includes `d`). */
export interface JwkPair {
  /** Private JWK (JSON string). */
  privateKey: string;
  /** Public JWK (JSON string). */
  publicKey: string;
}

/** Public identity material safe to share and pin in a trust store. */
export interface PublicIdentity {
  id: string;
  /** Ed25519 public JWK (JSON string) used for signatures. */
  sign: string;
  /** X25519 public JWK (JSON string) used for ECDH key agreement. */
  ecdh: string;
  /** SHA-256 hex fingerprint over both public keys. */
  fingerprint: string;
  /** Epoch-ms when the identity was pinned into a trust store. */
  pinnedAt: number;
}

/** A full identity: public material plus private keys. */
export interface StoredIdentity extends PublicIdentity {
  /** Ed25519 private JWK (JSON string). */
  signPrivate: string;
  /** X25519 private JWK (JSON string). */
  ecdhPrivate: string;
  createdAt: number;
}

/** Envelope header. Field order is canonical — signatures cover exactly this JSON. */
export interface EnvelopeHeader {
  v: 1;
  alg: string;
  from: string;
  to: string;
  /** Epoch-ms send time; receivers reject envelopes outside the freshness skew. */
  ts: number;
  /** Base64url 16-byte random nonce; also seeds the HKDF salt and GCM IV. */
  nonce: string;
  /** Base64url ephemeral X25519 public key (`x` component). */
  epk: string;
  /** Optional routing label, authenticated by the signature. */
  topic?: string;
  /** Base64url AES-256-GCM ciphertext. */
  ct: string;
  /** Base64url 16-byte GCM authentication tag. */
  tag: string;
}

/** A sealed, signed envelope. */
export interface Envelope extends EnvelopeHeader {
  /** Base64url Ed25519 signature over the canonical header JSON. */
  sig: string;
}

/** A successfully received and opened message. */
export interface Delivery {
  from: string;
  to: string;
  topic?: string;
  ts: number;
  plaintext: string;
  bytes: number;
}

/** Aggregate counters for a Post office. */
export interface PostStats {
  sent: number;
  delivered: number;
  rejected: number;
  rejectionsByCode: Record<string, number>;
}

export interface PersistedNonces {
  nonce: string;
  expiresAt: number;
}

export interface PersistedState {
  version: 1;
  identities: StoredIdentity[];
  trust: PublicIdentity[];
  nonces: PersistedNonces[];
}
