import {
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import type { KeyObject, KeyType } from "node:crypto";
import { ProtocolError } from "./errors.js";
import type { JwkPair, StoredIdentity } from "./types.js";

export const ALG_ID = "ECDH-X25519+HKDF-SHA256/AES-256-GCM";
export const SIGN_ALG = "ed25519";
export const ECDH_ALG = "x25519";

export function b64uEncode(buf: Uint8Array): string {
  return Buffer.from(buf).toString("base64url");
}

export function b64uDecode(value: string, label: string): Uint8Array {
  if (value.length === 0) {
    throw new ProtocolError("VALIDATION", `${label} must not be empty`);
  }
  const buf = Buffer.from(value, "base64url");
  if (buf.length === 0 || buf.toString("base64url") !== value) {
    throw new ProtocolError("VALIDATION", `${label} is not valid base64url`);
  }
  return new Uint8Array(buf);
}

function jwkFor(kty: string, crv: string, type: KeyType, pair: ReturnType<typeof generateKeyPairSync>): JwkPair {
  const privateJwk = (pair.privateKey as KeyObject).export({ format: "jwk" }) as Record<string, string>;
  const publicJwk = (pair.publicKey as KeyObject).export({ format: "jwk" }) as Record<string, string>;
  if (privateJwk.kty !== kty || privateJwk.crv.toLowerCase() !== crv.toLowerCase()) {
    throw new ProtocolError("CONFIG", `unexpected JWK for ${type}`);
  }
  return { privateKey: JSON.stringify(privateJwk), publicKey: JSON.stringify(publicJwk) };
}

function keyFromJwk(json: string, label: string, isPrivate: boolean): KeyObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new ProtocolError("VALIDATION", `${label} is not valid JWK JSON`);
  }
  const jwk = parsed as Record<string, unknown>;
  if (typeof jwk !== "object" || jwk === null || typeof jwk.kty !== "string" || typeof jwk.crv !== "string") {
    throw new ProtocolError("VALIDATION", `${label} is not a JWK`);
  }
  if (isPrivate && typeof jwk.d !== "string") {
    throw new ProtocolError("VALIDATION", `${label} is missing the private component`);
  }
  try {
    return isPrivate
      ? createPrivateKey({ key: jwk as never, format: "jwk" })
      : createPublicKey({ key: jwk as never, format: "jwk" });
  } catch {
    throw new ProtocolError("VALIDATION", `${label} is not a usable JWK key`);
  }
}

export function fingerprintOf(signPublicJwk: string, ecdhPublicJwk: string): string {
  const sign = keyFromJwk(signPublicJwk, "sign public key", false);
  const ecdh = keyFromJwk(ecdhPublicJwk, "ecdh public key", false);
  const signX = (sign.export({ format: "jwk" }) as Record<string, string>).x ?? "";
  const ecdhX = (ecdh.export({ format: "jwk" }) as Record<string, string>).x ?? "";
  return createHash("sha256").update(`${SIGN_ALG}:${signX}|${ECDH_ALG}:${ecdhX}`).digest("hex");
}

export function createIdentity(id: string, nowMs: number): StoredIdentity {
  if (typeof id !== "string" || id.trim().length === 0) {
    throw new ProtocolError("VALIDATION", "identity id must be a non-empty string");
  }
  const sign = generateKeyPairSync(SIGN_ALG);
  const ecdh = generateKeyPairSync(ECDH_ALG);
  const signPair = jwkFor("OKP", SIGN_ALG, "ed25519", sign);
  const ecdhPair = jwkFor("OKP", ECDH_ALG, "x25519", ecdh);
  return {
    id,
    sign: signPair.publicKey,
    ecdh: ecdhPair.publicKey,
    signPrivate: signPair.privateKey,
    ecdhPrivate: ecdhPair.privateKey,
    fingerprint: fingerprintOf(signPair.publicKey, ecdhPair.publicKey),
    pinnedAt: nowMs,
    createdAt: nowMs,
  };
}

export function publicOf(identity: StoredIdentity): Omit<StoredIdentity, "signPrivate" | "ecdhPrivate" | "createdAt"> {
  return {
    id: identity.id,
    sign: identity.sign,
    ecdh: identity.ecdh,
    fingerprint: identity.fingerprint,
    pinnedAt: identity.pinnedAt,
  };
}

export function signBytes(signPrivateJwk: string, data: Uint8Array, label = "sign private key"): string {
  const key = keyFromJwk(signPrivateJwk, label, true);
  return b64uEncode(cryptoSign(null, data, key));
}

export function verifyBytes(signPublicJwk: string, data: Uint8Array, sigB64u: string): boolean {
  let sig: Uint8Array;
  try {
    sig = b64uDecode(sigB64u, "signature");
  } catch {
    return false;
  }
  try {
    const key = keyFromJwk(signPublicJwk, "sign public key", false);
    return cryptoVerify(null, data, key, sig);
  } catch {
    return false;
  }
}

/** Raw X25519 ECDH shared secret between our private key and a peer public key. */
export function ecdhShared(ecdhPrivateJwk: string, peerEcdhPublicJwk: string): Uint8Array {
  const priv = keyFromJwk(ecdhPrivateJwk, "ecdh private key", true);
  const pub = keyFromJwk(peerEcdhPublicJwk, "ecdh public key", false);
  let shared: ArrayBuffer;
  try {
    shared = diffieHellman({ privateKey: priv, publicKey: pub }) as unknown as ArrayBuffer;
  } catch {
    throw new ProtocolError("VALIDATION", "ECDH failed: incompatible keys");
  }
  return new Uint8Array(shared);
}

/** HKDF-SHA256 over the shared secret; salt and info bind the derivation to this protocol. */
export function deriveKey(shared: Uint8Array, salt: Uint8Array, info: Uint8Array): Buffer {
  return Buffer.from(hkdfSync("sha256", shared, salt, info, 32));
}
