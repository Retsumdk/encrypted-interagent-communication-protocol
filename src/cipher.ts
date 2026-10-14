import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes } from "node:crypto";
import type { DecipherGCM } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { ProtocolError } from "./errors.js";
import { ALG_ID, b64uDecode, b64uEncode, deriveKey, ecdhShared } from "./keys.js";

const NONCE_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HKDF_INFO = new TextEncoder().encode(`${ALG_ID} v1 message key`);

export interface SealedBytes {
  nonce: string;
  epk: string;
  ct: string;
  tag: string;
}

export interface OpenInput {
  nonce: string;
  epk: string;
  ct: string;
  tag: string;
}

/**
 * Seal plaintext to a recipient's X25519 public key.
 *
 * Each message uses a fresh ephemeral X25519 key pair. The ECDH shared
 * secret is expanded with HKDF-SHA256 (salt = nonce, info = protocol label)
 * into an AES-256-GCM key; the first 12 nonce bytes are the GCM IV.
 */
export function sealTo(recipientEcdhPublicJwk: string, plaintext: Uint8Array): SealedBytes {
  const ephemeral = generateKeyPairSync("x25519");
  const ephemeralPriv = (ephemeral.privateKey as KeyObject).export({ format: "jwk" }) as Record<string, string>;
  const ephemeralPub = (ephemeral.publicKey as KeyObject).export({ format: "jwk" }) as Record<string, string>;
  const nonceBytes = randomBytes(NONCE_BYTES);
  const shared = ecdhShared(JSON.stringify(ephemeralPriv), recipientEcdhPublicJwk);
  const key = deriveKey(shared, nonceBytes, HKDF_INFO);
  const iv = nonceBytes.subarray(0, IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    nonce: b64uEncode(nonceBytes),
    epk: ephemeralPub.x ?? "",
    ct: b64uEncode(ct),
    tag: b64uEncode(tag),
  };
}

/** Open a sealed message with our X25519 private key. Throws TAMPER on any auth failure. */
export function openFrom(recipientEcdhPrivateJwk: string, input: OpenInput): Uint8Array {
  const nonceBytes = b64uDecode(input.nonce, "nonce");
  if (nonceBytes.length !== NONCE_BYTES) {
    throw new ProtocolError("VALIDATION", `nonce must be ${NONCE_BYTES} bytes`);
  }
  const tagBytes = b64uDecode(input.tag, "auth tag");
  if (tagBytes.length !== TAG_BYTES) {
    throw new ProtocolError("VALIDATION", `auth tag must be ${TAG_BYTES} bytes`);
  }
  const shared = ecdhShared(recipientEcdhPrivateJwk, JSON.stringify({ kty: "OKP", crv: "X25519", x: input.epk }));
  const key = deriveKey(shared, nonceBytes, HKDF_INFO);
  const iv = nonceBytes.subarray(0, IV_BYTES);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv) as unknown as DecipherGCM;
    decipher.setAuthTag(Buffer.from(tagBytes));
    return new Uint8Array(Buffer.concat([decipher.update(b64uDecode(input.ct, "ciphertext")), decipher.final()]));
  } catch {
    throw new ProtocolError("TAMPER", "decryption failed: ciphertext, tag, or keys do not match");
  }
}
