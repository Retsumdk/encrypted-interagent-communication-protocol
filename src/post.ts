import { openFrom, sealTo } from "./cipher.js";
import { ProtocolError } from "./errors.js";
import { sealEnvelope, validateEnvelope, verifyEnvelope } from "./envelope.js";
import { b64uDecode } from "./keys.js";
import type { ReplayGuard } from "./replay.js";
import type { KeyStore } from "./keystore.js";
import type { TrustStore } from "./trust.js";
import type { Delivery, Envelope, PostStats } from "./types.js";

export const MAX_PLAINTEXT_BYTES = 1_048_576;

export interface PostOptions {
  keys: KeyStore;
  trust: TrustStore;
  replay: ReplayGuard;
}

export interface SendOptions {
  topic?: string;
}

/** Internal rejection accounting so stats stay accurate on failed receives. */
export class Post {
  readonly keys: KeyStore;
  readonly trust: TrustStore;
  readonly replay: ReplayGuard;
  private stats: PostStats = { sent: 0, delivered: 0, rejected: 0, rejectionsByCode: {} };

  constructor(opts: PostOptions) {
    this.keys = opts.keys;
    this.trust = opts.trust;
    this.replay = opts.replay;
  }

  /** Seal, sign, and address a message. The returned envelope is opaque to callers. */
  send(from: string, to: string, plaintext: string, opts: SendOptions = {}): Envelope {
    if (typeof from !== "string" || from.trim().length === 0) {
      throw new ProtocolError("VALIDATION", "from must be a non-empty string");
    }
    if (typeof to !== "string" || to.trim().length === 0) {
      throw new ProtocolError("VALIDATION", "to must be a non-empty string");
    }
    if (typeof plaintext !== "string") {
      throw new ProtocolError("VALIDATION", "plaintext must be a string");
    }
    const bytes = Buffer.byteLength(plaintext, "utf8");
    if (bytes > MAX_PLAINTEXT_BYTES) {
      throw new ProtocolError("VALIDATION", `plaintext is ${bytes} bytes; the limit is ${MAX_PLAINTEXT_BYTES}`);
    }
    if (from === to) {
      throw new ProtocolError("VALIDATION", "from and to must be different agents");
    }
    const identity = this.keys.get(from);
    const recipient = this.trust.require(to);
    const sealed = sealTo(recipient.ecdh, new TextEncoder().encode(plaintext));
    const envelope = sealEnvelope(
      {
        from,
        to,
        ts: Date.now(),
        nonce: sealed.nonce,
        epk: sealed.epk,
        topic: opts.topic,
        ct: sealed.ct,
        tag: sealed.tag,
      },
      identity.signPrivate,
    );
    this.stats.sent += 1;
    return envelope;
  }

  /**
   * Verify, freshness-check, replay-check, and open an envelope.
   * Every rejection path increments the stats counters before throwing.
   */
  receive(envelope: unknown): Delivery {
    try {
      return this.receiveInner(envelope);
    } catch (error) {
      if (ProtocolError.isProtocolError(error)) {
        this.stats.rejected += 1;
        this.stats.rejectionsByCode[error.code] = (this.stats.rejectionsByCode[error.code] ?? 0) + 1;
      }
      throw error;
    }
  }

  private receiveInner(envelope: unknown): Delivery {
    const env = validateEnvelope(envelope);
    if (env.from === env.to) {
      throw new ProtocolError("VALIDATION", "from and to must be different agents");
    }
    const sender = this.trust.require(env.from);
    verifyEnvelope(env, sender.sign);
    const identity = this.keys.get(env.to);
    this.replay.check(env.nonce, env.ts);
    const plaintextBytes = openFrom(identity.ecdhPrivate, { nonce: env.nonce, epk: env.epk, ct: env.ct, tag: env.tag });
    const plaintext = new TextDecoder().decode(plaintextBytes);
    this.stats.delivered += 1;
    const delivery: Delivery = {
      from: env.from,
      to: env.to,
      ts: env.ts,
      plaintext,
      bytes: plaintextBytes.byteLength,
    };
    if (env.topic !== undefined) {
      delivery.topic = env.topic;
    }
    return delivery;
  }

  /** Byte length sanity guard for callers pre-validating raw input. */
  static plaintextBytes(plaintext: string): number {
    return Buffer.byteLength(plaintext, "utf8");
  }

  statsSnapshot(): PostStats {
    return {
      sent: this.stats.sent,
      delivered: this.stats.delivered,
      rejected: this.stats.rejected,
      rejectionsByCode: { ...this.stats.rejectionsByCode },
    };
  }

  /** Exposed for tests: confirm a nonce decodes to exactly 16 bytes. */
  static validNonce(nonce: string): boolean {
    try {
      return b64uDecode(nonce, "nonce").length === 16;
    } catch {
      return false;
    }
  }
}
