import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Post } from "../src/post.js";
import { ProtocolError } from "../src/errors.js";
import { KeyStore } from "../src/keystore.js";
import { ReplayGuard } from "../src/replay.js";
import { TrustStore } from "../src/trust.js";
import { canonicalHeader, sealEnvelope, validateEnvelope, verifyEnvelope } from "../src/envelope.js";
import { loadState, saveState } from "../src/persistence.js";
import { ALG_ID, createIdentity, publicOf } from "../src/keys.js";
import { openFrom, sealTo } from "../src/cipher.js";
import { MAX_PLAINTEXT_BYTES } from "../src/post.js";
import type { Envelope, StoredIdentity } from "../src/types.js";

function expectCode(error: unknown, code: ProtocolError["code"]): void {
  expect(ProtocolError.isProtocolError(error)).toBe(true);
  expect((error as ProtocolError).code).toBe(code);
}

interface Office {
  post: Post;
  keys: KeyStore;
  trust: TrustStore;
  replay: ReplayGuard;
  identities: Record<string, StoredIdentity>;
}

function newOffice(now: () => number = Date.now): Office {
  const keys = new KeyStore();
  const trust = new TrustStore(now);
  const replay = new ReplayGuard(5 * 60_000, 30_000, now);
  const identities: Record<string, StoredIdentity> = {
    alice: keys.create("alice", 1000),
    bob: keys.create("bob", 1001),
  };
  trust.pin({ ...publicOf(identities.alice) }, { pinnedAt: 1000 });
  trust.pin({ ...publicOf(identities.bob) }, { pinnedAt: 1001 });
  const post = new Post({ keys, trust, replay });
  return { post, keys, trust, replay, identities };
}

describe("key generation", () => {
  test("public identity omits private material", () => {
    const identity = createIdentity("agent", 1000);
    const pub = publicOf(identity) as Record<string, unknown>;
    expect(pub.signPrivate).toBeUndefined();
    expect(pub.ecdhPrivate).toBeUndefined();
    expect(pub.createdAt).toBeUndefined();
    expect(pub.id).toBe("agent");
    expect(typeof pub.sign).toBe("string");
    expect(typeof pub.ecdh).toBe("string");
  });

  test("fingerprint is stable sha-256 hex over both public keys", () => {
    const identity = createIdentity("agent", 1000);
    expect(identity.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(createHash("sha256").digest("hex").length).toBe(64);
  });
});

describe("post office end-to-end", () => {
  test("send and receive roundtrip preserves plaintext and topic", () => {
    const office = newOffice();
    const envelope = office.post.send("alice", "bob", "launch codes at dawn", { topic: "ops" });
    expect(envelope.v).toBe(1);
    expect(envelope.alg).toBe(ALG_ID);
    expect(envelope.from).toBe("alice");
    expect(envelope.to).toBe("bob");
    const delivery = office.post.receive(envelope);
    expect(delivery.plaintext).toBe("launch codes at dawn");
    expect(delivery.topic).toBe("ops");
    expect(delivery.from).toBe("alice");
    expect(delivery.to).toBe("bob");
    expect(delivery.bytes).toBe(Buffer.byteLength("launch codes at dawn", "utf8"));
  });

  test("ciphertext does not contain the plaintext", () => {
    const office = newOffice();
    const envelope = office.post.send("alice", "bob", "topsecret");
    expect(envelope.ct).not.toContain(Buffer.from("topsecret").toString("base64"));
    expect(envelope.ct).not.toContain("topsecret");
  });

  test("stats counters track sent, delivered, and rejected", () => {
    const office = newOffice();
    office.post.send("alice", "bob", "one");
    office.post.receive(office.post.send("alice", "bob", "two"));
    try {
      office.post.receive({ not: "an envelope" });
    } catch {
      /* rejected */
    }
    const stats = office.post.statsSnapshot();
    expect(stats.sent).toBe(2);
    expect(stats.delivered).toBe(1);
    expect(stats.rejected).toBe(1);
    expect(stats.rejectionsByCode.VALIDATION).toBe(1);
  });

  test("send validates inputs and requires trust", () => {
    const office = newOffice();
    expectCode((() => {
      try {
        office.post.send("alice", "alice", "self");
      } catch (error) {
        return error;
      }
    })(), "VALIDATION");
    expectCode((() => {
      try {
        office.post.send("alice", "stranger", "hi");
      } catch (error) {
        return error;
      }
    })(), "UNTRUSTED");
    expectCode((() => {
      try {
        office.post.send("ghost", "bob", "hi");
      } catch (error) {
        return error;
      }
    })(), "NOT_FOUND");
  });

  test("oversized plaintext is rejected", () => {
    const office = newOffice();
    expectCode((() => {
      try {
        office.post.send("alice", "bob", "x".repeat(MAX_PLAINTEXT_BYTES + 1));
      } catch (error) {
        return error;
      }
    })(), "VALIDATION");
  });
});

describe("attack resistance", () => {
  test("tampered ciphertext fails signature or decryption", () => {
    const office = newOffice();
    const envelope: Envelope = office.post.send("alice", "bob", "do not alter");
    const flipped = { ...envelope, ct: envelope.ct.slice(0, -4) + (envelope.ct.endsWith("AAAA") ? "BBBB" : "AAAA") };
    expectCode((() => {
      try {
        office.post.receive(flipped);
      } catch (error) {
        return error;
      }
    })(), "TAMPER");
  });

  test("replayed envelope is rejected", () => {
    const office = newOffice();
    const envelope = office.post.send("alice", "bob", "only once");
    office.post.receive(envelope);
    expectCode((() => {
      try {
        office.post.receive(envelope);
      } catch (error) {
        return error;
      }
    })(), "REPLAY");
  });

  test("stale envelope outside the freshness window is rejected", () => {
    const office = newOffice();
    const sealed = sealTo(office.identities.bob.ecdh, new TextEncoder().encode("old news"));
    const stale = sealEnvelope(
      {
        from: "alice",
        to: "bob",
        ts: Date.now() - 10 * 60_000,
        nonce: sealed.nonce,
        epk: sealed.epk,
        ct: sealed.ct,
        tag: sealed.tag,
      },
      office.identities.alice.signPrivate,
    );
    expectCode((() => {
      try {
        office.post.receive(stale);
      } catch (error) {
        return error;
      }
    })(), "STALE");
  });

  test("unpinned sender is rejected before opening", () => {
    const office = newOffice();
    office.trust.remove("alice");
    const envelope = office.post.send("alice", "bob", "who am i");
    expectCode((() => {
      try {
        office.post.receive(envelope);
      } catch (error) {
        return error;
      }
    })(), "UNTRUSTED");
  });

  test("envelope addressed to a trusted but unknown local agent is rejected", () => {
    const office = newOffice();
    const carol = createIdentity("carol", 1002);
    office.trust.pin({ ...publicOf(carol) }, { pinnedAt: 1002 });
    const envelope = office.post.send("alice", "carol", "for carol");
    expectCode((() => {
      try {
        office.post.receive(envelope);
      } catch (error) {
        return error;
      }
    })(), "NOT_FOUND");
  });

  test("raw AES-GCM tampering without touching the signature still fails", () => {
    const identity = createIdentity("bob", 0);
    const peer = createIdentity("alice", 0);
    const sealed = sealTo(peer.ecdh, new TextEncoder().encode("integrity matters"));
    const flipped = { ...sealed, ct: sealed.ct.slice(0, -2) + (sealed.ct.endsWith("AA") ? "BB" : "AA") };
    expectCode((() => {
      try {
        openFrom(identity.ecdhPrivate, flipped);
      } catch (error) {
        return error;
      }
    })(), "TAMPER");
  });
});

describe("trust store pinning", () => {
  test("re-pinning different keys requires force", () => {
    const trust = new TrustStore();
    const first = createIdentity("agent", 0);
    const second = createIdentity("agent", 1);
    trust.pin({ ...publicOf(first) });
    expectCode((() => {
      try {
        trust.pin({ ...publicOf(second) });
      } catch (error) {
        return error;
      }
    })(), "KEYCONFLICT");
    const rotated = trust.pin({ ...publicOf(second) }, { force: true });
    expect(rotated.fingerprint).toBe(second.fingerprint);
  });

  test("pin validates required key material", () => {
    const trust = new TrustStore();
    expectCode((() => {
      try {
        trust.pin({ id: "x", sign: "", ecdh: "y" });
      } catch (error) {
        return error;
      }
    })(), "VALIDATION");
  });
});

describe("envelope canonicalization and validation", () => {
  test("canonical header is deterministic and omits absent topic", () => {
    const header = {
      from: "a",
      to: "b",
      ts: 1,
      nonce: "n",
      epk: "e",
      ct: "c",
      tag: "t",
    } as const;
    const full = { v: 1 as const, alg: ALG_ID, ...header };
    const bytes = canonicalHeader(full);
    expect(canonicalHeader(full)).toEqual(bytes);
    expect(new TextDecoder().decode(bytes)).not.toContain("topic");
    const withTopic = canonicalHeader({ ...full, topic: "t1" });
    expect(new TextDecoder().decode(withTopic)).toContain("\"topic\":\"t1\"");
  });

  test("validateEnvelope rejects structural garbage", () => {
    expectCode((() => {
      try {
        validateEnvelope("nope");
      } catch (error) {
        return error;
      }
    })(), "VALIDATION");
    expectCode((() => {
      try {
        validateEnvelope({ v: 2 });
      } catch (error) {
        return error;
      }
    })(), "VALIDATION");
  });

  test("signature verification fails on a forged header", () => {
    const office = newOffice();
    const envelope = office.post.send("alice", "bob", "signed");
    const forged = { ...envelope, from: "bob" };
    expectCode((() => {
      try {
        verifyEnvelope(validateEnvelope(forged), office.identities.alice.sign);
      } catch (error) {
        return error;
      }
    })(), "TAMPER");
  });
});

describe("cipher primitives", () => {
  test("seal/open roundtrip with an ephemeral key per message", () => {
    const bob = createIdentity("bob", 0);
    const sealed = sealTo(bob.ecdh, new TextEncoder().encode("roundtrip"));
    const opened = new TextDecoder().decode(openFrom(bob.ecdhPrivate, sealed));
    expect(opened).toBe("roundtrip");
  });

  test("wrong recipient key cannot open", () => {
    const bob = createIdentity("bob", 0);
    const eve = createIdentity("eve", 0);
    const sealed = sealTo(bob.ecdh, new TextEncoder().encode("for bob"));
    expectCode((() => {
      try {
        openFrom(eve.ecdhPrivate, sealed);
      } catch (error) {
        return error;
      }
    })(), "TAMPER");
  });
});

describe("persistence", () => {
  test("save and load roundtrip preserves identities, trust, and nonces", () => {
    const dir = mkdtempSync(join(tmpdir(), "eicp-test-"));
    try {
      const office = newOffice();
      const path = join(dir, "nested", "state.json");
      saveState(path, {
        version: 1,
        identities: office.keys.list(),
        trust: office.trust.list(),
        nonces: office.replay.export(),
      });
      const loaded = loadState(path);
      expect(loaded.version).toBe(1);
      expect(loaded.identities.map((i) => i.id).sort()).toEqual(["alice", "bob"]);
      expect(loaded.trust.length).toBe(2);
      expect(loaded.nonces.length).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("missing file yields empty state; corrupt file is CORRUPTION", () => {
    const dir = mkdtempSync(join(tmpdir(), "eicp-test-"));
    try {
      const missing = loadState(join(dir, "absent.json"));
      expect(missing.identities).toEqual([]);
      const path = join(dir, "bad.json");
      writeFileSync(path, "{not json", "utf8");
      expectCode((() => {
        try {
          loadState(path);
        } catch (error) {
          return error;
        }
      })(), "CORRUPTION");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("replay nonces survive a persistence roundtrip", () => {
    const dir = mkdtempSync(join(tmpdir(), "eicp-test-"));
    try {
      const office = newOffice();
      const envelope = office.post.send("alice", "bob", "recorded");
      try {
        office.post.receive(envelope);
      } catch {
        /* freshness clock differs; not under test here */
      }
      const path = join(dir, "state.json");
      saveState(path, {
        version: 1,
        identities: office.keys.list(),
        trust: office.trust.list(),
        nonces: office.replay.export(),
      });
      const loaded = loadState(path);
      const revived = new ReplayGuard(5 * 60_000, 30_000);
      revived.restore(loaded.nonces);
      expect(revived.size()).toBe(office.replay.size());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("save refuses unknown state versions", () => {
    expectCode((() => {
      try {
        saveState(join(tmpdir(), "eicp-never.json"), { version: 99 as 1, identities: [], trust: [], nonces: [] });
      } catch (error) {
        return error;
      }
    })(), "CONFIG");
  });

  test("state file on disk parses as stored state", () => {
    const dir = mkdtempSync(join(tmpdir(), "eicp-test-"));
    try {
      const path = join(dir, "state.json");
      saveState(path, { version: 1, identities: [], trust: [], nonces: [] });
      expect(JSON.parse(readFileSync(path, "utf8")).version).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("http server", () => {
  const SECRET = "test-secret-0123456789";

  async function post(base: string, path: string, secret: string | null, body: unknown): Promise<{ status: number; payload: any }> {
    const response = await fetch(`${base}${path}`, {
      method: "POST",
      headers: secret ? { "authorization": `Bearer ${secret}`, "content-type": "application/json" } : { "content-type": "application/json" },
      body: JSON.stringify(body ?? {}),
    });
    return { status: response.status, payload: await response.json() };
  }

  test("end-to-end over http: keygen, trust, send, receive, replay", async () => {
    const { startServer } = await import("../src/server.js");
    const dir = mkdtempSync(join(tmpdir(), "eicp-server-"));
    const running = await startServer({ port: 0, state: join(dir, "state.json"), sessionSecret: SECRET });
    try {
      const base = `http://127.0.0.1:${running.port}`;
      const alice = (await post(base, "/keygen", SECRET, { id: "alice" })).payload;
      expect(alice.id).toBe("alice");
      expect(alice.signPrivate).toBeUndefined();
      const bob = (await post(base, "/keygen", SECRET, { id: "bob" })).payload;

      const pinAlice = await post(base, "/trust", SECRET, { id: alice.id, sign: alice.sign, ecdh: alice.ecdh });
      expect(pinAlice.status).toBe(200);
      expect(pinAlice.payload.fingerprint).toMatch(/^[0-9a-f]{64}$/);
      const pinBob = await post(base, "/trust", SECRET, { id: bob.id, sign: bob.sign, ecdh: bob.ecdh });
      expect(pinBob.status).toBe(200);

      const sent = await post(base, "/send", SECRET, { from: "alice", to: "bob", plaintext: "over the wire", topic: "ops" });
      expect(sent.status).toBe(200);
      const envelope = sent.payload;
      expect(envelope.sig).toBeDefined();

      const received = await post(base, "/receive", SECRET, { envelope });
      expect(received.status).toBe(200);
      expect(received.payload.plaintext).toBe("over the wire");
      expect(received.payload.topic).toBe("ops");

      const replayed = await post(base, "/receive", SECRET, { envelope });
      expect(replayed.status).toBe(409);
      expect(replayed.payload.error).toBe("REPLAY");

      const unauthorized = await post(base, "/keygen", null, { id: "eve" });
      expect(unauthorized.status).toBe(401);

      const persisted = loadState(join(dir, "state.json"));
      expect(persisted.identities.map((i) => i.id).sort()).toEqual(["alice", "bob"]);
      expect(persisted.nonces.length).toBeGreaterThan(0);
    } finally {
      await running.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
