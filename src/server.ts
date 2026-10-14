import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { KeyStore } from "./keystore.js";
import { ProtocolError, httpStatusFor } from "./errors.js";
import { Post } from "./post.js";
import { publicOf } from "./keys.js";
import { ReplayGuard } from "./replay.js";
import { loadState, saveState } from "./persistence.js";
import { TrustStore } from "./trust.js";
import type { Envelope, PersistedState, PublicIdentity } from "./types.js";

export const DEFAULT_REPLAY_WINDOW_MS = 5 * 60_000;
export const DEFAULT_REPLAY_SKEW_MS = 30_000;
const MAX_BODY_BYTES = 2 * 1_048_576;

export interface ServerOptions {
  port: number;
  /** Path of the JSON state file (identities, trust pins, seen nonces). */
  state: string;
  /** Bearer-token secret; every mutating endpoint requires it. */
  sessionSecret: string;
  host?: string;
  replayWindowMs?: number;
  replaySkewMs?: number;
}

export interface RunningServer {
  port: number;
  close(): Promise<void>;
}

interface ParsedBody {
  status: number;
  payload: unknown;
}

/**
 * Single-office message server. All agents on one server share a keystore
 * (private keys never leave the process) and a trust store; envelopes are
 * produced and consumed over authenticated HTTP so remote agents can
 * integrate without holding key material.
 */
export async function startServer(opts: ServerOptions): Promise<RunningServer> {
  if (!Number.isInteger(opts.port) || opts.port < 0 || opts.port > 65535) {
    throw new ProtocolError("CONFIG", `port must be an integer in 1..65535, got ${String(opts.port)}`);
  }
  if (typeof opts.sessionSecret !== "string" || opts.sessionSecret.length < 8) {
    throw new ProtocolError("CONFIG", "sessionSecret must be at least 8 characters");
  }
  const windowMs = opts.replayWindowMs ?? DEFAULT_REPLAY_WINDOW_MS;
  const skewMs = opts.replaySkewMs ?? DEFAULT_REPLAY_SKEW_MS;

  const persisted = loadState(opts.state);
  const keys = KeyStore.fromIdentities(persisted.identities);
  const trust = new TrustStore();
  for (const entry of persisted.trust) {
    try {
      trust.pin({ id: entry.id, sign: entry.sign, ecdh: entry.ecdh }, { pinnedAt: entry.pinnedAt });
    } catch (error) {
      throw new ProtocolError("CORRUPTION", `state trust entry ${entry.id} is unusable: ${(error as Error).message}`);
    }
  }
  const replay = new ReplayGuard(windowMs, skewMs);
  replay.restore(persisted.nonces);
  const post = new Post({ keys, trust, replay });

  const tokenHash = createHash("sha256").update(opts.sessionSecret).digest();

  function persist(): void {
    replay.prune();
    const state: PersistedState = {
      version: 1,
      identities: keys.list(),
      trust: trust.list(),
      nonces: replay.export(),
    };
    saveState(opts.state, state);
  }

  function authorized(request: IncomingMessage): boolean {
    const header = request.headers.authorization ?? "";
    if (!header.startsWith("Bearer ")) return false;
    const presented = Buffer.from(header.slice(7), "utf8");
    const digest = createHash("sha256").update(presented).digest();
            return digest.length === tokenHash.length && timingSafeEqual(digest, tokenHash);
  }

  function readBody(request: IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      request.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          reject(new ProtocolError("VALIDATION", `request body exceeds ${MAX_BODY_BYTES} bytes`));
          request.destroy();
          return;
        }
        chunks.push(chunk);
      });
      request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      request.on("error", reject);
    });
  }

  function respond(response: ServerResponse, status: number, payload: unknown): void {
    const body = JSON.stringify(payload, null, 2);
    response.writeHead(status, { "content-type": "application/json; charset=utf-8" });
    response.end(body);
  }

  function asObject(value: unknown, what: string): Record<string, unknown> {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new ProtocolError("VALIDATION", `${what} must be a JSON object`);
    }
    return value as Record<string, unknown>;
  }

  function requireString(value: unknown, what: string): string {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new ProtocolError("VALIDATION", `${what} must be a non-empty string`);
    }
    return value;
  }

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const route = `${request.method ?? "GET"} ${new URL(request.url ?? "/", "http://localhost").pathname}`;
    try {
      switch (route) {
        case "GET /health": {
          respond(response, 200, { ok: true, uptimeMs: Math.round(process.uptime() * 1000) });
          return;
        }
        case "GET /stats": {
          respond(response, 200, {
            ...post.statsSnapshot(),
            identities: keys.size(),
            trust: trust.size(),
            noncesTracked: replay.size(),
            replayWindowMs: windowMs,
            replaySkewMs: skewMs,
          });
          return;
        }
      }

      if (!authorized(request)) {
        throw new ProtocolError("UNAUTHORIZED", "missing or invalid bearer token");
      }

      switch (route) {
        case "POST /keygen": {
          const body = asObject(JSON.parse(await readBody(request)), "request body");
          const id = requireString(body.id, "id");
          const identity = keys.create(id);
          persist();
          respond(response, 200, publicOf(identity));
          return;
        }
        case "POST /trust": {
          const body = asObject(JSON.parse(await readBody(request)), "request body");
          const input = {
            id: requireString(body.id, "id"),
            sign: requireString(body.sign, "sign"),
            ecdh: requireString(body.ecdh, "ecdh"),
          };
          const pinned = trust.pin(input);
          persist();
          respond(response, 200, pinned);
          return;
        }
        case "POST /send": {
          const body = asObject(JSON.parse(await readBody(request)), "request body");
          const sendOpts = body.topic === undefined ? {} : { topic: requireString(body.topic, "topic") };
          const envelope = post.send(
            requireString(body.from, "from"),
            requireString(body.to, "to"),
            requireString(body.plaintext, "plaintext"),
            sendOpts,
          );
          respond(response, 200, envelope);
          return;
        }
        case "POST /receive": {
          const body = asObject(JSON.parse(await readBody(request)), "request body");
          const delivery = post.receive(body.envelope);
          persist();
          respond(response, 200, delivery);
          return;
        }
        case "POST /identities": {
          respond(response, 200, { identities: keys.list().map(publicOf) });
          return;
        }
        case "POST /trust-list": {
          respond(response, 200, { trust: trust.list() });
          return;
        }
        default: {
          throw new ProtocolError("NOT_FOUND", `no route ${route}`);
        }
      }
    } catch (error) {
      if (response.headersSent) return;
      if (error instanceof SyntaxError) {
        respond(response, 400, { error: "VALIDATION", message: "request body is not valid JSON" });
        return;
      }
      if (ProtocolError.isProtocolError(error)) {
        respond(response, httpStatusFor(error.code), { error: error.code, message: error.message });
        return;
      }
      respond(response, 500, { error: "INTERNAL", message: (error as Error).message });
    }
  }

  const server = createServer((request, response) => {
    void handle(request, response).catch((error) => {
      if (!response.headersSent) {
        respond(response, 500, { error: "INTERNAL", message: (error as Error).message });
      } else {
        response.destroy();
      }
    });
  });
  server.requestTimeout = 30_000;

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port, opts.host ?? "127.0.0.1", () => resolve());
  });

  const boundPort = (server.address() as AddressInfo).port;
  return {
    port: boundPort,
    close(): Promise<void> {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}


