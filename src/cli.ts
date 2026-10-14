#!/usr/bin/env node
/**
 * eicp — CLI for the encrypted inter-agent communication protocol.
 *
 * Talks to a running `eicp server` over HTTP with bearer auth.
 * Built by Retsumdk
 */

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import type { PublicIdentity } from "./types.js";

const DEFAULT_PORT = "8787";
const DEFAULT_SECRET = "eicp-local-default-secret";
const DEFAULT_STATE = "eicp-state.json";

function usage(exitCode = 2): never {
  console.log(`eicp — encrypted inter-agent communication protocol

Usage:
  eicp server --port <n> --state <file> [--secret <s>]
  eicp keygen --id <agent-id> [--port n] [--secret s]
  eicp trust  --id <agent-id> [--port n] [--secret s]
  eicp trust  --file <public-identity.json> [--port n] [--secret s]
  eicp send   --from <id> --to <id> --text "..." [--topic t] [--port n] [--secret s]
  eicp inbox  --id <id> --file <envelopes.json> --port n --secret s
  eicp stats  [--port n] [--secret s]

Commands:
  server  Start the local post office (holds identities, trust, replay state).
  keygen  Create an agent identity on the server; prints the public identity.
  trust   Pin an agent's public keys. Without --file, keys up a local agent
          first. With --file, pins an externally supplied public identity
          (e.g. an agent running on a different server).
  send    Seal, sign, and deliver a message between two trusted agents.
  inbox   Feed saved envelopes (one JSON array) through /receive for --id.
  stats   Print the office's counters.

Server defaults: --port ${DEFAULT_PORT}, --secret ${DEFAULT_SECRET}, --state ${DEFAULT_STATE}.
The bearer token is the server's --secret value.`);
  process.exit(exitCode);
}

async function call(
  port: number,
  secret: string,
  path: string,
  body: unknown,
): Promise<{ status: number; payload: unknown }> {
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers: {
      "authorization": `Bearer ${secret}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(body ?? {}),
  });
  return { status: response.status, payload: await response.json() };
}

function print(payload: unknown): void {
  console.log(JSON.stringify(payload, null, 2));
}

function requireId(value: string | undefined): string {
  if (!value || value.trim().length === 0) usage();
  return value;
}

function publicIdentityFromFile(path: string): PublicIdentity {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    console.error(`cannot read public identity from ${path}`);
    process.exit(1);
  }
  const value = parsed as Record<string, unknown>;
  if (
    typeof value.id !== "string" ||
    typeof value.sign !== "string" ||
    typeof value.ecdh !== "string"
  ) {
    console.error("public identity file must contain string fields: id, sign, ecdh");
    process.exit(1);
  }
  return { id: value.id, sign: value.sign, ecdh: value.ecdh } as PublicIdentity;
}

const CLI_OPTIONS = {
  id: { type: "string" },
  from: { type: "string" },
  to: { type: "string" },
  text: { type: "string" },
  topic: { type: "string" },
  file: { type: "string" },
  port: { type: "string", default: DEFAULT_PORT },
  secret: { type: "string", default: DEFAULT_SECRET },
  state: { type: "string", default: DEFAULT_STATE },
} as const;

async function main(): Promise<void> {
  const raw = process.argv.slice(2);
  if (raw.includes("--help") || raw.includes("-h")) usage(0);
  let parsed: { positionals: string[]; values: Record<string, string | undefined> };
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: CLI_OPTIONS,
      strict: true,
    });
  } catch {
    usage();
  }
  const { positionals, values } = parsed;
  const command = positionals[0] ?? usage();
  const port = Number.parseInt(values.port ?? DEFAULT_PORT, 10);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) usage();
  const secret = values.secret ?? DEFAULT_SECRET;

  switch (command) {
    case "server": {
      const { startServer } = await import("./server.js");
      const running = await startServer({
        port,
        state: values.state ?? DEFAULT_STATE,
        sessionSecret: secret,
      });
      console.log(`[eicp] listening on 127.0.0.1:${running.port} (state: ${values.state})`);
      return;
    }
    case "keygen": {
      const id = requireId(values.id);
      const result = await call(port, secret, "/keygen", { id });
      print(result.payload);
      if (result.status !== 200) process.exit(1);
      return;
    }
    case "trust": {
      let identity: PublicIdentity;
      if (values.file) {
        identity = publicIdentityFromFile(values.file);
      } else {
        const id = requireId(values.id);
        const keygen = await call(port, secret, "/keygen", { id });
        if (keygen.status === 200) {
          identity = keygen.payload as PublicIdentity;
        } else if (keygen.status === 409) {
          // Identity already exists on this server: pin its current public material.
          const list = await call(port, secret, "/identities", {});
          const identities = (list.payload as { identities?: PublicIdentity[] }).identities ?? [];
          const found = identities.find((entry) => entry.id === id);
          if (!found) {
            print(keygen.payload);
            process.exit(1);
          }
          identity = found;
        } else {
          print(keygen.payload);
          process.exit(1);
        }
      }
      const result = await call(port, secret, "/trust", {
        id: identity.id,
        sign: identity.sign,
        ecdh: identity.ecdh,
      });
      print(result.payload);
      if (result.status !== 200) process.exit(1);
      return;
    }
    case "send": {
      const from = requireId(values.from);
      const to = requireId(values.to);
      if (values.text === undefined) usage();
      const result = await call(port, secret, "/send", {
        from,
        to,
        plaintext: values.text,
        topic: values.topic,
      });
      print(result.payload);
      if (result.status !== 200) process.exit(1);
      return;
    }
    case "inbox": {
      if (!values.file) usage();
      let envelopes: unknown;
      try {
        envelopes = JSON.parse(readFileSync(values.file, "utf8"));
      } catch {
        console.error(`cannot read envelopes from ${values.file}`);
        process.exit(1);
      }
      if (!Array.isArray(envelopes)) usage();
      for (const envelope of envelopes) {
        const result = await call(port, secret, "/receive", { envelope });
        print(result.payload);
        if (result.status !== 200) process.exit(1);
      }
      return;
    }
    case "stats": {
      const response = await fetch(`http://127.0.0.1:${port}/stats`, {
        headers: { "authorization": `Bearer ${secret}` },
      });
      const result = { status: response.status, payload: await response.json() };
      print(result.payload);
      if (result.status !== 200) process.exit(1);
      return;
    }
    default:
      usage();
  }
}

await main();
