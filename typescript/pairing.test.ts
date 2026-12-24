import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import test from "node:test";
import { invitePeer } from "./pairing.ts";
import type { RelayRoutes } from "./routes.ts";

test("an inviter that cannot run the handshake says so", async () => {
  const broken = new Error("noise is missing");
  WebAssembly.instantiate = () => Promise.reject(broken);
  const [own, peer, node] = [randomBytes(96), randomBytes(96), randomBytes(32)];
  const routes = {
    endpoint: { certificate: own, key: generateKeyPairSync("ed25519").privateKey },
    awaitPending: (_: Uint8Array, joined: (pending: object) => void) =>
      queueMicrotask(() => joined({ nodeId: node, ticket: randomBytes(160), certificate: peer })),
    pendingRoutes: () => [],
    endPending() {},
  } as unknown as RelayRoutes;
  const failed = Promise.withResolvers<unknown[]>();
  const pairing = invitePeer({ routes, credentialId: randomBytes(32), psk: randomBytes(32),
    staticSeed: randomBytes(32), onPaired: () => {}, onFailed: (...args) => failed.resolve(args) });
  await new Promise(setImmediate);
  const head = Buffer.alloc(8);
  head[0] = 1;
  head.writeUInt16BE(96, 6);
  assert.equal(pairing.receive(node, Buffer.concat([own.subarray(0, 32), peer.subarray(0, 32), head, randomBytes(96)])), true);
  const timer = setTimeout(() => failed.resolve(["silent"]), 2_000);
  assert.deepEqual(await failed.promise, ["handshake_unavailable", broken]);
  clearTimeout(timer);
  pairing.close();
});
