import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { test, type TestContext } from "node:test";
import { createNoise } from "./noise.ts";
import type { RelayRoutes } from "./routes.ts";
import { twoWayUntil, type Acknowledgement } from "./selection.ts";
import { RelaySession } from "./session.ts";

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const publicKey = (seed: Uint8Array) => createPublicKey(createPrivateKey({ format: "der", type: "pkcs8",
  key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), seed]) }))
  .export({ format: "der", type: "spki" }).subarray(-32);

/** A node's delay to each end in milliseconds. A stalled node keeps its connections but forwards nothing. */
type Node = { e: number; p: number; stalled?: boolean; loseNext?: number };
type Receive = (nodeId: Uint8Array, kind: number, payload: Uint8Array) => void;

/** Runs both ends of a pair over simulated nodes, on a clock the test moves. */
async function connect(t: TestContext, nodes: Node[], uploadPerMs = Infinity) {
  // The first handshake loads Noise in real time, which the test's clock would outrun.
  (await createNoise({ staticSeed: randomBytes(32), initiator: false, body: randomBytes(96) })).close();
  let now = 1_000;
  t.mock.timers.enable({ apis: ["setTimeout"] });
  t.mock.method(performance, "now", () => now);
  const run = async (milliseconds: number) => {
    for (const end = now + milliseconds; now < end;) {
      now++;
      t.mock.timers.tick(1);
      await new Promise(resolve => setImmediate(resolve));
    }
  };

  const ids = nodes.map((_, i) => Buffer.alloc(32, i + 1));
  const receivers: Record<string, Receive> = {};
  const record = randomBytes(224);
  const [e, p] = [record.subarray(32, 64), record.subarray(64, 96)];
  const seeds = { e: randomBytes(32), p: randomBytes(32) };
  const pairSecret = randomBytes(32);
  const start = (own: "e" | "p", peer: "e" | "p") => {
    const evidence = new Map<string, Acknowledgement[]>();
    /** The node each data message left through. */
    const used: number[] = [];
    /** When the upload of everything sent so far ends. */
    let free = 0;
    const received: string[] = [];
    const routes = {
      nodeListSequence: 0n,
      addPair: ({ receive }: { receive: Receive }) => { receivers[own] = receive; },
      routes: () => ids.map((nodeId, i) => ({
        nodeId, twoWay: twoWayUntil({ evidence: evidence.get(hex(nodeId)) }, now) > now,
        send(envelope: Uint8Array) {
          if (envelope.length > 1_000) used.push(i);
          const { e, p, stalled } = nodes[i];
          free = Math.max(free, now) + envelope.length / uploadPerMs;
          if (envelope.length > 1_000 && nodes[i].loseNext) return void nodes[i].loseNext!--;
          if (!stalled) setTimeout(() => receivers[peer]?.(nodeId, envelope[64], envelope.subarray(72)), free - now + e + p);
        },
      })),
      acknowledged(_: Uint8Array, nodeId: Uint8Array, one: Acknowledgement) { evidence.set(hex(nodeId), [one]); },
      forgetEvidence() { evidence.clear(); },
      seekList() {},
      receiveCertificate() {},
    } as unknown as RelayRoutes;
    const session = new RelaySession(routes, { record, peerCertificate: own === "e" ? p : e, savePeerCertificate() {},
      staticSeed: seeds[own], peer: publicKey(seeds[peer]), pairSecret,
      onData: chunk => { received.push(String.fromCharCode(chunk[0])); } });
    t.after(() => session.close());
    /** How long each message waited for its acknowledgement, in milliseconds. */
    const waits: number[] = [];
    const send = (text: string, size = 1_000) => {
      const at = now;
      session.send(Buffer.alloc(size, text)).then(() => waits.push(now - at), () => {});
    };
    return { send, used, received, waits };
  };
  return { e: start("e", "p"), p: start("p", "e"), restartP: () => start("p", "e"), run };
}

test("both ends send through the node with the lowest total delay to the two ends", async t => {
  // Node 0 is nearest to E and node 2 is nearest to P, but node 1 has the shortest whole path.
  const { e, p, run } = await connect(t, [{ e: 5, p: 200 }, { e: 40, p: 30 }, { e: 180, p: 5 }]);
  await run(1_000);
  for (let i = 0; i < 20; i++) {
    e.send("e");
    p.send("p");
    await run(1_700);
  }
  assert.deepEqual([new Set(e.used), new Set(p.used)], [new Set([1]), new Set([1])]);
  assert.deepEqual([e.received.length, p.received.length], [20, 20]);
});

test("a small difference does not move the pair, and a clear one does", async t => {
  const nodes: Node[] = [{ e: 50, p: 50 }, { e: 100, p: 100 }];
  const { e, run } = await connect(t, nodes);
  const nodeAfter = async (milliseconds: number) => {
    await run(milliseconds);
    e.send("e");
    return e.used.at(-1);
  };
  assert.equal(await nodeAfter(1_000), 0);
  nodes[1] = { e: 46, p: 46 };
  assert.equal(await nodeAfter(60_000), 0);
  nodes[1] = { e: 20, p: 20 };
  assert.equal(await nodeAfter(60_000), 1);
  nodes[1] = { e: 54, p: 54 };
  assert.equal(await nodeAfter(60_000), 1);
});

test("a stalled node loses the pair to the next fastest one, which delivers what it held", async t => {
  const nodes: Node[] = [{ e: 100, p: 100 }, { e: 10, p: 10 }, { e: 40, p: 40 }];
  const { e, p, run } = await connect(t, nodes);
  await run(1_000);
  e.send("a");
  await run(5_000);
  nodes[1].stalled = true;
  e.send("b");
  await run(10_000);
  e.send("c");
  await run(1_000);
  assert.deepEqual(e.used, [1, 1, 2, 2]);
  assert.deepEqual(p.received, ["a", "b", "c"]);
});

test("P's first message arrives one and a half round trips after it connects", async t => {
  const { e, p, run } = await connect(t, [{ e: 10, p: 15 }]);
  p.send("p");
  await run(80);
  assert.deepEqual(e.received, ["p"]);
});

test("both ends agree on a new stream when P restarts", async t => {
  const { e, p, restartP, run } = await connect(t, [{ e: 10, p: 15 }, { e: 20, p: 25 }]);
  for (const end of [e, p]) end.send("a");
  await run(6_000);
  const next = restartP();
  next.send("b");
  await run(200);
  e.send("c");
  await run(200);
  assert.deepEqual([e.received, p.received, next.received], [["a", "b"], ["a"], ["c"]]);
});

test("a message is acknowledged within about 20 ms of its arrival", async t => {
  const { e, p, run } = await connect(t, [{ e: 10, p: 15 }]);
  await run(1_000);
  for (const end of [e, p]) end.send("a");
  await run(200);
  for (const { waits, used } of [e, p]) {
    assert.equal(used.length, 1);
    assert.ok(waits[0] >= 50 && waits[0] <= 75, `acknowledged after ${waits[0]} ms`);
  }
});

test("a slow upload that keeps moving causes no resends", async t => {
  // Each message takes 100 ms to upload, so the last waits 8 seconds in the queue.
  const { e, p, run } = await connect(t, [{ e: 10, p: 15 }, { e: 20, p: 25 }], 11);
  await run(3_000);
  for (let i = 0; i < 80; i++) e.send("a");
  await run(9_000);
  assert.deepEqual([e.used.length, p.received.length, e.waits.length], [80, 80, 80]);
});

test("a large first message on a slow upload is sent once", async t => {
  // It takes 2 seconds to upload, although small frames return within 60 ms.
  const { e, p, run } = await connect(t, [{ e: 10, p: 15 }, { e: 20, p: 25 }], 11);
  await run(3_000);
  e.send("a");
  await run(500);
  e.send("b", 22_000);
  await run(4_000);
  assert.deepEqual([e.used.length, p.received, e.waits.length], [2, ["a", "b"], 2]);
});

test("a lost message arrives after about three round trips, through another node", async t => {
  const nodes: Node[] = [{ e: 10, p: 15 }, { e: 20, p: 25 }];
  const { e, p, run } = await connect(t, nodes);
  await run(1_000);
  nodes[0].loseNext = 1;
  e.send("a");
  await run(400);
  assert.deepEqual([e.used, p.received], [[0, 1], ["a"]]);
});

test("everything a stalled node swallowed arrives within two seconds, in order", async t => {
  const nodes: Node[] = [{ e: 10, p: 15 }, { e: 20, p: 25 }];
  const { e, p, run } = await connect(t, nodes);
  await run(1_000);
  nodes[0].stalled = true;
  const sent = Array.from({ length: 60 }, (_, i) => String.fromCharCode(65 + i));
  for (const text of sent) e.send(text);
  await run(2_000);
  assert.deepEqual(p.received, sent);
  assert.ok(e.used.length <= 2 * sent.length + 5, `sent ${e.used.length} times`);
});
