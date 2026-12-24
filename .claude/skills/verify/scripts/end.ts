// One end of a pair on the packed TypeScript SDK. two-ends.ts starts it. SwiftEnd is the same program in Swift.
// The first input line is the fixture. Each later line is one command, answered with one line:
//   {"op":"echo","count":5}                 sends single bytes that the peer returns
//   {"op":"bulk","bytes":N,"window":W}      sends N bytes with at most W (plus a chunk) unacknowledged. Each chunk
//                                           follows its number in 4 bytes, so no two messages are the same
//   {"op":"receive","bytes":N}              answers once N more bytes of bulk data have arrived
import { createHash, createPrivateKey } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { RelayListStore, RelayRoutes, RelaySession } from "hyperneo-relay";

const chunkSize = 65_498;
const [ping, pong] = [1, 2];
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const answer = (message: object) => { process.stdout.write(JSON.stringify(message) + "\n"); };
const fixture = JSON.parse((await lines.next()).value);
const bytes = (name: string) => Buffer.from(fixture[name], "hex");

const directory = mkdtempSync(join(tmpdir(), "relay-end-"));
process.on("exit", () => rmSync(directory, { recursive: true, force: true }));
const store = new RelayListStore(directory, { trusted: [bytes("core_key")], snapshot: bytes("node_list") });
store.updateRevocations(bytes("revocations"));
const key = createPrivateKey({ format: "der", type: "pkcs8",
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), bytes("signing_seed")]) });
const routes = new RelayRoutes(store, { certificate: bytes("certificate"), key },
  { open: url => new WebSocket(`ws://127.0.0.1:${new URL(url).port}/v1/connect`) });

let returned = () => {};
let arrived = 0;
let digest = createHash("sha256");
let waiting: { bytes: number; done: () => void } | undefined;
const session = new RelaySession(routes, { record: bytes("record"), peerCertificate: bytes("peer_certificate"),
  savePeerCertificate() {}, staticSeed: bytes("static_seed"), peer: bytes("peer_static"), pairSecret: bytes("pair_secret"),
  onData(chunk) {
    if (chunk.length === 1 && chunk[0] === ping) return void session.send(Uint8Array.of(pong)).catch(() => {});
    if (chunk.length === 1) return returned();
    arrived += chunk.length - 4;
    digest.update(chunk);
    if (waiting && arrived >= waiting.bytes) waiting.done();
  } });

async function echo(count: number) {
  const trips: number[] = [], acknowledged: number[] = [];
  for (let i = 0; i < count; i++) {
    const at = performance.now();
    const back = new Promise<void>(resolve => { returned = resolve; });
    const sent = session.send(Uint8Array.of(ping));
    await back;
    trips.push(performance.now() - at);
    await sent;
    acknowledged.push(performance.now() - at);
  }
  return { trips, acknowledged };
}

async function bulk(total: number, window: number) {
  let outstanding = 0, stalls = 0, stalledMs = 0, released = () => {};
  const sends: Promise<void>[] = [];
  for (let offset = 0, i = 0; offset < total; i++) {
    if (outstanding > window) {
      const at = performance.now();
      stalls++;
      while (outstanding > window) await new Promise<void>(resolve => { released = resolve; });
      stalledMs += performance.now() - at;
    }
    const size = Math.min(chunkSize, total - offset);
    offset += size;
    outstanding += size;
    const chunk = Buffer.alloc(4 + size, i);
    chunk.writeUInt32BE(i);
    sends.push(session.send(chunk).then(() => { outstanding -= size; released(); }));
  }
  await Promise.all(sends);
  return { stalls, stalledMs };
}

async function receive(count: number) {
  await new Promise<void>(done => { waiting = { bytes: count, done }; if (arrived >= count) done(); });
  const result = { received: arrived, sha256: digest.digest("hex") };
  [arrived, digest, waiting] = [0, createHash("sha256"), undefined];
  return result;
}

for (let line; !(line = await lines.next()).done;) {
  const { op, count, bytes, window } = JSON.parse(line.value);
  answer(op === "echo" ? await echo(count) : op === "bulk" ? await bulk(bytes, window) : await receive(bytes));
}
session.close();
routes.close();
process.exit(0);
