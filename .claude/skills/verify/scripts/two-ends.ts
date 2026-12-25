// Runs one pair, each end in its own process on either SDK, over local relay nodes, and prints what a user would
// notice: echo times, acknowledgement times, bulk time, bytes sent twice and time stalled on a full window.
// Fails if anything is missing, reordered or refused. Run it through run.sh, which builds both ends.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";
import { parseArgs } from "node:util";
import { startRelay, type Side } from "./relay-nodes.ts";

const { values } = parseArgs({ options: {
  e: { type: "string", default: "ts" }, p: { type: "string", default: "ts" }, from: { type: "string", default: "e" },
  mb: { type: "string", default: "4" }, "window-mib": { type: "string", default: "4" }, echoes: { type: "string", default: "3" },
  mbit: { type: "string", default: "20" }, "delay-e": { type: "string", default: "10" }, "delay-p": { type: "string", default: "15" },
  "node-delays": { type: "string", default: "0,0,0" }, "drop-every": { type: "string", default: "0" },
  "stale-lists": { type: "boolean", default: false }, "raised-floor": { type: "boolean", default: false },
  "stall-after": { type: "string", default: "0" },
  outage: { type: "string" }, "hang-dials": { type: "boolean", default: false }, "late-cut": { type: "string" },
  "cut-bulk": { type: "boolean", default: false }, flaps: { type: "string", default: "0" },
} });
const commands = (built: string): Record<string, string[]> => ({ ts: [process.execPath, `${built}/run/end.ts`],
  compiled: [`${built}/run/end-compiled`], swift: [`${built}/swift-build/release/SwiftEnd`] });
const sender = values.from as Side, receiver: Side = sender === "e" ? "p" : "e";
const [total, mbit] = [Math.round(Number(values.mb) * 1e6), Number(values.mbit)];
const chunkSize = 65_498;

const relay = await startRelay({ delay: { e: Number(values["delay-e"]), p: Number(values["delay-p"]) },
  nodeDelay: values["node-delays"].split(",").map(Number), mbit: { e: mbit, p: mbit }, dropEvery: Number(values["drop-every"]),
  staleLists: values["stale-lists"]!, raisedFloor: values["raised-floor"]!,
  stallAfter: Number(values["stall-after"]) });

function start(side: Side) {
  const [command, ...args] = commands(process.env[side === "e" ? "E_OUT" : "P_OUT"]!)[values[side]!];
  const directory = mkdtempSync(join(tmpdir(), "relay-end-"));
  const child = spawn(command, [...args, directory], { stdio: ["pipe", "pipe", "inherit"] });
  const answers = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const write = (message: object) => child.stdin.write(JSON.stringify(message) + "\n");
  child.stdin.on("error", () => {});
  child.once("exit", () => finish([`end ${side} stopped`]));
  write(relay.fixture(side));
  return { child, directory, tell: write, async ask(message: object) {
    write(message);
    const { value, done } = await answers.next();
    if (done) throw new Error(`end ${side} stopped`);
    return JSON.parse(value);
  } };
}

const deadline = setTimeout(() => finish(["timed out after 60 seconds"]), 60_000);
const ends = {} as Record<Side, ReturnType<typeof start>>;
// E is always on, like a computer that an app connects to.
ends.e = start("e");
await relay.connected;
ends.p = start("p");
const round = (value: number) => Math.round(value);
const spread = (values: number[]) => ({ min: round(Math.min(...values)), max: round(Math.max(...values)) });

function finish(problems: string[]): never {
  clearTimeout(deadline);
  for (const { child, directory } of Object.values(ends)) {
    child.kill("SIGKILL");
    rmSync(directory, { recursive: true, force: true, maxRetries: 5 });
  }
  relay.close();
  problems.push(...relay.problems);
  for (const problem of problems) console.log(`problem: ${problem}`);
  console.log(`${problems.length ? "FAIL" : "PASS"} e=${values.e} p=${values.p} problems=${problems.length}`);
  process.exit(problems.length ? 1 : 0);
}

try {
  const problems: string[] = [];
  // The first echo also waits for P's connections and the handshake.
  const first = await ends.p.ask({ op: "echo", count: 1 });
  console.log(JSON.stringify({ step: "first-echo", ms: round(first.trips[0]) }));
  const { trips, acknowledged } = await ends.p.ask({ op: "echo", count: Number(values.echoes) });
  console.log(JSON.stringify({ step: "echo", count: trips.length, tripMs: spread(trips), acknowledgedMs: spread(acknowledged) }));

  // P goes off the network and comes back. Its app calls networkReturned(), as it would on a path change.
  const outage = Number(values.outage ?? 0), lateCut = values["late-cut"];
  async function interrupt() {
    // With --late-cut the app hears of the new network before the old connections end.
    if (lateCut !== undefined) {
      ends.p.tell({ op: "network" });
      await sleep(Number(lateCut));
    }
    relay.cut("p", values["hang-dials"]);
    return async () => {
      await sleep(outage);
      relay.restore("p");
      if (lateCut === undefined) ends.p.tell({ op: "network" });
      return performance.now();
    };
  }
  if (values.outage !== undefined || lateCut !== undefined) {
    const restore = await interrupt();
    const answered = ends.p.ask({ op: "echo", count: 1 }).then(() => performance.now());
    const back = await restore();
    const ms = round(await answered - back);
    console.log(JSON.stringify({ step: "recover", outageMs: outage, ms }));
    if (ms > 3_000) problems.push(`took ${ms} ms to answer after the network returned`);
  }

  const flaps = Number(values.flaps);
  if (flaps) {
    const nodes = values["node-delays"].split(",").length, dialed = relay.dials.p, at = performance.now();
    let answered: Promise<number> | undefined;
    // Off and on five times a second, with the app calling networkReturned() at each change.
    for (let i = 0; i < flaps; i++) {
      relay.cut("p");
      ends.p.tell({ op: "network" });
      answered ??= ends.p.ask({ op: "echo", count: 1 }).then(() => performance.now());
      await sleep(100);
      relay.restore("p");
      ends.p.tell({ op: "network" });
      await sleep(100);
    }
    const back = performance.now();
    const ms = Math.max(0, round(await answered! - back)), seconds = (performance.now() - at) / 1_000;
    const dials = relay.dials.p - dialed;
    console.log(JSON.stringify({ step: "flap", flaps, seconds: +seconds.toFixed(1), dials, ms }));
    if (ms > 3_000) problems.push(`took ${ms} ms to answer after the network settled`);
    if (dials > nodes * (Math.ceil(seconds) + 1)) problems.push(`dialed ${dials} times in ${seconds.toFixed(1)} s`);
  }

  const before = { ...relay.sent[sender] }, at = performance.now();
  const arriving = ends[receiver].ask({ op: "receive", bytes: total }).then(result => ({ ...result, ms: performance.now() - at }));
  const sending = ends[sender].ask({ op: "bulk", bytes: total, window: Number(values["window-mib"]) * 2 ** 20 });
  let returnedAt: number | undefined;
  if (values["cut-bulk"]) {
    while (relay.sent[sender].large - before.large < total / chunkSize / 3) await sleep(5);
    returnedAt = await (await interrupt())();
  }
  const { stalls, stalledMs } = await sending;
  const settledMs = performance.now() - at;
  const { ms, received, sha256 } = await arriving;
  const after = relay.sent[sender];
  if (returnedAt) console.log(JSON.stringify({ step: "recover-bulk", outageMs: outage, restMs: round(at + ms - returnedAt) }));
  const chunks = Math.ceil(total / chunkSize);
  console.log(JSON.stringify({ step: "bulk", from: sender, bytes: total, ms: round(ms), lineRateMs: round(total * 8 / (mbit * 1_000)),
    acknowledgedMs: round(settledMs), chunks: Math.floor(total / chunkSize), chunksSent: after.large - before.large, lost: after.lost - before.lost,
    extraBytesPct: +((after.bytes - before.bytes) / total * 100 - 100).toFixed(1), stalls, stalledMs: round(stalledMs) }));

  const expected = createHash("sha256");
  for (let i = 0; i < chunks; i++) {
    const chunk = Buffer.alloc(4 + Math.min(chunkSize, total - i * chunkSize), i);
    chunk.writeUInt32BE(i);
    expected.update(chunk);
  }
  if (received !== total || sha256 !== expected.digest("hex")) problems.push(`received ${received} of ${total} bytes, or in the wrong order`);
  finish(problems);
} catch (error) {
  finish([String(error)]);
}
