// Relay v1 nodes on loopback for the verify journeys, with a throwaway core that signs one pair's certificates.
// They check what a node checks before it forwards: each end's certificate proof and the signed pair record.
// They have no TLS, pending pairing, renewal or core requests.
import { createHash, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";

export type Side = "e" | "p";
export type Shape = {
  /** One-way delay in milliseconds between each end and every node, for every message and the WebSocket upgrade. */
  delay: Record<Side, number>;
  /** More one-way delay from end to end through each node. The length is the number of nodes. */
  nodeDelay: number[];
  /** Each end's upload rate, shared by its connections to all nodes. */
  mbit: Record<Side, number>;
  /** Loses every nth large envelope. 0 loses none. */
  dropEvery: number;
  /** P starts with a node list from five minutes ago, as after a pause. The nodes hold the re-signed one. */
  staleLists: boolean;
  /** P's certificate was renewed after a revocation that P's list lacks, so P needs the nodes' list to use it. */
  raisedFloor: boolean;
  /** The node that gets this many large envelopes first then forwards nothing, but stays connected. 0 stalls none. */
  stallAfter: number;
};
/** Envelopes and bytes one end sent. Lost ones count, since they used its upload. */
export type Sent = { envelopes: number; bytes: number; large: number; lost: number };

/** Only full data chunks are larger. The nodes cannot read frames, so the size is what tells them apart.
 * A certificate frame, sent five seconds after the start, is about 3,600 bytes. */
const largeEnvelope = 65_000;

const sha = (name: string, ...parts: Uint8Array[]) => createHash(name).update(Buffer.concat(parts)).digest();
const text = (value: string) => Buffer.from(value);
const u64 = (value: number) => { const out = Buffer.alloc(8); out.writeBigInt64BE(BigInt(value)); return out; };
const u32 = (value: number) => { const out = Buffer.alloc(4); out.writeUInt32BE(value); return out; };
const u16 = (value: number) => { const out = Buffer.alloc(2); out.writeUInt16BE(value); return out; };
const rawPublic = (key: KeyObject, length: number) => key.export({ format: "der", type: "spki" }).subarray(-length);
const seed = (key: KeyObject) => key.export({ format: "der", type: "pkcs8" }).subarray(-32);
const day = 86_400;

function core() {
  const ed = generateKeyPairSync("ed25519");
  const pq = generateKeyPairSync("ml-dsa-65");
  const publicKey = Buffer.concat([rawPublic(ed.publicKey, 32), rawPublic(pq.publicKey, 1952)]);
  const seal = (domain: string, body: Buffer) => {
    const message = Buffer.concat([text(domain), body]);
    return Buffer.concat([body, sha("sha256", publicKey).subarray(0, 8),
      sign(null, Buffer.concat([text("relay-v1/core-ed25519-sha512\0"), sha("sha512", message)]), ed.privateKey),
      sign(null, message, pq.privateKey)]);
  };
  return { publicKey, seal };
}

/** Runs callbacks after their delays, in the order given even if a later delay is shorter. */
function line() {
  const queue: (() => void)[] = [];
  return (delay: number, run: () => void) => {
    queue.push(run);
    setTimeout(() => queue.shift()!(), delay);
  };
}

/** Reads and writes WebSocket messages on an upgraded connection. */
function webSocket(socket: Duplex, onMessage: (data: Buffer, binary: boolean) => void) {
  let input = Buffer.alloc(0), parts: Buffer[] = [], binary = false;
  const frame = (opcode: number, data: Buffer) => {
    const head = data.length < 126 ? Buffer.of(0x80 | opcode, data.length)
      : data.length < 65_536 ? Buffer.concat([Buffer.of(0x80 | opcode, 126), u16(data.length)])
      : Buffer.concat([Buffer.of(0x80 | opcode, 127), u64(data.length)]);
    if (socket.writable) socket.write(Buffer.concat([head, data]));
  };
  socket.on("error", () => socket.destroy());
  socket.on("data", (chunk: Buffer) => {
    input = Buffer.concat([input, chunk]);
    while (input.length >= 2) {
      const short = input[1] & 127, lengthBytes = short === 126 ? 2 : short === 127 ? 8 : 0;
      const start = 2 + lengthBytes + 4;
      if (input.length < start) return;
      const length = short === 126 ? input.readUInt16BE(2) : short === 127 ? Number(input.readBigUInt64BE(2)) : short;
      if (input.length < start + length) return;
      const [mask, data] = [input.subarray(start - 4, start), Buffer.from(input.subarray(start, start + length))];
      const [last, opcode] = [input[0] >= 0x80, input[0] & 15];
      input = input.subarray(start + length);
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
      if (opcode === 8) return void socket.end(Buffer.of(0x88, 0));
      if (opcode === 9) frame(10, data);
      if (opcode > 2) continue;
      if (opcode) binary = opcode === 2;
      parts.push(data);
      if (!last) continue;
      const message = Buffer.concat(parts);
      parts = [];
      onMessage(message, binary);
    }
  });
  return { text: (message: object) => frame(1, text(JSON.stringify(message))), binary: (data: Buffer) => frame(2, data) };
}

/** Starts the nodes. `fixture` is everything one end needs to run the pair's session over them. */
export async function startRelay(shape: Shape) {
  const { publicKey: coreKey, seal } = core();
  const now = Math.floor(Date.now() / 1_000);
  const pairSecret = randomBytes(32), credential = randomBytes(32), account = randomBytes(32);

  const endpoint = (floor: number) => {
    const signing = generateKeyPairSync("ed25519"), box = generateKeyPairSync("x25519");
    const [key, boxKey] = [rawPublic(signing.publicKey, 32), rawPublic(box.publicKey, 32)];
    const id = sha("sha256", key), notAfter = now + day - 60;
    const certificate = seal("relay-v1/endpoint-cert\0",
      Buffer.concat([id, key, boxKey, account, Buffer.of(0), u64(now - 60), u64(notAfter), u64(floor)]));
    return { id, signing, boxKey, box, certificate, notAfter };
  };
  const ends = { e: endpoint(1), p: endpoint(shape.raisedFloor ? 2 : 1) };
  const pair = Buffer.concat([credential, ends.e.id, ends.p.id]);
  const signPair = (side: Side) => sign(null, Buffer.concat([text("relay-v0/pair\0"), pair]), ends[side].signing.privateKey);
  const record = Buffer.concat([pair, signPair("p"), signPair("e")]);

  const sent: Record<Side, Sent> = { e: { envelopes: 0, bytes: 0, large: 0, lost: 0 }, p: { envelopes: 0, bytes: 0, large: 0, lost: 0 } };
  /** When each end's upload is free again. */
  const free: Record<Side, number> = { e: 0, p: 0 };
  /** Large envelopes whose upload has ended. */
  const uploaded: Record<Side, number> = { e: 0, p: 0 };
  const problems: string[] = [];
  /** Ends that are off the network, and whether their dials then get no answer rather than fail. */
  const offline = new Map<Side, boolean>();
  const dials: Record<Side, number> = { e: 0, p: 0 };
  let stalls = 0;
  let lists = { nodes: Buffer.alloc(0), stale: Buffer.alloc(0), revocations: Buffer.alloc(0), oldRevocations: Buffer.alloc(0) };

  const connected = Promise.withResolvers<void>();
  let routes = 0;

  type Peer = ReturnType<typeof webSocket> & { routed: boolean };
  const nodes = await Promise.all(shape.nodeDelay.map(async nodeDelay => {
    const key = generateKeyPairSync("ed25519"), id = randomBytes(32);
    const peers = new Map<Side, Peer>();
    const sockets = new Map<Duplex, Side>();
    let carried = 0, stalled = false;
    const server = createServer((_, response) => response.writeHead(404).end());
    server.on("upgrade", (request, socket: Duplex) => {
      const from: Side = request.url!.endsWith("?e") ? "e" : "p";
      sockets.set(socket, from);
      dials[from]++;
      if (offline.has(from)) {
        socket.on("error", () => {});
        // An answer, because Apple's URL loader repeats a request by itself when the connection just drops.
        return void (offline.get(from) || socket.end("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
      }
      const oneWay = (side: Side) => shape.delay[side] + nodeDelay / 2;
      const [up, down] = [line(), line()];
      const accept = createHash("sha1").update(request.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
      down(2 * oneWay(from), () => socket.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`));
      const challenge = randomBytes(32);
      let side: Side | undefined;
      const refuse = (code: string) => {
        problems.push(code);
        peer.text({ type: "error", code });
        down(oneWay(from), () => socket.end());
      };
      const control = (message: any) => {
        const field = (name: string) => Buffer.from(String(message[name] ?? ""), "hex");
        if (message.type === "hello") {
          peer.text({ type: "challenge", node_id: id.toString("hex"), challenge: challenge.toString("hex"),
            node_signature: sign(null, Buffer.concat([text("relay-v1/node\0"), field("nonce"), challenge]), key.privateKey).toString("hex"),
            node_list_seq: 1, node_list_issued_at: now, revocation_seq: shape.raisedFloor ? 2 : 1 });
        } else if (message.type === "authenticate") {
          const found = (["e", "p"] as const).find(side => ends[side].certificate.equals(field("certificate")));
          if (!found || found !== from || !verify(null, Buffer.concat([text("relay-v1/connect\0"), ends[found].id, challenge, id]),
            ends[found].signing.publicKey, field("signature"))) return refuse("certificate_invalid");
          side = found;
          peers.set(side, peer);
          peer.text({ type: "ready" });
        } else if (message.type === "get_lists") {
          peer.text({ type: "lists", node_list: lists.nodes.toString("hex"), revocations: lists.revocations.toString("hex") });
        } else if (message.type === "route" && side) {
          if (!field("record").equals(record) || !field("e_cert").equals(ends.e.certificate) ||
            !field("p_cert").equals(ends.p.certificate)) return refuse("pair_not_allowed");
          if (side === "e" && !peer.routed && ++routes === shape.nodeDelay.length) connected.resolve();
          peer.routed = true;
          peer.text({ type: "routed", credential_id: credential.toString("hex"),
            e_not_after: ends.e.notAfter, p_not_after: ends.p.notAfter });
        } else if (message.type === "error") problems.push(`end reported ${message.code}`);
      };
      const forward = (envelope: Buffer) => {
        const other = side === "e" ? "p" : "e";
        if (!side || !peer.routed || envelope.length < 72 || !envelope.subarray(0, 32).equals(ends[other].id) ||
          !envelope.subarray(32, 64).equals(ends[side].id) || envelope.readUInt16BE(70) !== envelope.length - 72) {
          return refuse("invalid_message");
        }
        const large = envelope.length > largeEnvelope;
        if (large && !stalled && ++carried === shape.stallAfter + 1 && shape.stallAfter && !stalls++) stalled = true;
        if (large && ++uploaded[side] % shape.dropEvery === 0 || stalled) return void (sent[side].lost += Number(large));
        peers.get(other)?.binary(envelope);
      };
      const { text: sendText, binary: sendBinary } = webSocket(socket, (data, binary) => {
        const at = performance.now();
        // Counted before the upload, so that copies still waiting for it when the run ends count too.
        if (binary) {
          sent[from].envelopes++;
          sent[from].bytes += data.length;
          sent[from].large += Number(data.length > largeEnvelope);
        }
        free[from] = Math.max(free[from], at) + data.length * 8 / (shape.mbit[from] * 1_000);
        up(free[from] - at + oneWay(from), () => binary ? forward(data) : control(JSON.parse(data.toString())));
      });
      const peer: Peer = { routed: false, text: message => down(oneWay(from), () => sendText(message)),
        binary: data => down(oneWay(from), () => sendBinary(data)) };
      socket.on("close", () => {
        sockets.delete(socket);
        if (side && peers.get(side) === peer) peers.delete(side);
      });
    });
    await new Promise<void>(resolve => { server.listen(0, "127.0.0.1", resolve); });
    const { port } = server.address() as AddressInfo;
    const host = text("localhost");
    const entry = Buffer.concat([id, rawPublic(key.publicKey, 32), Buffer.of(host.length), host, u16(port), u16(port === 1 ? 2 : 1)]);
    const drop = (side?: Side) => { for (const [socket, from] of sockets) if (!side || from === side) socket.destroy(); };
    return { entry, drop, close: () => { drop(); server.close(); } };
  }));

  const linkKey = randomBytes(32);
  const nodeList = (issuedAt: number) => seal("relay-v1/node-list\0", Buffer.concat([u64(1), u64(issuedAt), u64(issuedAt + day - 60),
    u16(nodes.length), ...nodes.map(node => node.entry), Buffer.of(0), Buffer.of(1), linkKey]));
  const revocations = (sequence: number) => seal("relay-v1/revocations\0", Buffer.concat([u64(sequence), u64(now), u32(0), u32(0), u32(0)]));
  lists = {
    nodes: nodeList(now),
    stale: nodeList(now - 300),
    revocations: revocations(shape.raisedFloor ? 2 : 1),
    oldRevocations: revocations(1),
  };

  return {
    sent,
    /** Connections each end has tried to open, over all nodes. */
    dials,
    /** Every refusal, from a node or an end. A good run has none. */
    problems,
    /** Resolves once every node routes the pair for E. */
    connected: connected.promise,
    fixture(side: Side) {
      const own = ends[side], peer = ends[side === "e" ? "p" : "e"];
      return Object.fromEntries(Object.entries({ core_key: coreKey,
        node_list: shape.staleLists && side === "p" ? lists.stale : lists.nodes, revocations: side === "p" ? lists.oldRevocations : lists.revocations, record,
        pair_secret: pairSecret, certificate: own.certificate, signing_seed: seed(own.signing.privateKey),
        static_seed: seed(own.box.privateKey), peer_certificate: peer.certificate, peer_static: peer.boxKey,
        path: text(`/v1/connect?${side}`) })
        .map(([name, value]) => [name, value.toString("hex")]));
    },
    /** Drops this end's connections. Until `restore`, its dials fail, or with `hang` are never answered. */
    cut(side: Side, hang = false) {
      offline.set(side, hang);
      for (const node of nodes) node.drop(side);
    },
    restore(side: Side) { offline.delete(side); },
    close() { for (const node of nodes) node.close(); },
  };
}
