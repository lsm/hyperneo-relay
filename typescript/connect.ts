import { createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import type { RelayListStore } from "./lists.ts";
import { coreRequest } from "./reach.ts";

const maxLists = 4 << 20;
const ed25519SPKI = Buffer.from("302a300506032b6570032100", "hex");
const fail = (code: string): never => { throw new Error(code); };
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

function field(value: unknown, length?: number) {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{2})*$/.test(value) ||
    length !== undefined && value.length !== 2 * length) fail("invalid_message");
  return Buffer.from(value as string, "hex");
}

function newer(sequence: unknown, issuedAt: unknown, held: { sequence: bigint; issuedAt: bigint }) {
  if (!Number.isSafeInteger(sequence) || !Number.isSafeInteger(issuedAt)) fail("invalid_message");
  const [s, t] = [BigInt(sequence as number), BigInt(issuedAt as number)];
  return s > held.sequence || s === held.sequence && t > held.issuedAt;
}

/** Reads control messages in order. A message over 4 MiB or a binary frame before `ready` fails. */
function inbox(socket: WebSocket) {
  const queue: (string | ArrayBuffer | Error)[] = [];
  let wake = () => {};
  const push = (item: string | ArrayBuffer | Error) => { queue.push(item); wake(); };
  const message = ({ data }: MessageEvent) =>
    push(typeof data === "string" && data.length > maxLists ? new Error("invalid_message") : data);
  const closed = () => push(new Error("closed"));
  socket.addEventListener("message", message);
  socket.addEventListener("close", closed);
  socket.addEventListener("error", closed);
  // The caller owns the socket after `ready`, so the handshake stops buffering frames.
  const dispose = () => {
    socket.removeEventListener("message", message);
    socket.removeEventListener("close", closed);
    socket.removeEventListener("error", closed);
  };
  const next = async () => {
    while (!queue.length) await new Promise<void>(resolve => { wake = resolve; });
    const item = queue.shift()!;
    if (item instanceof Error) throw item;
    if (typeof item !== "string") return fail("invalid_message");
    try {
      return JSON.parse(item);
    } catch {
      return fail("invalid_message");
    }
  };
  /** What came in the same read as the last message. No listener of the caller's has seen it. */
  const rest = () => queue.splice(0).filter((item): item is string | ArrayBuffer => !(item instanceof Error));
  return { next, rest, dispose };
}

export type RelayEndpoint = { certificate: Uint8Array; key: KeyObject };
type Options = {
  open?: (url: string) => WebSocket;
  timeout?: number;
  signal?: AbortSignal;
  /** Sends what need not wait for `ready`. The node takes messages in order, and a refusal closes the connection. */
  early?: (nodeId: Uint8Array, socket: WebSocket) => void;
};

function sendLists(store: RelayListStore, send: (message: object) => void) {
  const { nodes, revocations } = store.signedLists;
  if (nodes || revocations) {
    send({ type: "lists", node_list: nodes && hex(nodes), revocations: revocations && hex(revocations) });
  }
}

function saveLists(store: RelayListStore, message: { node_list?: unknown; revocations?: unknown }) {
  if (message.node_list !== undefined) store.updateNodes(field(message.node_list));
  if (message.revocations !== undefined) store.updateRevocations(field(message.revocations));
}

/** Saves the lists from the core's `GET /v1/lists`. */
export async function fetchCoreLists(store: RelayListStore, signal: AbortSignal) {
  const { status, body } = await coreRequest(store, { path: "/v1/lists" }, signal);
  if (status !== 200) fail("lists_required");
  const lists = JSON.parse(body.toString());
  store.updateNodes(field(lists.node_list));
  store.updateRevocations(field(lists.revocation_list));
}

type LiveNode = { id: Buffer; key: Uint8Array; ask: () => void; sought: bigint };
const refreshers = new WeakMap<RelayListStore, ListRefresh>();

class ListRefresh {
  readonly #store: RelayListStore;
  readonly #nodes = new Map<WebSocket, LiveNode>();
  readonly #stop: () => void;
  readonly #abort = new AbortController();
  #coreOffline: boolean;
  #finalCheck?: ReturnType<typeof setTimeout>;

  constructor(store: RelayListStore) {
    this.#store = store;
    this.#coreOffline = !store.coreUrl;
    const unwatch = store.watchLists(() => this.#check());
    const check = setInterval(() => this.#check(), 60_000).unref();
    const poll = setInterval(() => void this.#poll(), 300_000).unref();
    this.#stop = () => {
      unwatch();
      this.#abort.abort();
      clearInterval(check);
      clearInterval(poll);
      clearTimeout(this.#finalCheck);
      refreshers.delete(store);
    };
  }

  add(socket: WebSocket, id: Buffer, key: Uint8Array) {
    const send = (message: object) => socket.send(JSON.stringify(message));
    let outstandingLists = 0;
    const ask = () => {
      if (socket.readyState !== WebSocket.OPEN) return;
      outstandingLists++;
      send({ type: "get_lists" });
    };
    const receive = (event: MessageEvent) => {
      if (typeof event.data !== "string" || event.data.length > maxLists) return;
      try {
        const message = JSON.parse(event.data);
        if (message.type === "get_lists") sendLists(this.#store, send);
        if (message.type === "lists" && outstandingLists) {
          outstandingLists--;
          saveLists(this.#store, message);
        }
      } catch {
        // A broken reply cannot extend the lifetime of the cached list.
      }
    };
    socket.addEventListener("message", receive);
    socket.addEventListener("close", () => {
      socket.removeEventListener("message", receive);
      this.#nodes.delete(socket);
      if (!this.#nodes.size) this.#stop();
    }, { once: true });

    this.#nodes.set(socket, { id, key, ask, sought: 0n });
    if (this.#nodes.size === 1 && this.#store.coreUrl) void this.#poll();
    else if (this.#coreOffline && this.#store.needsNodeRefresh) ask();
  }

  /** Asks once per sequence and node. The regular poll covers a node that does not have the list yet. */
  seek(nodeId: Uint8Array, sequence: bigint) {
    if (sequence <= this.#store.versions.sequence) return;
    for (const node of this.#nodes.values()) {
      if (!node.id.equals(nodeId) || sequence <= node.sought) continue;
      node.sought = sequence;
      node.ask();
    }
  }

  async #poll() {
    if (this.#store.coreUrl) {
      try {
        // Time for three listed nodes and then DNS to use their full handshake and response limits.
        await fetchCoreLists(this.#store, AbortSignal.any([this.#abort.signal, AbortSignal.timeout(160_000)]));
        this.#coreOffline = false;
      } catch {
        this.#coreOffline = true;
      }
    }
    if (this.#coreOffline && this.#store.currentNodes && this.#store.needsNodeRefresh) {
      for (const node of this.#nodes.values()) node.ask();
    }
  }

  #check() {
    const current = this.#store.currentNodes;
    if (current) {
      clearTimeout(this.#finalCheck);
      this.#finalCheck = undefined;
      for (const [socket, { id, key }] of this.#nodes) {
        const listed = current.nodes.find(node => id.equals(node.id));
        // Routes and pending pairing live on this socket and end with it.
        if (!listed || !Buffer.from(key).equals(listed.signingKey)) socket.close();
      }
    } else if (!this.#finalCheck) {
      const grace = Math.max(0, Math.min(10, 60 + this.#store.secondsUntilNodeExpiry));
      for (const node of this.#nodes.values()) node.ask();
      const evict = () => {
        if (this.#store.currentNodes) return this.#check();
        for (const socket of this.#nodes.keys()) socket.close();
      };
      if (grace > 0) this.#finalCheck = setTimeout(evict, grace * 1_000).unref();
      else evict();
    }
  }
}

/** Fetches a newer node list that a peer announced, from the connected node its heartbeat came through. */
export function seekList(store: RelayListStore, nodeId: Uint8Array, sequence: bigint) {
  refreshers.get(store)?.seek(nodeId, sequence);
}

async function greet(store: RelayListStore, socket: WebSocket, next: () => Promise<any>) {
  const send = (message: object) => socket.send(JSON.stringify(message));
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve);
    socket.addEventListener("error", () => reject(new Error("closed")));
  });
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const held = store.versions;
  send({ type: "hello", nonce: hex(nonce), node_list_seq: Number(held.sequence),
    node_list_issued_at: Number(held.issuedAt), revocation_seq: Number(held.revocationSequence) });

  const challenge = await next();
  if (challenge.type === "error") fail(String(challenge.code));
  if (challenge.type !== "challenge") fail("invalid_message");
  const nodeId = field(challenge.node_id, 32);
  const random = field(challenge.challenge, 32);
  const signature = field(challenge.node_signature, 64);
  if (![challenge.node_list_seq, challenge.node_list_issued_at, challenge.revocation_seq].every(Number.isSafeInteger)) {
    fail("invalid_message");
  }
  const proved = () => store.discoveryNodes?.nodes.find(node => nodeId.equals(node.id));
  // A node whose ID is not listed, or not with a key that signed this challenge, is unknown.
  const unknown = (): never => { send({ type: "error", code: "unknown_node" }); return fail("unknown_node"); };
  const listed = proved() ?? unknown();
  const key = createPublicKey({ key: Buffer.concat([ed25519SPKI, listed.signingKey]), format: "der", type: "spki" });
  if (!verify(null, Buffer.concat([Buffer.from("relay-v1/node\0"), nonce, random]), key, signature)) unknown();
  return { socket, next, send, held, challenge, nodeId, random, listed, proved, unknown };
}

/**
 * Opens a listed node's `/v1/connect`, checks its signed challenge against the
 * stored node list and hands the handshake to `run`. One deadline covers both.
 * A stalled node is left at that deadline, without waiting for it to close.
 */
async function withNode<T>(store: RelayListStore, address: { host: string; port: number },
  { open = url => new WebSocket(url), timeout = 10_000, signal, early }: Options,
  run: (node: Awaited<ReturnType<typeof greet>>, rest: ReturnType<typeof inbox>["rest"]) => Promise<T>) {
  const socket = open(`wss://${address.host}:${address.port}/v1/connect`);
  if (early) socket.binaryType = "arraybuffer"; // The peer's answer may come right behind `ready`.
  const { next, rest, dispose } = inbox(socket);
  const { promise: stopped, reject } = Promise.withResolvers<never>();
  const stop = () => reject(new Error("closed"));
  const timer = setTimeout(stop, timeout);
  signal?.addEventListener("abort", stop);
  try {
    return await Promise.race([stopped, greet(store, socket, next).then(node => run(node, rest))]);
  } catch (error) {
    socket.close();
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", stop);
    dispose();
  }
}

/** Fetches lists from a listed node without authenticating to it. */
export function fetchNodeLists(store: RelayListStore, address: { host: string; port: number }, options: Options) {
  return withNode(store, address, options, async ({ socket, next, send }) => {
    send({ type: "get_lists" });
    let message = await next();
    if (message.type === "get_lists") {
      sendLists(store, send);
      message = await next();
    }
    if (message.type !== "lists") fail(message.type === "error" ? String(message.code) : "invalid_message");
    saveLists(store, message);
    socket.close();
  });
}

/** Whether the stored revocation list is recent enough to use this certificate. */
function covers(store: RelayListStore, certificate: Uint8Array) {
  try {
    return !!store.revocationsFor(certificate);
  } catch {
    return false;
  }
}

/**
 * Connects to a listed node: checks its signed challenge against the stored
 * node list, exchanges lists once before authentication, then authenticates.
 * Resolves with the socket after `ready`, and any messages that came right
 * behind it; rejects with an error code.
 */
export async function connectNode(store: RelayListStore, address: { host: string; port: number },
  endpoint: RelayEndpoint, options: Options = {}) {
  return withNode(store, address, options, async (node, rest) => {
    const { socket, next, send, held, challenge, nodeId, random, listed, proved, unknown } = node;
    // Sequence 0 alone cannot show that a new store holds no revocation list to authenticate against.
    let waiting = !store.currentNodes || !store.signedLists.revocations ||
      newer(challenge.node_list_seq, challenge.node_list_issued_at, held) ||
      BigInt(challenge.revocation_seq) > held.revocationSequence;
    // The node re-signs its lists every few minutes. Ours still prove it, and `ready` checks it against newer ones.
    // A certificate renewed after a revocation can need the newer list first.
    const usable = !!store.currentNodes && covers(store, endpoint.certificate);
    // A node with older lists asks right after its challenge (step 3) and refuses
    // authentication until it has current ones, so answer it first. A node that
    // never asks does not follow v1 (relay-node must set every -prelist-* limit);
    // the connect timeout is the failure path.
    const ours = store.signedLists;
    const theirs = { sequence: BigInt(challenge.node_list_seq), issuedAt: BigInt(challenge.node_list_issued_at) };
    let expected = !!ours.nodes && (held.sequence > theirs.sequence ||
      held.sequence === theirs.sequence && held.issuedAt > theirs.issuedAt) ||
      !!ours.revocations && held.revocationSequence > BigInt(challenge.revocation_seq);
    let served = false;
    if (waiting) send({ type: "get_lists" });
    const requireListed = () => {
      const current = proved();
      if (!store.currentNodes) fail("lists_required");
      if (!current || !Buffer.from(current.signingKey).equals(Buffer.from(listed.signingKey))) unknown();
    };
    const authenticate = () => {
      requireListed();
      store.revocationsFor(endpoint.certificate);
      const endpointId = endpoint.certificate.subarray(0, 32);
      const proof = sign(null, Buffer.concat([Buffer.from("relay-v1/connect\0"), endpointId, random, nodeId]), endpoint.key);
      send({ type: "authenticate", certificate: hex(endpoint.certificate), signature: hex(proof) });
    };
    let authenticated = false;
    const proceed = () => {
      if (waiting && !usable || expected || authenticated) return;
      authenticated = true;
      authenticate();
      options.early?.(nodeId, socket);
    };
    proceed();
    for (;;) {
      const message = await next();
      if (message.type === "get_lists" && !served) {
        served = true;
        expected = false;
        sendLists(store, send);
        proceed();
      } else if (message.type === "lists" && waiting) {
        waiting = false;
        saveLists(store, message);
        proceed();
      } else if (message.type === "error" && message.code === "lists_required" && waiting && store.currentNodes) {
        // The peer may be over budget. Authentication still checks the cached certificate floor.
        waiting = false;
        proceed();
      } else if (message.type === "ready" && authenticated) {
        requireListed();
        let refresh = refreshers.get(store);
        if (!refresh) {
          refresh = new ListRefresh(store);
          refreshers.set(store, refresh);
        }
        refresh.add(socket, nodeId, listed.signingKey);
        return { socket, nodeId: new Uint8Array(nodeId), rest: rest() };
      } else {
        fail(message.type === "error" ? String(message.code) : "invalid_message");
      }
    }
  });
}
