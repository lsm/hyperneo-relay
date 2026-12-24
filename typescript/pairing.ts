import { createHash, createPublicKey, verify } from "node:crypto";
import { ed25519SPKI, pairBody, relayCrypto } from "./crypto.ts";
import type { RelayListStore } from "./lists.ts";
import { createNoise } from "./noise.ts";
import type { RelayRoutes } from "./routes.ts";

const { beginPairV1, replyPairV1 } = relayCrypto(createNoise);
const resendAfter = 5_000;
const candidatesPerNode = 2;
const [handshake, data] = [1, 2];
const recordSize = 224;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const split = (ids: Uint8Array) => [0, 32, 64].map(at => ids.subarray(at, at + 32)) as [Uint8Array, Uint8Array, Uint8Array];

export type NewPair = {
  /** The 224-byte active pair record. */
  record: Uint8Array;
  peerCertificate: Uint8Array;
  /** The peer's X25519 key to pin for sessions. */
  peerKey: Uint8Array;
  pairSecret: Uint8Array;
};
type Options = {
  routes: RelayRoutes;
  /** The QR's `p`. */
  psk: Uint8Array;
  /** This endpoint's X25519 private key. */
  staticSeed: Uint8Array;
  /**
   * Store the pair durably, then start its `RelaySession`. An inviter may return a promise: the peer is told it
   * is paired only after it resolves, and a rejected one is tried again when the peer repeats itself. If the
   * pairing expires while saving, `onFailed` follows once the save settles: drop what was stored.
   */
  onPaired: (pair: NewPair) => void | Promise<void>;
  /**
   * Pairing ended with `expired`, `confirmation_failed` or `handshake_unavailable`. Start again with a new
   * credential. `handshake_unavailable` means this end cannot run the handshake at all, for the reason in `cause`.
   */
  onFailed: (code: string, cause?: unknown) => void;
};

function parse(envelope: Uint8Array, from: Uint8Array, to: Uint8Array) {
  const wire = Buffer.from(envelope);
  if (!wire.subarray(0, 32).equals(to) || !wire.subarray(32, 64).equals(from)) return;
  return { kind: wire[64], payload: wire.subarray(72) };
}

/** Sends on a pairing's pending nodes and repeats the last message on each every 5 seconds. */
function pendingNodes(routes: RelayRoutes, credentialId: Uint8Array, onEnd: () => void) {
  const last = new Map<string, Buffer<ArrayBuffer>>();
  let timer = setTimeout(repeat, resendAfter).unref();
  function repeat() {
    const nodes = routes.pendingRoutes(credentialId);
    if (!nodes) return onEnd();
    for (const { nodeId, send } of nodes) {
      const envelope = last.get(hex(nodeId));
      if (envelope) send(envelope);
    }
    timer = setTimeout(repeat, resendAfter).unref();
  }
  const send = (nodeId: Uint8Array, envelope: Buffer<ArrayBuffer>) =>
    routes.pendingRoutes(credentialId)?.find(node => hex(node.nodeId) === hex(nodeId))?.send(envelope);
  return {
    send,
    /** Sends now, and again until another message replaces it on this node. */
    keepSending(nodeId: Uint8Array, envelope: Buffer<ArrayBuffer>) {
      last.set(hex(nodeId), envelope);
      send(nodeId, envelope);
    },
    forget: (nodeId: Uint8Array) => { last.delete(hex(nodeId)); },
    close() {
      clearTimeout(timer);
      routes.endPending(credentialId);
    },
  };
}

function seal(to: Uint8Array, from: Uint8Array, kind: number, payload: Uint8Array) {
  const head = Buffer.alloc(8);
  head[0] = kind;
  head.writeUInt16BE(payload.length, 6);
  return Buffer.concat([to, from, head, payload]);
}

type Candidate = Awaited<ReturnType<typeof replyPairV1>>;

/**
 * Pairs with whoever redeems this credential. Call it as soon as the core issues
 * the credential. Give `receive` every envelope first; it returns false for one
 * that is not part of the pairing. `onPaired` runs before the peer learns that it
 * is paired, so keep this open until the peer's first session handshake, then `close`.
 */
export function invitePeer({ routes, credentialId, psk, staticSeed, onPaired, onFailed }: Options & { credentialId: Uint8Array }) {
  const own = routes.endpoint.certificate.subarray(0, 32);
  // Any node can deliver a message 1, so each has its own slots. The same candidate may hold one in several.
  const candidates = new Map<string, Candidate>();
  const slots = new Map<string, string[]>();
  let peer: { id: Uint8Array; key: Uint8Array; certificate: Uint8Array; signature: Uint8Array } | undefined;
  let won: { message1: string; message2: Buffer<ArrayBuffer>; message3: Buffer; message4: Buffer<ArrayBuffer> } | undefined;
  let closed = false;
  let saving = false;
  let expired = false;
  // Message 3 can be opened only once, so a failed save is retried from this.
  let confirmed: { message3: Buffer; decided: NonNullable<typeof won>; pair: NewPair } | undefined;
  const secret = Buffer.from(psk);

  const nodes = pendingNodes(routes, credentialId, () => {
    close();
    if (won) return;
    expired = true;
    if (!saving) onFailed("expired");
  });
  function release() {
    for (const candidate of candidates.values()) candidate.close();
    candidates.clear();
    slots.clear();
    secret.fill(0);
  }
  function close() {
    closed = true;
    nodes.close();
    release();
  }

  routes.awaitPending(credentialId, ({ nodeId, ticket, certificate }) => {
    peer ??= { id: certificate.subarray(0, 32), key: certificate.subarray(64, 96), certificate,
      signature: ticket.subarray(96, 160) };
    // The node starts over at message 1.
    if (won) nodes.keepSending(nodeId, won.message4);
    else nodes.forget(nodeId);
  });

  async function answer(nodeId: Uint8Array, message1: Buffer, { id, key, signature }: NonNullable<typeof peer>) {
    const name = hex(message1);
    if (!candidates.has(name)) {
      const fresh = await replyPairV1({ pair: [credentialId, own, id], staticSeed, peer: key, psk: secret,
        signingKey: routes.endpoint.key, pendingSignature: signature }, message1).catch((error: unknown) => {
        // Any node can send a bad message 1, which fails like this. Anything else is our own fault.
        if (closed || (error instanceof Error && error.message === "handshake_failed")) return;
        close();
        onFailed("handshake_unavailable", error);
      });
      if (!fresh) return;
      // A copy may have been answered, or the pairing decided, in the meantime.
      if (closed || won || candidates.has(name)) fresh.close();
      else candidates.set(name, fresh);
    }
    const candidate = candidates.get(name);
    if (!candidate) return;
    const held = slots.get(hex(nodeId)) ?? [];
    slots.set(hex(nodeId), held);
    if (!held.includes(name)) held.push(name);
    if (held.length > candidatesPerNode) {
      const oldest = held.shift()!;
      if (![...slots.values()].some(names => names.includes(oldest))) {
        candidates.get(oldest)?.close();
        candidates.delete(oldest);
      }
    }
    nodes.keepSending(nodeId, seal(id, own, handshake, candidate.message2));
  }

  /** Message 4 tells the peer it is paired, so nothing sends it before this end has stored the pair. */
  function save({ decided, pair }: NonNullable<typeof confirmed>) {
    const finish = () => {
      won = decided;
      confirmed = undefined;
      release();
      for (const { nodeId } of routes.pendingRoutes(credentialId) ?? []) nodes.keepSending(nodeId, decided.message4);
    };
    const saved = onPaired(pair);
    if (!saved) return finish();
    saving = true;
    const settled = (stored: boolean) => {
      saving = false;
      if (expired) onFailed("expired");
      else if (stored && !closed) finish();
    };
    void saved.then(() => settled(true), () => settled(false));
  }

  function confirm(message3: Buffer, { id, key, certificate }: NonNullable<typeof peer>) {
    if (confirmed) {
      if (message3.equals(confirmed.message3)) save(confirmed);
      return;
    }
    for (const [message1, candidate] of candidates) {
      const result = candidate.confirm(message3, routes.endpoint.certificate);
      if (!result) continue;
      confirmed = {
        message3,
        decided: { message1, message3, message2: seal(id, own, handshake, candidate.message2),
          message4: seal(id, own, data, result.message4) },
        pair: { record: result.record, peerCertificate: certificate, peerKey: key, pairSecret: result.pairSecret },
      };
      return save(confirmed);
    }
  }

  return {
    receive(nodeId: Uint8Array, envelope: Uint8Array) {
      const message = !closed && peer && parse(envelope, peer.id, own);
      if (!message) return false;
      const { kind, payload } = message;
      if (kind === handshake && payload.length === 96) {
        if (!won) void answer(nodeId, payload, peer!);
        // The peer makes one message 1 per ticket, so a new one now opens its first session.
        else if (hex(payload) !== won.message1) return false;
        else nodes.send(nodeId, won.message2);
        return true;
      }
      if (kind === data && payload.length === 176) {
        if (saving) return true;
        if (!won) confirm(payload, peer!);
        else if (!payload.equals(won.message3)) return false;
        else nodes.keepSending(nodeId, won.message4);
        return true;
      }
      return false;
    },
    close,
  };
}

type Inviter = { signingKey: Uint8Array; encryptionKey: Uint8Array };

function checkResult(store: RelayListStore, clear: Buffer, ticket: Buffer, { signingKey, encryptionKey }: Inviter) {
  const [record, peerCertificate] = [clear.subarray(0, recordSize), clear.subarray(recordSize)];
  let certificate;
  try {
    certificate = store.verifyCertificate(peerCertificate);
  } catch {
    return;
  }
  const key = createPublicKey({ key: Buffer.concat([ed25519SPKI, signingKey]), format: "der", type: "spki" });
  if (record.subarray(0, 160).equals(ticket.subarray(0, 160)) &&
    verify(null, pairBody(split(record)), key, record.subarray(160)) &&
    certificate.subarray(32, 64).equals(signingKey) && certificate.subarray(64, 96).equals(encryptionKey)) {
    return { record, peerCertificate };
  }
}

/**
 * Pairs with the inviter named in the QR, after redeeming its credential. Pass the
 * ticket and `firstSentAt` from the redemption. Give `receive` every envelope
 * first; it returns false for one that is not part of the pairing.
 */
export async function joinInviter({ routes, store, ticket, firstSentAt, inviter, psk, staticSeed, onPaired, onFailed }:
  Options & { store: RelayListStore; ticket: Uint8Array; firstSentAt: number; inviter: Inviter }) {
  const body = store.verifyTicket(ticket);
  const pair = split(body);
  const [credentialId, e, own] = pair;
  if (!createHash("sha256").update(inviter.signingKey).digest().equals(e)) throw new Error("identity");
  const attempt = await beginPairV1({ pair, staticSeed, peer: inviter.encryptionKey, psk, signingKey: routes.endpoint.key });
  const message1 = seal(e, own, handshake, attempt.message1);
  let read: { message2: Buffer; message3: Buffer<ArrayBuffer>; pairSecret: Buffer; open(message4: Uint8Array): Buffer | undefined } | undefined;
  let closed = false;

  const nodes = pendingNodes(routes, credentialId, () => {
    close();
    onFailed("expired");
  });
  function close() {
    closed = true;
    nodes.close();
    attempt.close();
  }
  // The node may have forgotten the pairing since the last route_pending, so start over after each.
  routes.routePending(ticket, firstSentAt, nodeId => nodes.keepSending(nodeId, message1));

  return {
    receive(nodeId: Uint8Array, envelope: Uint8Array) {
      const message = !closed && parse(envelope, e, own);
      if (!message) return false;
      const { kind, payload } = message;
      if (kind === handshake) {
        const reply = !read && attempt.finish(payload);
        if (reply) read = { ...reply, message2: payload, message3: seal(e, own, data, reply.message3) };
        if (read?.message2.equals(payload)) nodes.keepSending(nodeId, read.message3);
      } else if (kind === data) {
        const clear = read?.open(payload);
        if (clear) {
          const result = checkResult(store, clear, body, inviter);
          if (result) onPaired({ ...result, peerKey: inviter.encryptionKey, pairSecret: read!.pairSecret });
          close();
          if (!result) onFailed("confirmation_failed");
        }
      }
      return true;
    },
    close,
  };
}
