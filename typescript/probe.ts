import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, type KeyObject } from "node:crypto";
import type { RelayListStore } from "./lists.ts";
import { invitePeer, joinInviter, type NewPair } from "./pairing.ts";
import { recoverLists } from "./recover.ts";
import type { RelayCoreClient } from "./requests.ts";
import { RelayRoutes } from "./routes.ts";
import { RelaySession } from "./session.ts";

const every = 10_000;
// An endpoint renews at least 12 hours before its 24-hour certificate expires.
const renewEvery = 6 * 3_600_000;
const renewAgainAfter = 60_000;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
const publicKey = (key: KeyObject) => createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
const x25519 = (seed: Uint8Array) => createPrivateKey({ format: "der", type: "pkcs8",
  key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), seed]) });

export type ProbeEnd = {
  store: RelayListStore;
  core: RelayCoreClient;
  /** The Ed25519 private key that `core` signs with. */
  key: KeyObject;
  /** The X25519 private key. */
  staticSeed: Uint8Array;
  open?: (url: string) => WebSocket;
};
/** One message each way. `sentAt` is in Unix seconds. A failed exchange has no round trip. */
export type ProbeExchange = { sentAt: number; roundTripMs?: number };
type Options = {
  /** An endpoint registered at the core. */
  inviter: ProbeEnd;
  /** An endpoint the core does not know yet. It needs new keys for each run. */
  redeemer: ProbeEnd;
  onExchange(exchange: ProbeExchange): void;
  signal: AbortSignal;
};

async function created(reply: Promise<{ status: number; body: Buffer }>) {
  const { status, body } = await reply;
  if (status !== 201) throw new Error(`core_status_${status}`);
  return JSON.parse(body.toString());
}

async function renewedCertificate({ core }: ProbeEnd, signal: AbortSignal) {
  return Buffer.from((await created(core.renewCertificate()(signal))).certificate, "hex");
}

/** The v0 proof that redeems a credential. */
function proof({ key, staticSeed }: ProbeEnd, inviterId: Uint8Array, credentialId: Uint8Array, r: Uint8Array) {
  const [signing, encryption] = [publicKey(key), publicKey(x25519(staticSeed))];
  const signed = (domain: string, ...fields: Uint8Array[]) => hex(sign(null, Buffer.concat([Buffer.from(domain), ...fields]), key));
  return { credential_id: hex(credentialId), r: hex(r), signing_public_key: hex(signing), encryption_public_key: hex(encryption),
    key_binding_signature: signed("relay-v0/key-binding\0", encryption),
    p_signature: signed("relay-v0/pair\0", credentialId, inviterId, hash(signing)) };
}

/** Connects one end, and runs its session once `pairing` has paired it. */
function connect({ store, core, key, staticSeed, open }: ProbeEnd, certificate: Uint8Array, onData: (chunk: Uint8Array) => void) {
  const { promise: paired, resolve } = Promise.withResolvers<void>();
  let session: RelaySession | undefined;
  const end = {
    staticSeed, paired,
    pairing: undefined as { receive(nodeId: Uint8Array, envelope: Uint8Array): boolean; close(): void } | undefined,
    routes: new RelayRoutes(store, { certificate, key }, { core, open,
      onEnvelope: (nodeId, envelope) => { end.pairing?.receive(nodeId, envelope); } }),
    onPaired({ peerKey: peer, ...pair }: NewPair) {
      session = new RelaySession(end.routes, { ...pair, peer, staticSeed, savePeerCertificate() {}, onData });
      resolve();
    },
    // A message lost with its stream fails its exchange, so the rejection adds nothing.
    send(message: Uint8Array) { session?.send(message).catch(() => {}); },
    close() {
      end.pairing?.close();
      session?.close();
      end.routes.close();
    },
  };
  return end;
}

/**
 * Measures the relay as a paired client sees it. Pairs two ends through the core and
 * the nodes, then every 10 seconds sends a message that the other end answers. An
 * exchange fails if its answer has not arrived when the next one starts. Runs until
 * `signal` aborts. Rejects if the ends cannot pair or the core refuses the pair.
 */
export async function runProbe({ inviter, redeemer, onExchange, signal }: Options) {
  const stopped = Promise.withResolvers<void>();
  const stop = () => stopped.resolve();
  const timers = new Map<string, ReturnType<typeof setTimeout>>();
  const open: { close(): void }[] = [];
  signal.throwIfAborted();
  signal.addEventListener("abort", stop);
  // The SDK's own timers do not keep the process running while no node is reachable.
  const running = setInterval(() => {}, every);
  try {
    await Promise.all([inviter, redeemer].map(end => recoverLists(end.store, { signal, open: end.open })));
    const certificate = await renewedCertificate(inviter, signal);
    const [r, psk] = [randomBytes(32), randomBytes(32)];
    const { credential_id } = await created(inviter.core.issueJoinCredential(hash(r))(signal));
    const credentialId = Buffer.from(credential_id, "hex");
    const failed = Promise.withResolvers<never>();
    failed.promise.catch(() => {}); // It may fail before anything waits for it.
    const onFailed = (code: string) => failed.reject(new Error(code));

    let waiting: { number: number; sentAt: number; startedAt: number } | undefined;
    const e = connect(inviter, certificate, answer => {
      e.pairing?.close(); // The peer answers only once it is paired.
      if (Buffer.from(answer).readUInt32BE() !== waiting?.number) return;
      onExchange({ sentAt: waiting.sentAt, roundTripMs: performance.now() - waiting.startedAt });
      waiting = undefined;
    });
    open.push(e);
    e.pairing = invitePeer({ ...e, credentialId, psk, onFailed, onPaired: pair => {
      e.onPaired(pair);
      // Only an end of a reported pair gets its peer's certificate from the core after a long outage.
      inviter.core.reportPair(pair.record, signal).catch(error => onFailed(error.message));
    } });

    const redemption = redeemer.core.redeemJoinCredential(proof(redeemer, certificate.subarray(0, 32), credentialId, r))(signal);
    const redeemed = await created(redemption);
    const p = connect(redeemer, Buffer.from(redeemed.certificate, "hex"), message => p.send(message));
    open.push(p);
    p.pairing = await joinInviter({ ...p, store: redeemer.store, psk, onFailed,
      ticket: Buffer.from(redeemed.pending_ticket, "hex"), firstSentAt: (await redemption).firstSentAt,
      inviter: { signingKey: certificate.subarray(32, 64), encryptionKey: certificate.subarray(64, 96) } });
    await Promise.race([Promise.all([e.paired, p.paired]), failed.promise, stopped.promise]);
    signal.throwIfAborted();

    const keepCertificate = (name: string, end: ProbeEnd, { routes }: typeof e) => {
      const renew = async () => {
        const next = await renewedCertificate(end, signal).then(own => {
          end.store.verifyCertificate(own);
          routes.renew(own);
          return renewEvery;
        }).catch(() => renewAgainAfter);
        if (!signal.aborted) timers.set(name, setTimeout(renew, next));
      };
      timers.set(name, setTimeout(renew, renewEvery));
    };
    keepCertificate("inviter", inviter, e);
    keepCertificate("redeemer", redeemer, p);

    let number = 0;
    const exchange = () => {
      timers.set("exchange", setTimeout(exchange, every));
      if (waiting) onExchange({ sentAt: waiting.sentAt });
      waiting = { number: ++number, sentAt: inviter.store.now, startedAt: performance.now() };
      const message = Buffer.alloc(4);
      message.writeUInt32BE(number);
      e.send(message);
    };
    exchange();
    await Promise.race([failed.promise, stopped.promise]);
  } finally {
    signal.removeEventListener("abort", stop);
    clearInterval(running);
    for (const timer of timers.values()) clearTimeout(timer);
    for (const end of open) end.close();
  }
}

/** The success rate, and the round trips of the exchanges that succeeded. Throws `no_exchanges` if nothing was measured. */
export function summarizeProbe(exchanges: ProbeExchange[]) {
  if (!exchanges.length) throw new Error("no_exchanges");
  const trips = exchanges.flatMap(({ roundTripMs }) => roundTripMs ?? []).sort((a, b) => a - b);
  return { exchanges: exchanges.length, successRate: trips.length / exchanges.length,
    roundTripMs: { median: trips[Math.floor(trips.length / 2)], worst: trips.at(-1) } };
}
