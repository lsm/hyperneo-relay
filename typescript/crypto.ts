import { createHash, createPublicKey, hkdfSync, sign, verify, type KeyObject } from "node:crypto";
import superpipe from "superpipe";
import type { createNoise } from "./noise.ts";

type Noise = Awaited<ReturnType<typeof createNoise>>;
type Pair = readonly [credential: Uint8Array, e: Uint8Array, p: Uint8Array];
type Local = { pair: Pair; staticSeed: Uint8Array };
type Pinned = Local & { peer: Uint8Array };
type SessionV1 = Pinned & { pairSecret: Uint8Array };
type Pairing = { psk: Uint8Array; signingKey: KeyObject };

const pairDomain = Buffer.from("relay-v0/pair\0");
const bindingDomain = Buffer.from("relay-v0/key-binding\0");
export const ed25519SPKI = Buffer.from("302a300506032b6570032100", "hex");
const maxCiphertext = 65535;
const maxPlaintext = maxCiphertext - 16;
const maxMessages = 2 ** 32;
const maxAge = 24 * 60 * 60 * 1000;
const handshakeError = () => new Error("handshake_failed");
const confirmationError = () => new Error("confirmation_failed");

export function pairBody(pair: Pair) {
  if (pair.some(part => part.length !== 32) || Buffer.from(pair[1]).equals(pair[2])) throw handshakeError();
  return Buffer.concat([pairDomain, ...pair]);
}

function confirmFrame(body: Buffer, publicKey: Buffer, signingKey: KeyObject) {
  const signingPublic = createPublicKey(signingKey).export({ format: "der", type: "spki" }).subarray(-32);
  return Buffer.concat([body.subarray(-32), signingPublic, publicKey,
    sign(null, Buffer.concat([bindingDomain, publicKey]), signingKey)]);
}

function parseConfirmation(frame: Buffer) {
  if (frame.length !== 160) throw confirmationError();
  return {
    id: frame.subarray(0, 32), signingPublic: frame.subarray(32, 64),
    peer: frame.subarray(64, 96), binding: frame.subarray(96),
  };
}

function checkIdentity(identity: ReturnType<typeof parseConfirmation>, peer: Buffer,
  body: Buffer, pendingSignature: Buffer) {
  const { id, signingPublic, binding } = identity;
  const key = createPublicKey({ key: Buffer.concat([ed25519SPKI, signingPublic]), format: "der", type: "spki" });
  if (!identity.peer.equals(peer) || !id.equals(body.subarray(-32)) ||
      !id.equals(createHash("sha256").update(signingPublic).digest()) ||
      !verify(null, Buffer.concat([bindingDomain, peer]), key, binding) ||
      !verify(null, body, key, pendingSignature)) throw confirmationError();
  return peer;
}

const confirmedPeer = superpipe()("relay confirmation")
  .input(["frame", "peer", "body", "pendingSignature"])
  .pipe(parseConfirmation, "frame", "identity")
  .pipe(checkIdentity, ["identity", "peer", "body", "pendingSignature"], "confirmed")
  .end("confirmed") as (frame: Buffer, peer: Buffer, body: Buffer, pendingSignature: Buffer) => Buffer;

function readHandshake(noise: Noise, message: Uint8Array, length: number) {
  if (message.length !== length || noise.run("read", message).length !== 0) throw handshakeError();
}

function withNoise<T>(noise: Noise, action: () => T, failure = handshakeError, finish?: () => void): T {
  try {
    return action();
  } catch {
    noise.close();
    throw failure();
  } finally {
    finish?.();
  }
}

function derivePairSecret(body: Buffer, psk: Uint8Array, e1: Uint8Array, e2: Uint8Array) {
  const info = Buffer.concat([Buffer.from("relay-v1/pair-secret\0"), body.subarray(-96), e1, e2]);
  return Buffer.from(hkdfSync("sha256", psk, Buffer.alloc(0), info, 32));
}

/** Runs one Noise step on bytes any node can forge. A failure leaves the handshake as it was. */
function attempt<T>(step: () => T) {
  try {
    return step();
  } catch {
    return undefined;
  }
}

type Transport<Clear> = {
  seal(message: Uint8Array): Buffer[];
  open(frame: Uint8Array): Clear;
  close(): void;
};

function session(noise: Noise, pin: Buffer): Transport<Buffer>;
function session(noise: Noise, pin: Buffer, v1: true, provisional?: boolean): Transport<Buffer | undefined>;
function session(noise: Noise, pin: Buffer, v1 = false, provisional = false): Transport<Buffer | undefined> {
  if (!noise.run("peer").equals(pin)) throw handshakeError();
  const expires = performance.now() + maxAge;
  const proofDeadline = performance.now() + 10_000;
  let closed = false;
  const timer = setTimeout(() => close(), maxAge).unref();
  const proofTimer = provisional ? setTimeout(() => close(), 10_000).unref() : undefined;
  const close = () => {
    closed = true;
    clearTimeout(timer);
    clearTimeout(proofTimer);
    noise.close();
  };
  let highest = -1;
  const seen = v1 ? new Float64Array(2048).fill(-1) : undefined;
  const counters = { seal: 0, open: 0 };
  function transfer<T>(operation: keyof typeof counters, count: number, run: () => T) {
    try {
      const total = counters[operation] + count;
      if (performance.now() >= expires || total > maxMessages) throw handshakeError();
      const result = run();
      counters[operation] = total;
      if (total === maxMessages) close();
      return result;
    } catch {
      close();
      throw handshakeError();
    }
  }
  return {
    seal(message: Uint8Array) {
      // A heartbeat holds no application data, so E may send one before P has proved that it holds the keys.
      if (provisional && !(message.length === 73 && message[0] === 2)) {
        if (performance.now() >= proofDeadline) close();
        throw handshakeError();
      }
      if (v1) return transfer("seal", 1, () => {
        if (message.length > maxPlaintext - 8) throw handshakeError();
        const counter = Buffer.alloc(8);
        counter.writeBigUInt64BE(BigInt(counters.seal));
        return [Buffer.concat([counter, noise.run("seal", message)])];
      });
      const count = Math.max(1, Math.ceil(message.length / maxPlaintext));
      return transfer("seal", count, () => Array.from({ length: count }, (_, i) =>
        noise.run("seal", message.subarray(i * maxPlaintext, (i + 1) * maxPlaintext))));
    },
    open(frame: Uint8Array) {
      if (!seen) return transfer("open", 1, () => {
        if (frame.length < 16 || frame.length > maxCiphertext) throw handshakeError();
        return noise.run("open", frame);
      });
      if (closed || performance.now() >= expires || (provisional && performance.now() >= proofDeadline)) {
        close();
        throw handshakeError();
      }
      if (frame.length < 24 || frame.length > maxCiphertext) return undefined;
      const counter = Number(Buffer.from(frame.subarray(0, 8)).readBigUInt64BE());
      if (counter >= maxMessages) return undefined;
      const clear = noise.tryOpenAt(frame);
      const slot = counter % seen.length;
      if (!clear || counter <= highest - seen.length || seen[slot] === counter) return undefined;
      highest = Math.max(highest, counter);
      seen[slot] = counter;
      provisional = false;
      clearTimeout(proofTimer);
      if (counter + 1 === maxMessages) close();
      return clear;
    },
    close,
  };
}

export function relayCrypto(makeNoise: (options: Parameters<typeof createNoise>[0]) => Promise<Noise>) {
  async function exchange(local: Local, message1?: Uint8Array, peer?: Uint8Array, psk?: Uint8Array) {
    const initiator = message1 === undefined;
    if (local.staticSeed.length !== 32 || (initiator && peer?.length !== 32) ||
        (psk !== undefined && psk.length !== 32)) throw handshakeError();
    const body = pairBody(local.pair);
    const noise = await makeNoise({ staticSeed: local.staticSeed, initiator, body, peer, psk });
    return withNoise(noise, () => {
      if (message1) readHandshake(noise, message1, 96);
      return { noise, body, message: noise.run("write") };
    });
  }

  return {
    async beginPair(options: Pinned & Pairing) {
      if (options.psk?.length !== 32) throw handshakeError();
      const psk = Buffer.from(options.psk);
      const { noise, body, message } = await exchange(options, undefined, options.peer, psk);
      const close = () => { psk.fill(0); noise.close(); };
      return {
        message1: message, close,
        finish: (message2: Uint8Array) => withNoise(noise, () => {
          readHandshake(noise, message2, 48);
          return noise.run("seal", confirmFrame(body, noise.run("local"), options.signingKey));
        }, handshakeError, close),
      };
    },
    /** Keeps its state through bad messages 2 and 4, which return undefined. The caller closes it. */
    async beginPairV1(options: Pinned & Pairing) {
      if (options.psk?.length !== 32) throw handshakeError();
      const psk = Buffer.from(options.psk);
      const { noise, body, message } = await exchange(options, undefined, options.peer, psk);
      return {
        message1: message,
        close() { psk.fill(0); noise.close(); },
        finish: (message2: Uint8Array) => attempt(() => {
          readHandshake(noise, message2, 48);
          return {
            message3: noise.run("seal", confirmFrame(body, noise.run("local"), options.signingKey)),
            pairSecret: derivePairSecret(body, psk, message.subarray(0, 32), message2.subarray(0, 32)),
            open: (message4: Uint8Array) => attempt(() => noise.run("open", message4)),
          };
        }),
      };
    },
    async replyPair(options: Local & Pairing & { pendingSignature: Uint8Array }, message1: Uint8Array) {
      if (options.psk?.length !== 32) throw handshakeError();
      const pendingSignature = Buffer.from(options.pendingSignature);
      const psk = Buffer.from(options.psk);
      const { noise, body, message } = await exchange(options, Buffer.from(message1), undefined, psk);
      const close = () => { psk.fill(0); noise.close(); };
      return {
        message2: message, close,
        confirm: (frame: Uint8Array) => withNoise(noise, () => {
          if (frame.length !== 176) throw confirmationError();
          const peer = confirmedPeer(noise.run("open", frame), noise.run("peer"), body, pendingSignature);
          return { peer, signature: sign(null, body, options.signingKey) };
        }, confirmationError, close),
      };
    },
    /**
     * Rejects a message 1 whose static key is not the peer's. Keeps its state
     * through bad messages 3, which return undefined. The caller closes it.
     */
    async replyPairV1(options: Pinned & Pairing & { pendingSignature: Uint8Array }, message1: Uint8Array) {
      if (options.psk?.length !== 32) throw handshakeError();
      const psk = Buffer.from(options.psk);
      const first = Buffer.from(message1);
      const { noise, body, message } = await exchange(options, first, undefined, psk);
      const close = () => { psk.fill(0); noise.close(); };
      const peer = noise.run("peer");
      if (!peer.equals(options.peer)) {
        close();
        throw handshakeError();
      }
      return {
        message2: message, close,
        confirm: (message3: Uint8Array, certificate: Uint8Array) => attempt(() => {
          const pendingSignature = Buffer.from(options.pendingSignature);
          confirmedPeer(noise.run("open", message3), peer, body, pendingSignature);
          const record = Buffer.concat([body.subarray(-96), pendingSignature, sign(null, body, options.signingKey)]);
          return {
            record, message4: noise.run("seal", Buffer.concat([record, certificate])),
            pairSecret: derivePairSecret(body, psk, first.subarray(0, 32), message.subarray(0, 32)),
          };
        }),
      };
    },
    async beginSession(options: Pinned) {
      const pin = Buffer.from(options.peer);
      const { noise, message } = await exchange(options, undefined, pin);
      return {
        message1: message, close: noise.close,
        finish: (message2: Uint8Array) => withNoise(noise, () => {
          readHandshake(noise, message2, 48);
          return session(noise, pin);
        }),
      };
    },
    async replySession(options: Pinned, message1: Uint8Array) {
      const pin = Buffer.from(options.peer);
      if (pin.length !== 32) throw handshakeError();
      const { noise, message } = await exchange(options, message1);
      return withNoise(noise, () => ({ message2: message, session: session(noise, pin) }));
    },
    async beginSessionV1(options: SessionV1) {
      if (options.pairSecret?.length !== 32) throw handshakeError();
      const pin = Buffer.from(options.peer);
      const { noise, message } = await exchange(options, undefined, pin, options.pairSecret);
      return {
        message1: message, close: noise.close,
        /** Throws on a stale or forged message 2 and stays ready for the genuine one. */
        finish: (message2: Uint8Array, heartbeat: Uint8Array) => {
          if (heartbeat.length !== 73 || heartbeat[0] !== 2) throw handshakeError();
          readHandshake(noise, message2, 48);
          return withNoise(noise, () => {
            const transport = session(noise, pin, true);
            return { heartbeat: transport.seal(heartbeat)[0], session: transport };
          });
        },
      };
    },
    async replySessionV1(options: SessionV1, message1: Uint8Array) {
      if (options.peer?.length !== 32 || options.pairSecret?.length !== 32) throw handshakeError();
      const pin = Buffer.from(options.peer);
      const { noise, message } = await exchange(options, message1, undefined, options.pairSecret);
      return withNoise(noise, () => ({ message2: message, session: session(noise, pin, true, true) }));
    },
  };
}
