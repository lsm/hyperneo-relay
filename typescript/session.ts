import { relayCrypto } from "./crypto.ts";
import { chunks, closeFrame, dataFrame, decideGeneration, earlyFrame, echoFrame, heartbeatFrame, none, readHeartbeat } from "./frames.ts";
import { createNoise } from "./noise.ts";
import type { RelayCoreClient } from "./requests.ts";
import { acknowledgeAfter, arrivedCopy, resendAfter, resendAtMostAfter, type Copy, type Wait } from "./resend.ts";
import type { RelayPair, RelayRoutes } from "./routes.ts";

const { beginSessionV1, replySessionV1 } = relayCrypto(createNoise);
const every = 5_000;
const freshKeyAfter = 20_000;
const unconfirmedFor = 10_000;
const unroutedFor = 60_000;
const silentFor = 20_000;
const keepOldFor = 10_000;
const recent = 15_000;
// Every third heartbeat, since a path's delay changes slowly.
const echoAfter = 2.5 * every;
// A node that has missed a heartbeat gets no new data.
const quietAfter = 1.5 * every;
// The lowest of these hides delay from a passing queue.
const keptTrips = 3;
// The longest of these keeps one quick acknowledgement from hiding a slow upload.
const keptWaits = 3;
const maxFrames = 1_024;
const maxCandidatesPerNode = 2;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

type Options = Pick<RelayPair, "record" | "peerCertificate" | "savePeerCertificate"> & {
  staticSeed: Uint8Array;
  /** The peer's pinned static public key. */
  peer: Uint8Array;
  pairSecret: Uint8Array;
  /** Takes the peer's data in order, one chunk at a time. The chunk is acknowledged once this returns. */
  onData(chunk: Uint8Array): void;
  /**
   * The stream started over because an end restarted or the ends settled on a new
   * generation. Data before this point may be partly delivered, so an application
   * protocol that frames messages across chunks must reset its parser and state.
   */
  onRestart?(): void;
};
export type RelayNotice = {
  /** What `send()` gives an online peer. */
  message: Uint8Array;
  /** The same notice for the core: 29 to 2,800 bytes, encrypted with the pair's notification key as in v0. */
  sealed: Uint8Array;
  /** Seconds the core keeps the notice for the peer to take. Zero stores nothing. */
  storeTtl: number;
  /** Wakes the peer through APNs. */
  wake: boolean;
};
type Message = { started: boolean; resolve(): void; reject(error: Error): void };
type Outgoing = { message: Message; last: boolean; body: Uint8Array; sentAt: number; node?: string;
  /** Every copy sent on the live session, and whether the peer is known to have missed the last. */
  copies: Copy[]; missed?: boolean };
type Transport = Awaited<ReturnType<typeof replySessionV1>>["session"];
type Attempt = { at: number; begun: Promise<void>; noise?: Awaited<ReturnType<typeof beginSessionV1>> };
type Reply = { ephemeral: string; node: string; message2: Uint8Array; expires: number };

/** Data in both directions. It continues into a replacement session unless the ends settle on a new generation. */
class Stream {
  readonly generation: bigint;
  readonly unacknowledged = new Map<number, Outgoing>();
  readonly buffered = new Map<number, Uint8Array>();
  next = 0;
  delivered = -1;
  /** When an acknowledgement last covered new frames, and how long the last ones took to do so. */
  progressAt = -Infinity;
  waits: Wait[] = [];
  /** Times that the oldest frame was sent again since then. */
  misses = 0;

  constructor(generation: bigint) {
    this.generation = generation;
  }
}

/** One set of session keys. */
class Session {
  readonly transport: Transport;
  readonly reply?: Reply;
  readonly sent = new Map<bigint, { node: string; at: number }>();
  readonly received = new Map<string, { counter: bigint; at: number }[]>();
  readonly echoedAt = new Map<string, number>();
  /** Our stream generation when the session started. Every heartbeat on it repeats this. */
  offered = none;
  /** The peer's offer arrived, so both ends agree on the stream. No data moves before that. */
  decided = false;
  /** The peer said that it acknowledges data early. */
  early = false;
  heard?: string;
  heardAt = performance.now();

  constructor(transport: Transport, reply?: Reply) {
    this.transport = transport;
    this.reply = reply;
  }
}

/**
 * Runs one active pair's encrypted session over every node that routes it.
 * P starts the handshake and E answers.
 */
export class RelaySession {
  readonly #routes: RelayRoutes;
  readonly #options: Options;
  readonly #credential: Uint8Array;
  readonly #keys: Parameters<typeof beginSessionV1>[0];
  readonly #isP: boolean;
  #stream = new Stream(none);
  /** The session we send on. */
  #live?: Session;
  /** The session that #live replaced at E, for receiving only. P discards its own before it starts another. */
  #old?: Session;
  #oldUntil = 0;
  /** E's answered sessions, until a frame from P proves that P holds the keys of one. */
  #candidates: Session[] = [];
  /** P's unanswered handshake. */
  #attempt?: Attempt;
  #answers = Promise.resolve();
  #queue: Outgoing[] = [];
  /** The last round trips to the peer through each node, in milliseconds. */
  readonly #trips = new Map<string, number[]>();
  /** The node that carries our data. */
  #fastest?: string;
  #beatAt = 0;
  /** When to acknowledge the data delivered since the last heartbeat, and the node that brought it. */
  #acknowledge?: { at: number; nodeId: Uint8Array };
  #unroutedAt?: number;
  #timer?: ReturnType<typeof setTimeout>;
  #closed = false;

  constructor(routes: RelayRoutes, options: Options) {
    const { record, peerCertificate, savePeerCertificate, staticSeed, peer, pairSecret } = options;
    if ([staticSeed, peer, pairSecret].some(key => key.length !== 32)) throw new Error("invalid_session_key");
    const [credential, e, p] = [0, 32, 64].map(at => record.subarray(at, at + 32));
    this.#routes = routes;
    this.#options = options;
    this.#credential = credential;
    this.#keys = { pair: [credential, e, p], staticSeed, peer, pairSecret };
    this.#isP = hex(peerCertificate.subarray(0, 32)) === hex(e);
    routes.addPair({ record, peerCertificate, peerKey: peer, savePeerCertificate,
      // A session's first frame is a heartbeat. The routes repeat a frame dropped here.
      send: frame => { if (this.#live?.sent.size) this.#transmit(frame, this.#targets(this.#live)); },
      routed: nodeId => this.#routed(nodeId),
      opening: send => void this.#opening(send),
      receive: (nodeId, kind, payload) => this.#receive(nodeId, kind, payload) });
    this.#update();
  }

  /**
   * Sends a message, split into chunks of at most 65,502 bytes. Resolves once the
   * peer's application has all of it. Rejects with `delivery_unknown` when the
   * stream ends first, because the peer may or may not have received it.
   */
  send(message: Uint8Array) {
    if (this.#closed) return Promise.reject(new Error("closed"));
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    const shared = { started: false, resolve, reject };
    // A resend must carry the same bytes, whatever the caller does with its buffer.
    const bodies = chunks(Uint8Array.from(message));
    for (const [i, body] of bodies.entries()) {
      this.#queue.push({ message: shared, last: i === bodies.length - 1, body, sentAt: -Infinity, copies: [] });
    }
    this.#update();
    return promise;
  }

  /**
   * Prepares E's notice to P. Call the returned function to send it, and again
   * after `core_unreachable`. An online peer gets it as session data and nothing
   * is returned. Otherwise the core gets one push and its reply is returned. If
   * the peer vanishes or the stream ends before the peer acknowledged the session
   * data, the core gets the push too, so the peer may get both.
   */
  notify(core: Pick<RelayCoreClient, "push">, { message, sealed, storeTtl, wake }: RelayNotice) {
    const [credential, , p] = this.#keys.pair;
    const head = Buffer.alloc(5);
    head.writeUInt32BE(storeTtl);
    head[4] = Number(wake);
    const push = core.push(Buffer.concat([p, credential, head, sealed]));
    let delivered: Promise<boolean> | undefined;
    return async (signal?: AbortSignal) => await (delivered ??= this.#deliver(message)) ? undefined : push(signal);
  }

  /** Sends to an online peer. False means it was offline, or never acknowledged and may lack the message. */
  async #deliver(message: Uint8Array) {
    if (!this.#online) return false;
    const offline = Promise.withResolvers<boolean>();
    // A replaced session has no two-way node until its first heartbeats return, so give the peer time first.
    const check = () => {
      if (this.#online) timer = setTimeout(check, every).unref();
      else offline.resolve(false);
    };
    let timer = setTimeout(check, recent).unref();
    return Promise.race([this.send(message).then(() => true, () => false), offline.promise]).finally(() => clearTimeout(timer));
  }

  get #online() {
    return !!this.#live && this.#routes.routes(this.#credential).some(route => route.twoWay);
  }

  /** Tells the peer and erases the session keys. Call it on revocation and before closing the routes. */
  close() {
    this.#transmit(closeFrame, this.#routes.routes(this.#credential));
    this.#closed = true;
    clearTimeout(this.#timer);
    this.#attempt?.noise?.close();
    this.#attempt = undefined;
    for (const session of [...this.#candidates, this.#live, this.#old]) this.#drop(session);
    this.#restart(none);
    for (const { message } of this.#queue) message.reject(new Error("closed"));
    this.#queue = [];
  }

  /** Discards a session's keys. The stream waits for the next session. */
  #drop(session?: Session) {
    if (!session) return;
    session.transport.close();
    this.#candidates = this.#candidates.filter(candidate => candidate !== session);
    if (session === this.#old) this.#old = undefined;
    if (session === this.#live) {
      this.#live = undefined;
      this.#beatAt = 0;
    }
  }

  #start(session: Session) {
    this.#drop(this.#old);
    this.#old = this.#live;
    this.#oldUntil = performance.now() + keepOldFor;
    this.#live = session;
    session.offered = this.#stream.generation;
    this.#beatAt = 0;
    this.#routes.forgetEvidence(this.#credential);
  }

  /** Settles the stream from the two offers alone, so both ends decide alike. */
  #decide(live: Session, offered: bigint) {
    live.decided = true;
    const generation = decideGeneration(live.offered, offered);
    if (generation === live.offered) {
      for (const frame of this.#stream.unacknowledged.values()) [frame.sentAt, frame.copies] = [-Infinity, []];
    } else {
      this.#drop(this.#old);
      this.#restart(generation);
    }
  }

  /**
   * Starts an empty stream. Whatever was sent on the last one has an unknown fate. Replacing a stream also drops
   * what still waits: it was written for the old one, and the application is about to start over.
   */
  #restart(generation: bigint) {
    for (const { message } of this.#stream.unacknowledged.values()) message.reject(new Error("delivery_unknown"));
    // The first generation replaces nothing, and `close` rejects what waits itself.
    const replaced = this.#stream.generation !== none && generation !== none;
    this.#queue = this.#queue.filter(({ message }) => {
      const dropped = replaced || message.started;
      if (dropped) message.reject(new Error("delivery_unknown"));
      return !dropped;
    });
    this.#stream = new Stream(generation);
    this.#options.onRestart?.();
  }

  /** Sends whatever is due, then sleeps until the next heartbeat, handshake message or resend. */
  #update() {
    clearTimeout(this.#timer);
    if (this.#closed) return;
    const now = performance.now();
    if (this.#oldUntil <= now) this.#drop(this.#old);
    // E may have dropped these keys unconfirmed, or restarted. Only P can start over.
    if (this.#isP && this.#live && this.#live.heardAt + silentFor <= now) this.#drop(this.#live);
    if (this.#beatAt <= now) {
      this.#beatAt = now + every;
      this.#acknowledge = undefined;
      this.#beat(now);
    } else if (this.#acknowledge && this.#acknowledge.at <= now) {
      this.#heartbeat(this.#acknowledge.nodeId);
      this.#acknowledge = undefined;
    }
    let next = Math.min(this.#old ? this.#oldUntil : Infinity, this.#acknowledge?.at ?? Infinity);
    const live = this.#live;
    if (live && this.#isP) next = Math.min(next, live.heardAt + silentFor);
    if (live?.decided) {
      const stream = this.#stream;
      while (this.#queue.length && stream.unacknowledged.size < maxFrames) {
        const frame = this.#queue.shift()!;
        frame.message.started = true;
        stream.unacknowledged.set(stream.next++, frame);
      }
      const [oldest] = stream.unacknowledged.values();
      const wait = this.#resendAfter(live);
      // Without early acknowledgements every frame has its own timer. With them only silence is a sign of loss.
      const dueAt = () => live.early && oldest?.sentAt > -Infinity ? Math.max(oldest.sentAt, stream.progressAt) + this.#resendAfter(live) : Infinity;
      const due = dueAt() <= now;
      let resends = !live.early ? Infinity : Number(due);
      if (due) stream.misses++;
      for (const [sequence, frame] of stream.unacknowledged) {
        const resend = frame.sentAt > -Infinity;
        if (!resend || frame.missed || resends > 0 && frame.sentAt + wait <= now) {
          if (resend) resends--;
          frame.missed = false;
          const targets = this.#targets(live, frame);
          frame.sentAt = now;
          frame.node = targets.length === 1 ? hex(targets[0].nodeId) : undefined;
          const counters = this.#transmit(dataFrame(BigInt(sequence), frame.body), targets);
          frame.copies.push(...counters.map((counter, i) => ({ node: hex(targets[i].nodeId), counter, at: now, resend })));
          if (this.#live !== live) break;
        }
        if (!live.early) next = Math.min(next, frame.sentAt + wait);
      }
      next = Math.min(next, dueAt());
    }
    this.#timer = setTimeout(() => this.#update(), Math.max(0, Math.ceil(Math.min(next, this.#beatAt) - now))).unref();
  }

  #resendAfter(live: Session) {
    if (!live.early) return resendAtMostAfter;
    const { waits, misses, unacknowledged } = this.#stream;
    const [oldest] = unacknowledged.values();
    return resendAfter({ trip: Math.min(...this.#trips.get(this.#fastest ?? "") ?? []), waits, misses, bytes: oldest?.body.length ?? 0 });
  }

  #beat(now: number) {
    const routes = this.#routes.routes(this.#credential);
    if (!routes.length) {
      this.#unroutedAt ??= now;
      if (now - this.#unroutedAt >= unroutedFor) this.#drop(this.#live);
      return;
    }
    this.#unroutedAt = undefined;
    if (this.#live) {
      for (const [counter, { at }] of this.#live.sent) {
        if (now - at <= recent) break;
        this.#live.sent.delete(counter);
      }
      for (const { nodeId } of routes) this.#heartbeat(nodeId);
    } else if (this.#isP) {
      void this.#freshAttempt(now).begun.then(() => this.#offer());
    }
  }

  /** Sends message 1 to a node that has yet to confirm the pair's route. It goes out again once the node does. */
  async #opening(send: (envelope: Uint8Array<ArrayBuffer>) => void) {
    if (!this.#isP || this.#live || this.#closed) return;
    const attempt = this.#freshAttempt(performance.now());
    await attempt.begun;
    if (this.#attempt === attempt) send(this.#wrap(1, attempt.noise!.message1));
  }

  /** A node newly routes the pair. */
  #routed(nodeId: Uint8Array) {
    if (this.#live) this.#heartbeat(nodeId);
    else if (this.#attempt) this.#offer(nodeId);
    else this.#beatAt = 0;
    // Data sent while no node could carry it gets no acknowledgement. The oldest goes again now,
    // and its acknowledgement brings the rest, so a network that comes and goes costs one frame each time.
    const [oldest] = this.#stream.unacknowledged.values();
    if (oldest) oldest.missed = true;
    this.#stream.misses = 0;
    this.#update();
  }

  #freshAttempt(now: number) {
    if (this.#attempt && now - this.#attempt.at < freshKeyAfter) return this.#attempt;
    this.#attempt?.noise?.close();
    const attempt: Attempt = this.#attempt = { at: now, begun: beginSessionV1(this.#keys).then(noise => {
      if (this.#attempt === attempt) attempt.noise = noise;
      else noise.close();
    }) };
    return attempt;
  }

  /** Sends message 1 through one node, or through every node that routes the pair. */
  #offer(only?: Uint8Array) {
    const message1 = this.#attempt?.noise?.message1;
    if (!message1) return;
    for (const { nodeId } of this.#routes.routes(this.#credential)) {
      if (!only || hex(only) === hex(nodeId)) this.#envelope(nodeId, 1, message1);
    }
  }

  #receive(nodeId: Uint8Array, kind: number, payload: Uint8Array) {
    if (this.#closed) return;
    if (kind === 2) this.#open(nodeId, payload);
    else if (kind === 1 && this.#isP) this.#finish(nodeId, payload);
    else if (kind === 1) this.#answers = this.#answers.then(() => this.#answer(nodeId, payload));
  }

  #finish(nodeId: Uint8Array, message2: Uint8Array) {
    const noise = this.#attempt?.noise;
    if (!noise) return;
    let started;
    try {
      started = noise.finish(message2, this.#status(nodeId, none, this.#stream.generation));
    } catch {
      return; // A stale or forged reply. The genuine one can still complete this attempt.
    }
    this.#attempt = undefined;
    const session = new Session(started.session);
    session.sent.set(0n, { node: hex(nodeId), at: performance.now() });
    this.#start(session);
    this.#envelope(nodeId, 2, started.heartbeat);
    this.#update();
  }

  /** Answers the first copy of a message 1, and later copies with the same reply. */
  async #answer(nodeId: Uint8Array, message1: Uint8Array) {
    const ephemeral = hex(message1.subarray(0, 32));
    const node = hex(nodeId);
    for (const candidate of this.#candidates) if (candidate.reply!.expires <= performance.now()) this.#drop(candidate);
    let session = [...this.#candidates, this.#live].find(held => held?.reply?.ephemeral === ephemeral);
    if (!session) {
      // A node that replays old handshakes fills only its own places and displaces nothing.
      if (this.#candidates.filter(({ reply }) => reply!.node === node).length >= maxCandidatesPerNode) return;
      const answered = await replySessionV1(this.#keys, message1).catch(() => undefined);
      if (!answered) return;
      if (this.#closed) return answered.session.close();
      session = new Session(answered.session,
        { ephemeral, node, message2: answered.message2, expires: performance.now() + unconfirmedFor });
      this.#candidates.push(session);
    }
    this.#envelope(nodeId, 1, session.reply!.message2);
    // P sends no data before it has our offer, so that goes along, once per node. The generation can change only
    // when a session starts, which drops the other candidates, or while the live one is undecided.
    if (session === this.#live || this.#live?.decided === false || [...session.sent.values()].some(sent => sent.node === node)) return;
    let offer;
    try {
      [offer] = session.transport.seal(this.#status(nodeId, none, this.#stream.generation));
    } catch {
      return this.#drop(session); // P took too long to confirm these keys.
    }
    session.sent.set(offer.readBigUInt64BE(), { node, at: performance.now() });
    this.#envelope(nodeId, 2, offer);
  }

  #open(nodeId: Uint8Array, payload: Uint8Array) {
    for (const session of [...this.#candidates, this.#live, this.#old]) {
      if (!session) continue;
      let frame;
      try {
        frame = session.transport.open(payload);
      } catch {
        this.#drop(session); // These keys reached their age or message limit.
      }
      if (!frame) continue;
      if (this.#candidates.includes(session)) {
        const others = this.#candidates.filter(candidate => candidate !== session);
        this.#candidates = [];
        for (const { transport } of others) transport.close();
        this.#start(session);
      }
      this.#take(session, nodeId, Buffer.from(payload.subarray(0, 8)).readBigUInt64BE(), frame);
      break;
    }
    this.#update();
  }

  #take(session: Session, nodeId: Uint8Array, counter: bigint, frame: Buffer) {
    const now = session.heardAt = performance.now();
    const node = session.heard = hex(nodeId);
    // Only a counter with no later, higher one can still become the highest recent counter.
    session.received.set(node, [...(session.received.get(node) ?? []).filter(entry => entry.counter > counter && now - entry.at <= recent),
      { counter, at: now }]);
    if (frame[0] === 3) this.#routes.receiveCertificate(this.#credential, frame);
    else if (frame[0] === 1 && frame.length >= 9 && session.decided) {
      const stream = this.#stream;
      const sequence = Number(frame.readBigUInt64BE(1));
      if (sequence > stream.delivered && sequence <= stream.delivered + maxFrames && !stream.buffered.has(sequence)) {
        stream.buffered.set(sequence, frame.subarray(9));
      }
      for (let body; !this.#closed && (body = stream.buffered.get(stream.delivered + 1));) {
        this.#options.onData(body);
        stream.buffered.delete(++stream.delivered);
      }
      // A copy of delivered data needs one too: the peer missed the last.
      this.#acknowledge = { at: this.#acknowledge?.at ?? now + acknowledgeAfter, nodeId };
    } else if (frame[0] === 2 && frame.length === 73) {
      const beat = readHeartbeat(frame);
      if (session === this.#live && !session.decided) this.#decide(session, beat.offered);
      const { generation, unacknowledged } = this.#stream;
      if (beat.current === generation && beat.delivered !== none) {
        const through = hex(beat.nodeId);
        this.#progress(session === this.#live ? through : undefined, beat, now);
        for (const [sequence, { last, message }] of unacknowledged) {
          if (sequence > beat.delivered) break;
          unacknowledged.delete(sequence);
          if (last) message.resolve();
        }
        // A node keeps the order, so the peer never got the next frame if it got a later one through the same node.
        const [oldest] = unacknowledged.values();
        const copy = oldest?.copies.at(-1);
        if (session === this.#live && copy?.node === through && beat.counter !== none && copy.counter < beat.counter) oldest.missed = true;
      }
      if (hex(beat.nodeId) === node) this.#acknowledged(session, nodeId, beat.counter, now);
      this.#routes.seekList(nodeId, beat.nodeListSequence);
      if (session === this.#live && now - (session.echoedAt.get(node) ?? -Infinity) >= echoAfter) {
        session.echoedAt.set(node, now);
        this.#transmit(echoFrame(counter), [{ nodeId }]);
        this.#transmit(earlyFrame, [{ nodeId }]);
      }
    } else if (frame[0] === 5 && frame.length === 9) {
      const sent = this.#acknowledged(session, nodeId, frame.readBigUInt64BE(1), now);
      if (sent) this.#trips.set(node, [...(this.#trips.get(node) ?? []).slice(1 - keptTrips), now - sent.at]);
    } else if (frame[0] === earlyFrame[0] && frame.length === 1) session.early = true;
    else if (frame[0] === closeFrame[0] && frame.length === 1) this.#drop(session);
  }

  /** Learns from an acknowledgement that covers new frames how long the next one may take, and what else was lost. */
  #progress(node: string | undefined, beat: { counter: bigint; delivered: bigint }, now: number) {
    const stream = this.#stream;
    const frames = [...stream.unacknowledged];
    const waiting = frames.filter(([sequence]) => sequence > beat.delivered).map(([, frame]) => frame);
    const covered = frames.slice(0, frames.length - waiting.length).map(([, frame]) => frame);
    if (!covered.length) return;
    const copy = beat.counter === none || !node ? undefined : arrivedCopy(covered[0].copies, node, beat.counter);
    // A resend may have waited behind frames that were lost anyway.
    if (copy && !copy.resend) {
      stream.waits = [...stream.waits.slice(1 - keptWaits), { ms: now - Math.max(copy.at, stream.progressAt), bytes: covered[0].body.length }];
    }
    [stream.progressAt, stream.misses] = [now, 0];
    if (!copy?.resend || !covered.at(-1)!.copies.at(-1)?.resend) return;
    // Only resends got through, so the frames sent before them were probably lost too. Each lets two more go.
    for (const frame of waiting.filter(({ sentAt }) => sentAt < copy.at).slice(0, 2 * covered.length)) frame.missed = true;
  }

  /** Records that the peer received this counter through the node it was sent through. Returns what was sent. */
  #acknowledged(session: Session, nodeId: Uint8Array, counter: bigint, now: number) {
    const sent = session.sent.get(counter);
    if (session !== this.#live || sent?.node !== hex(nodeId)) return;
    this.#routes.acknowledged(this.#credential, nodeId, { sentAt: sent.at, receivedAt: now });
    return sent;
  }

  /**
   * Where to send a frame: the node with the shortest round trip, or for a resend another two-way node.
   * Both ends time the same path, so they choose alike. Until a peer answers with echoes, the node it was last heard on.
   */
  #targets(live: Session, resend?: Outgoing) {
    const now = performance.now();
    const trips = new Map(this.#routes.routes(this.#credential).map(route => {
      const node = hex(route.nodeId);
      const heardAt = live.received.get(node)?.at(-1)?.at ?? -Infinity;
      return [route, route.twoWay && now - heardAt < quietAfter ? Math.min(...this.#trips.get(node) ?? []) : Infinity];
    }));
    const routes = [...trips.keys()].sort((a, b) => trips.get(a) === trips.get(b) ? 0 : trips.get(a)! - trips.get(b)!);
    const another = resend && resend.sentAt > 0 && routes.find(route => route.twoWay && hex(route.nodeId) !== resend.node);
    if (another) return [another];
    const on = (node?: string) => routes.find(route => hex(route.nodeId) === node);
    const best = routes.length ? trips.get(routes[0])! : Infinity;
    const current = on(this.#fastest);
    // Only a clear difference moves the pair, so nodes that are about as fast do not take turns.
    if (best < Infinity && (!current || trips.get(current)! > Math.max(best + 20, best * 1.25))) {
      this.#fastest = hex(routes[0].nodeId);
    }
    const target = best < Infinity ? on(this.#fastest) : on(live.heard);
    return target ? [target] : routes;
  }

  #heartbeat(nodeId: Uint8Array) {
    const live = this.#live;
    if (!live) return;
    const now = performance.now();
    const heard = live.received.get(hex(nodeId))?.find(({ at }) => now - at <= recent);
    this.#transmit(this.#status(nodeId, heard?.counter ?? none, live.offered), [{ nodeId }]);
  }

  #status(nodeId: Uint8Array, counter: bigint, offered: bigint) {
    const { generation, delivered } = this.#stream;
    return heartbeatFrame({ nodeId, counter, delivered: BigInt.asUintN(64, BigInt(delivered)),
      nodeListSequence: this.#routes.nodeListSequence, offered, current: generation });
  }

  /** Seals the frame under its own counter for each node. Returns the counters in order. */
  #transmit(frame: Uint8Array, targets: { nodeId: Uint8Array }[]) {
    const counters: bigint[] = [];
    for (const { nodeId } of targets) {
      const live = this.#live;
      if (!live) break;
      let sealed;
      try {
        [sealed] = live.transport.seal(frame);
      } catch {
        this.#drop(live); // These keys reached their age or message limit.
        break;
      }
      const counter = sealed.readBigUInt64BE();
      live.sent.set(counter, { node: hex(nodeId), at: performance.now() });
      counters.push(counter);
      this.#envelope(nodeId, 2, sealed);
    }
    return counters;
  }

  #envelope(nodeId: Uint8Array, kind: number, payload: Uint8Array) {
    this.#routes.routes(this.#credential).find(route => hex(route.nodeId) === hex(nodeId))?.send(this.#wrap(kind, payload));
  }

  #wrap(kind: number, payload: Uint8Array) {
    const [, e, p] = this.#keys.pair;
    const head = Buffer.alloc(8);
    head[0] = kind;
    head.writeUInt16BE(payload.length, 6);
    return Buffer.concat([...(this.#isP ? [e, p] : [p, e]), head, payload]);
  }
}
