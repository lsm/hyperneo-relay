import { createHash } from "node:crypto";
import { connectNode, seekList, type RelayEndpoint } from "./connect.ts";
import { coreClockSkew } from "./core.ts";
import type { RelayListStore } from "./lists.ts";
import { rendezvousOrder } from "./rendezvous.ts";
import type { RelayCoreClient } from "./requests.ts";
import { RelayNodeSelection, twoWayUntil, windowSize, type Acknowledgement } from "./selection.ts";

const resendAfter = 5_000;
// After the network returns: how often a node may be dialed, and how long a dial from before may still take.
const [redialAfter, staleDialFor] = [1_000, 2_000];
const certificateEvery = 12 * 3_600_000;
const moveBefore = 60;
const pendingWindowEvery = 10_000;
const pendingWindows = 50;
const waitAgainAfter = 30_000;
const ticketLifetime = 600_000;
const inviteLifetime = 1_200_000;
const [askAfter, askAtMostAfter] = [5_000, 60_000];
const askTimeout = 160_000;
const pairsPerAsk = 32;
const certificateFrame = Buffer.of(3);

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
const endpointOf = (certificate: Uint8Array) => hex(certificate.subarray(0, 32));
/** Reads a core reply. Throws its error code, or `invalid_message`, when it is not a success. */
function coreReply({ status, body }: { status: number; body: Buffer }) {
  const message = JSON.parse(body.toString());
  if (status < 200 || status > 299) throw new Error(message?.code ?? "invalid_message");
  return message;
}
const expiryOf = (certificate: Uint8Array) => Number(Buffer.from(certificate).readBigInt64BE(137));

export type RelayPair = {
  /** The 224-byte active pair record. */
  record: Uint8Array;
  peerCertificate: Uint8Array;
  /** The peer's pinned X25519 key. */
  peerKey: Uint8Array;
  /**
   * Stores the peer's renewed certificate. The receipt for one from the peer goes out once this returns.
   * It may also come from the core, so it is never a sign that the peer is online.
   */
  savePeerCertificate(certificate: Uint8Array): void;
  /** Sends one session-layer frame to the peer. Drop it when there is no session; it is sent again. */
  send(frame: Uint8Array): void;
  /** A node newly routes the pair. */
  routed?(nodeId: Uint8Array): void;
  /** Sends the first handshake message, if one is due, to a node that has yet to confirm the pair's route. */
  opening?(send: (envelope: Uint8Array<ArrayBuffer>) => void): void;
  /** Takes the payload of an envelope from the peer. It is not authenticated. */
  receive?(nodeId: Uint8Array, kind: number, payload: Uint8Array): void;
};
/** A node matched both ends of a pending pairing. The ticket and the redeemer's certificate are verified. */
export type PendingMatch = { nodeId: Uint8Array; ticket: Uint8Array; certificate: Uint8Array };
type Options = {
  /** Renews this end's certificate and fetches its peers' when the saved ones no longer work. */
  core?: Pick<RelayCoreClient, "renewCertificate" | "peerCertificates">;
  /** The core says this endpoint is revoked, which is final. The routes make no more core requests. */
  onRevoked?: () => void;
  open?: (url: string) => WebSocket;
  onEnvelope?: (nodeId: Uint8Array, envelope: Uint8Array) => void;
};

/**
 * A control message to repeat until the node confirms it. A stalled one no longer carries the pair.
 * The node's errors do not name a request. One is refused if it is still unconfirmed when its resend
 * is due and the node has answered `certificate_invalid` since the last send.
 */
type Request = { sendAt: number; stalled: boolean; invalid?: boolean; refused?: boolean };
type Link = Request & { id: Uint8Array; signingKey: Uint8Array; socket: WebSocket; notAfter: number };
type ListedNode = { id: Uint8Array; signingKey: Uint8Array; host: string; port: number };
type Route = Request & { link: Link; e: number; p: number; evidence: Acknowledgement[] };
type PairState = RelayPair & {
  peerId: string;
  isE: boolean;
  selection: RelayNodeSelection;
  routes: Map<string, Route>;
  /** The nodes the pair wants, and when to repeat a `route` that went out before the node was ready. */
  wanted: Set<string>;
  repeatAt: Map<string, number>;
  certificate: { sendAt: number; acknowledged: boolean };
  /** When the saved peer certificate expires, or 0 if it does not verify. */
  validUntil: number;
  askedAt: number;
  /** P sent an envelope since E's last ask. */
  heard: boolean;
};
type Pending = {
  credentialId: Uint8Array;
  startedAt: number;
  endsAt: number;
  /** The redeemer's ticket. The inviter has none and waits for a match. */
  ticket?: Uint8Array;
  onRoute?: (nodeId: Uint8Array) => void;
  onMatch?: (match: PendingMatch) => void;
  waits: Map<string, { link: Link; sendAt: number }>;
};

/**
 * Keeps one endpoint's node connections and routes its pairs on them, through
 * certificate renewals at either end. Give each endpoint one instance.
 */
export class RelayRoutes {
  readonly #store: RelayListStore;
  readonly #options: Options;
  readonly #links = new Map<string, Link>();
  readonly #dialAt = new Map<string, number>();
  readonly #dialedAt = new Map<string, number>();
  /** The dials that have not finished. */
  readonly #dials = new Map<string, AbortController>();
  /** Nodes whose dial or connection began before the network returned. When it ends, the next one does not wait. */
  readonly #stale = new Set<string>();
  readonly #pairs = new Map<string, PairState>();
  readonly #pending = new Map<string, Pending>();
  readonly #abort = new AbortController();
  readonly #unwatch: () => void;
  /** Whether each node that answered a dial, or let it time out, refused this end's current certificate. */
  readonly #refusals = new Map<string, boolean>();
  /** Nodes that got early messages and have not answered `ready` since. */
  readonly #early = new Set<string>();
  #endpoint: RelayEndpoint;
  #validUntil: number;
  #asking = false;
  #revoked = false;
  #askedAt = -Infinity;
  #askGap = 0;
  #timer?: ReturnType<typeof setTimeout>;
  #woken = false;

  constructor(store: RelayListStore, endpoint: RelayEndpoint, options: Options = {}) {
    this.#store = store;
    this.#endpoint = endpoint;
    this.#validUntil = this.#validity(endpoint.certificate);
    this.#options = options;
    this.#unwatch = store.watchLists(() => this.#wake());
  }

  /** This endpoint's key and current certificate. */
  get endpoint() { return this.#endpoint; }

  addPair(pair: RelayPair) {
    const [credential, e, p] = [0, 32, 64].map(at => hex(pair.record.subarray(at, at + 32)));
    const own = endpointOf(this.#endpoint.certificate);
    const peerId = own === e ? p : e;
    if (pair.record.length !== 224 || own !== e && own !== p || endpointOf(pair.peerCertificate) !== peerId) {
      throw new Error("invalid_pair_record");
    }
    this.#pairs.set(credential, { ...pair, peerId, isE: own === e, routes: new Map(), wanted: new Set(), repeatAt: new Map(),
      selection: new RelayNodeSelection(pair.record.subarray(0, 32)), certificate: { sendAt: 0, acknowledged: false },
      validUntil: this.#validity(pair.peerCertificate), askedAt: -Infinity, heard: false });
    this.#wake();
  }

  /**
   * Waits on the nodes for the peer that redeems this credential, for up to 20
   * minutes. Call it as soon as the core issues the credential, before showing
   * it. `onMatch` runs for each node that matches, again if the peer reconnects there.
   */
  awaitPending(credentialId: Uint8Array, onMatch: (match: PendingMatch) => void) {
    const now = performance.now();
    this.#addPending({ credentialId, startedAt: now, endsAt: now + inviteLifetime, onMatch, waits: new Map() });
  }

  /**
   * Meets the inviter on the nodes. Pass the ticket and `firstSentAt` from the
   * redemption as soon as it returns. `onRoute` runs after each `route_pending`.
   */
  routePending(ticket: Uint8Array, firstSentAt: number, onRoute?: (nodeId: Uint8Array) => void) {
    const body = this.#store.verifyTicket(ticket);
    if (hex(body.subarray(64, 96)) !== endpointOf(this.#endpoint.certificate)) throw new Error("identity");
    // The ticket was issued before this call, so this outlasts it whatever the wall clock says.
    this.#addPending({ credentialId: body.subarray(0, 32), startedAt: firstSentAt,
      endsAt: performance.now() + ticketLifetime, ticket, onRoute, waits: new Map() });
  }

  /** The nodes holding this end's wait. Undefined once the pending pairing has ended. */
  pendingRoutes(credentialId: Uint8Array) {
    const pending = this.#pending.get(hex(credentialId));
    return pending && [...pending.waits.values()].map(({ link }) => ({
      nodeId: link.id, send: (envelope: Uint8Array<ArrayBuffer>) => link.socket.send(envelope),
    }));
  }

  /** Stops a pending pairing that finished or was abandoned. */
  endPending(credentialId: Uint8Array) {
    this.#pending.delete(hex(credentialId));
    this.#wake();
  }

  /** Installs this endpoint's renewed certificate on every node and sends it to every peer. */
  renew(certificate: Uint8Array) {
    if (endpointOf(certificate) !== endpointOf(this.#endpoint.certificate)) throw new Error("identity");
    if (expiryOf(certificate) <= expiryOf(this.#endpoint.certificate)) return;
    this.#endpoint = { ...this.#endpoint, certificate };
    this.#validUntil = this.#validity(certificate);
    this.#refusals.clear();
    for (const link of this.#links.values()) link.sendAt = 0;
    for (const pair of this.#pairs.values()) {
      pair.certificate = { sendAt: 0, acknowledged: false };
      for (const route of pair.routes.values()) route.sendAt = 0;
    }
    this.#wake();
  }

  /**
   * Call when the network returns, or the device moves to another one. Nodes without a connection are dialed
   * at once, and pairs waiting for a peer's certificate ask the core without the longer delays. A connection
   * that is still open stays; if it then ends, its node is dialed again at once.
   */
  networkReturned() {
    this.#askGap = 0;
    for (const [id, dialedAt] of this.#dialedAt) {
      const dial = this.#dials.get(id);
      if (dial || this.#links.has(id)) this.#stale.add(id);
      else this.#dialAt.set(id, dialedAt + redialAfter);
      // A dial made on the old network may get no answer until its timeout.
      if (dial) setTimeout(() => dial.abort(), staleDialFor).unref();
    }
    this.#wake();
  }

  /** The nodes that route this pair now. An envelope sent on one reaches the peer if it is connected there. */
  routes(credentialId: Uint8Array) {
    const now = performance.now();
    return this.#active(this.#pairs.get(hex(credentialId))).map(({ link, evidence }) => ({
      nodeId: link.id, twoWay: twoWayUntil({ evidence }, now) > now, send: (envelope: Uint8Array<ArrayBuffer>) => link.socket.send(envelope),
    }));
  }

  /** Reports that a heartbeat from the peer, read through this node, acknowledged a send through it. */
  acknowledged(credentialId: Uint8Array, nodeId: Uint8Array, evidence: Acknowledgement) {
    const route = this.#pairs.get(hex(credentialId))?.routes.get(hex(nodeId));
    if (!route || route.evidence[0]?.sentAt > evidence.sentAt) return;
    route.evidence = [evidence];
    this.#wake();
  }

  /** Drops the pair's two-way evidence, which counts only under the session that produced it. */
  forgetEvidence(credentialId: Uint8Array) {
    for (const route of this.#pairs.get(hex(credentialId))?.routes.values() ?? []) route.evidence = [];
    this.#wake();
  }

  /** The node-list sequence to announce in heartbeats. */
  get nodeListSequence() { return this.#store.versions.sequence; }

  /** Asks this node for its lists when a peer's heartbeat announced a higher sequence than ours. */
  seekList(nodeId: Uint8Array, sequence: bigint) {
    seekList(this.#store, nodeId, sequence);
  }

  /** Takes an authenticated certificate frame (session type 3): the peer's certificate or its receipt for ours. */
  receiveCertificate(credentialId: Uint8Array, frame: Uint8Array) {
    const pair = this.#pairs.get(hex(credentialId));
    if (!pair || frame[0] !== certificateFrame[0]) return;
    const body = Buffer.from(frame.subarray(1));
    if (body.length === 32) {
      if (pair.certificate.acknowledged || !body.equals(hash(this.#endpoint.certificate))) return;
      pair.certificate.acknowledged = true;
      pair.certificate.sendAt += certificateEvery - resendAfter;
      return this.#wake();
    }
    try {
      if (hex(this.#store.verifyCertificate(body).subarray(0, 32)) !== pair.peerId) return;
    } catch {
      return; // Without a receipt the peer sends it again.
    }
    if (expiryOf(body) > expiryOf(pair.peerCertificate)) {
      this.#adopt(pair, body);
    }
    pair.send(Buffer.concat([certificateFrame, hash(pair.peerCertificate)]));
  }

  close() {
    this.#abort.abort();
    this.#unwatch();
    clearTimeout(this.#timer);
    for (const { socket } of this.#links.values()) socket.close();
  }

  #addPending(pending: Pending) {
    this.#pending.set(hex(pending.credentialId), pending);
    this.#wake();
  }

  #validity(certificate: Uint8Array) {
    try {
      this.#store.verifyCertificate(certificate);
      return expiryOf(certificate) + Number(coreClockSkew);
    } catch {
      return 0;
    }
  }

  #adopt(pair: PairState, certificate: Uint8Array) {
    pair.savePeerCertificate(certificate);
    pair.peerCertificate = certificate;
    pair.validUntil = this.#validity(certificate);
    pair.heard = false;
    for (const route of pair.routes.values()) route.sendAt = 0;
    this.#wake();
  }

  /** Whether some node may still accept this end's certificate. */
  #ownUsable() {
    if (this.#store.now > this.#validUntil) return false;
    if (this.#links.size) return [...this.#links.values()].some(link => !link.refused);
    const undecided = [...this.#dialAt].some(([id, at]) => at === Infinity && !this.#refusals.has(id));
    return undecided || ![...this.#refusals.values()].includes(true);
  }

  #peerUsable(pair: PairState) {
    // A node that has not confirmed this end's own certificate may be refusing that one.
    const routes = [...pair.routes.values()].filter(({ link }) => link.notAfter === expiryOf(this.#endpoint.certificate));
    return this.#store.now <= pair.validUntil && (!routes.length || routes.some(route => !route.refused));
  }

  /** The pairs to ask the core about, those asked longest ago first. E waits only for a peer it has heard. */
  #waiting() {
    return [...this.#pairs.values()].filter(pair => (!pair.isE || pair.heard) && !this.#peerUsable(pair))
      .sort((a, b) => a.askedAt === b.askedAt ? 0 : a.askedAt - b.askedAt);
  }

  /** Asks the core when something waits and the shared timer allows it. Otherwise returns when to look again. */
  #ask(now: number) {
    const { core } = this.#options;
    if (!core || this.#asking || this.#revoked || this.#ownUsable() && !this.#waiting().length) return Infinity;
    const askAt = this.#askedAt + Math.max(this.#askGap, askAfter);
    if (now < askAt) return askAt;
    this.#asking = true;
    this.#askedAt = now;
    void this.#fetchCertificates(core, now).catch(error => {
      // Anything else can pass: the core may be unreachable, or the account disabled for a while.
      this.#revoked = error instanceof Error && error.message === "revoked";
      return false;
    }).then(usable => {
      this.#asking = false;
      this.#askGap = usable ? askAfter : Math.min(Math.max(2 * this.#askGap, askAfter), askAtMostAfter);
      this.#wake();
      if (this.#revoked) this.#options.onRevoked?.();
    });
    return Infinity;
  }

  /** Returns whether a usable peer certificate came back. */
  async #fetchCertificates(core: NonNullable<Options["core"]>, now: number) {
    const signal = AbortSignal.any([this.#abort.signal, AbortSignal.timeout(askTimeout)]);
    if (!this.#ownUsable()) {
      const certificate = Buffer.from(coreReply(await core.renewCertificate()(signal)).certificate, "hex");
      this.#store.verifyCertificate(certificate);
      this.renew(certificate);
    }
    const asked = this.#waiting().slice(0, pairsPerAsk);
    if (!asked.length) return false;
    for (const pair of asked) Object.assign(pair, { askedAt: now, heard: false });
    const { certificates } = coreReply(await core.peerCertificates(asked.map(pair => pair.record.subarray(0, 32)))(signal));
    return asked.filter((pair, i) => this.#takeReturned(pair, certificates[i])).length > 0;
  }

  #takeReturned(pair: PairState, returned: unknown) {
    // A session may have brought a newer one meanwhile, and the nodes may already refuse this one.
    if (typeof returned !== "string" || this.#peerUsable(pair)) return false;
    const certificate = Buffer.from(returned, "hex");
    // The endpoint ID is the hash of the signing key, so it covers that key too.
    if (!this.#validity(certificate) || endpointOf(certificate) !== pair.peerId ||
      !certificate.subarray(64, 96).equals(pair.peerKey) || expiryOf(certificate) <= expiryOf(pair.peerCertificate)) return false;
    this.#adopt(pair, certificate);
    return true;
  }

  #active(pair?: PairState) {
    return [...pair?.routes.values() ?? []].filter(route => route.e && !route.stalled && !route.link.stalled);
  }

  // Callers may change several things at once, or be inside a callback from #update.
  #wake() {
    if (this.#woken || this.#abort.signal.aborted) return;
    this.#woken = true;
    queueMicrotask(() => {
      this.#woken = false;
      this.#update();
    });
  }

  /** Sends whatever is due, then sleeps until the next resend, dial or window deadline. */
  #update() {
    clearTimeout(this.#timer);
    if (this.#abort.signal.aborted) return;
    const now = performance.now();
    let next = Infinity;
    const request = (pending: Request, expires: number, message: object, link: Link) => {
      if (pending.sendAt <= now) {
        // Only an unanswered request stalls, so a renewal in the last minute still gets its first try.
        pending.stalled = pending.sendAt > 0 && expires - this.#store.now <= moveBefore;
        pending.refused = pending.sendAt > 0 && pending.invalid;
        pending.invalid = false;
        pending.sendAt = now + resendAfter;
        link.socket.send(JSON.stringify(message));
      }
      next = Math.min(next, pending.sendAt);
    };

    const confirmed = { stalled: false, invalid: false, refused: false };
    const recheck = (validUntil: number) => {
      const left = validUntil - this.#store.now;
      if (left >= 0) next = Math.min(next, now + (left + 1) * 1_000);
    };

    const { certificate } = this.#endpoint;
    recheck(this.#validUntil);
    for (const link of this.#links.values()) {
      if (link.notAfter === expiryOf(certificate)) Object.assign(link, confirmed);
      else request(link, link.notAfter, { type: "renew", certificate: hex(certificate) }, link);
    }
    for (const pair of this.#pairs.values()) {
      const [eCert, pCert] = this.#certificates(pair);
      recheck(pair.validUntil);
      for (const route of pair.routes.values()) {
        // Without a valid certificate the connection stays open, so that E can hear P on it.
        if (this.#store.now > pair.validUntil) Object.assign(route, confirmed, { e: 0, p: 0, sendAt: 0 });
        else if (route.e === expiryOf(eCert) && route.p === expiryOf(pCert)) Object.assign(route, confirmed);
        else request(route, Math.min(route.e, route.p), this.#request(pair), route.link);
      }
      next = Math.min(next, this.#place(pair, now));
      if (pair.certificate.sendAt <= now) {
        pair.certificate = { sendAt: now + resendAfter, acknowledged: false };
        pair.send(Buffer.concat([certificateFrame, certificate]));
      }
      next = Math.min(next, pair.certificate.sendAt);
    }
    for (const [id, pending] of this.#pending) {
      if (now >= pending.endsAt) this.#pending.delete(id);
      else next = Math.min(next, pending.endsAt, this.#wait(pending, now));
    }
    next = Math.min(next, this.#ask(now));
    const routed = new Set([...[...this.#pairs.values()].flatMap(pair => [...pair.routes.keys()]),
      ...[...this.#pending.values()].flatMap(pending => [...pending.waits.keys()])]);
    if (this.#store.currentNodes) for (const [id, link] of this.#links) if (!routed.has(id)) link.socket.close();
    if (next < Infinity) this.#timer = setTimeout(() => this.#update(), Math.ceil(next - now)).unref();
  }

  #certificates(pair: PairState) {
    const { certificate } = this.#endpoint;
    return pair.isE ? [certificate, pair.peerCertificate] : [pair.peerCertificate, certificate];
  }

  #request(pair: PairState) {
    const [e, p] = this.#certificates(pair).map(hex);
    return { type: "route", record: hex(pair.record), e_cert: e, p_cert: p };
  }

  /**
   * Sends what can go right behind `authenticate`: each pair's `route`, and P's first handshake message. Nothing if
   * the last dial ended on them, since a node that closes with messages unread loses the error that says why.
   */
  #sendEarly(id: string, socket: WebSocket) {
    if (this.#early.has(id)) return;
    for (const pair of this.#pairs.values()) {
      if (!pair.wanted.has(id) || this.#store.now > pair.validUntil) continue;
      this.#early.add(id);
      pair.repeatAt.set(id, performance.now() + resendAfter);
      socket.send(JSON.stringify(this.#request(pair)));
      pair.opening?.(envelope => socket.send(envelope));
    }
  }

  /** Dials and routes the pair's open windows. Returns when to look again. */
  #place(pair: PairState, now: number) {
    const list = this.#store.currentNodes;
    if (!list) return Infinity;
    const active = this.#active(pair).map(({ link, evidence }) => ({ id: link.id, signingKey: link.signingKey, evidence }));
    const { connect, retainedRoutes, nextCheckAt = Infinity } = pair.selection.select(now, list, active);
    const wanted = pair.wanted = new Set([...connect, ...retainedRoutes].map(node => hex(node.id)));
    for (const id of pair.routes.keys()) if (!wanted.has(id)) pair.routes.delete(id);
    let next = nextCheckAt;
    for (const node of connect) {
      const id = hex(node.id);
      const link = this.#links.get(id);
      if (!link) next = Math.min(next, this.#redial(node, now));
      else if (!pair.routes.has(id)) {
        pair.routes.set(id, { link, e: 0, p: 0, evidence: [], sendAt: pair.repeatAt.get(id) ?? 0, stalled: false });
        pair.repeatAt.delete(id);
        this.#wake();
      }
    }
    return next;
  }

  /** Dials the pending pairing's due windows and renews its waits. Returns when to look again. */
  #wait(pending: Pending, now: number) {
    const { credentialId, startedAt, ticket, onRoute, waits } = pending;
    let next = Infinity;
    const list = this.#store.currentNodes;
    if (list) {
      const windows = Math.min(pendingWindows, 1 + Math.floor((now - startedAt) / pendingWindowEvery));
      if (windows < pendingWindows) next = startedAt + windows * pendingWindowEvery;
      const nodes = new Map(list.nodes.map(node => [hex(node.id), node]));
      // Windows only add, so a wait outside a newer list's order stays until its connection closes.
      for (const id of rendezvousOrder(credentialId, list.nodes.map(node => node.id)).slice(0, windows * windowSize).map(hex)) {
        const link = this.#links.get(id);
        if (!link) next = Math.min(next, this.#redial(nodes.get(id)!, now));
        else if (!waits.has(id)) waits.set(id, { link, sendAt: 0 });
      }
    }
    for (const wait of waits.values()) {
      if (wait.sendAt <= now) {
        wait.sendAt = now + waitAgainAfter;
        wait.link.socket.send(JSON.stringify(ticket
          ? { type: "route_pending", ticket: hex(ticket), p_cert: hex(this.#endpoint.certificate) }
          : { type: "await_pending", credential_id: hex(credentialId) }));
        onRoute?.(wait.link.id);
      }
      next = Math.min(next, wait.sendAt);
    }
    return next;
  }

  /** Dials an unconnected node when it is due. Otherwise returns when it will be. */
  #redial(node: ListedNode, now: number) {
    const dialAt = this.#dialAt.get(hex(node.id)) ?? 0;
    if (dialAt > now) return dialAt;
    void this.#dial(node);
    return Infinity;
  }

  async #dial(node: ListedNode) {
    const id = hex(node.id);
    const endpoint = this.#endpoint;
    const { signal } = this.#abort;
    this.#dialAt.set(id, Infinity);
    this.#dialedAt.set(id, performance.now());
    const dial = new AbortController();
    this.#dials.set(id, dial);
    const plain = this.#early.has(id);
    for (const pair of this.#pairs.values()) pair.repeatAt.delete(id);
    try {
      const { socket, nodeId, rest } = await connectNode(this.#store, node, endpoint, { open: this.#options.open,
        signal: AbortSignal.any([signal, dial.signal]),
        early: (nodeId, socket) => { if (hex(nodeId) === id) this.#sendEarly(id, socket); } });
      if (signal.aborted || hex(nodeId) !== id) {
        socket.close();
        throw new Error("unknown_node");
      }
      this.#dials.delete(id);
      const link: Link = { id: nodeId, signingKey: node.signingKey, socket, notAfter: expiryOf(endpoint.certificate),
        sendAt: 0, stalled: false };
      socket.addEventListener("message", event => this.#receive(link, event.data));
      socket.addEventListener("close", () => {
        this.#links.delete(id);
        this.#dialAt.set(id, this.#nextDial(id));
        this.#refusals.delete(id);
        for (const pair of this.#pairs.values()) pair.routes.delete(id);
        for (const { waits } of this.#pending.values()) waits.delete(id);
        this.#wake();
      }, { once: true });
      this.#links.set(id, link);
      this.#early.delete(id);
      this.#update(); // Creates the routes that these messages belong to.
      for (const data of rest) this.#receive(link, data);
    } catch (error) {
      const refused = error instanceof Error && error.message === "certificate_invalid";
      this.#dials.delete(id);
      // A stopped dial says nothing about the node.
      if (dial.signal.aborted) this.#early.delete(id);
      // A dial that ended on early messages is repeated at once without them.
      const again = !refused && !plain && this.#early.has(id);
      this.#dialAt.set(id, again ? performance.now() : this.#nextDial(id));
      if (!dial.signal.aborted && endpoint === this.#endpoint) this.#refusals.set(id, refused);
    }
    this.#wake();
  }

  /** When to dial a node again after its dial or connection ended. */
  #nextDial(id: string) {
    return this.#stale.delete(id) ? this.#dialedAt.get(id)! + redialAfter : performance.now() + resendAfter;
  }

  #deliver(link: Link, envelope: Uint8Array) {
    this.#options.onEnvelope?.(link.id, envelope);
    const [to, from] = [endpointOf(envelope), endpointOf(envelope.subarray(32))];
    if (to !== endpointOf(this.#endpoint.certificate)) return;
    for (const pair of this.#pairs.values()) {
      if (pair.peerId !== from) continue;
      if (!pair.heard && !pair.routes.get(hex(link.id))?.e && !this.#peerUsable(pair)) {
        pair.heard = true;
        this.#wake();
      }
      pair.receive?.(link.id, envelope[64], envelope.subarray(72));
    }
  }

  #receive(link: Link, data: string | ArrayBuffer) {
    if (typeof data !== "string") return this.#deliver(link, new Uint8Array(data));
    let message;
    try {
      message = JSON.parse(data);
    } catch {
      return; // An unconfirmed request is sent again.
    }
    if (message?.type === "pending") return this.#match(link, message);
    if (message?.type === "error" && message.code === "certificate_invalid") {
      for (const pending of [link, ...[...this.#pairs.values()].flatMap(pair => pair.routes.get(hex(link.id)) ?? [])]) {
        pending.invalid = true;
      }
      return;
    }
    if (message?.type === "renewed") link.notAfter = message.not_after;
    else if (message?.type === "routed") {
      const route = this.#pairs.get(message.credential_id)?.routes.get(hex(link.id));
      if (route) {
        const added = !route.e;
        [route.e, route.p] = [message.e_not_after, message.p_not_after];
        if (added) this.#pairs.get(message.credential_id)?.routed?.(link.id);
      }
    } else return;
    this.#wake();
  }

  #match({ id }: Link, message: { ticket: string; p_cert: string }) {
    let pending: Pending | undefined;
    let match: PendingMatch;
    try {
      match = { nodeId: id, ticket: Buffer.from(message.ticket, "hex"), certificate: Buffer.from(message.p_cert, "hex") };
      const ticket = this.#store.verifyTicket(match.ticket);
      const redeemer = this.#store.verifyCertificate(match.certificate).subarray(0, 32);
      if (hex(ticket.subarray(32, 64)) !== endpointOf(this.#endpoint.certificate) ||
        !redeemer.equals(ticket.subarray(64, 96))) return;
      pending = this.#pending.get(hex(ticket.subarray(0, 32)));
    } catch {
      return; // The node is untrusted. Another node can still match.
    }
    if (!pending?.waits.has(hex(id))) return;
    // The ticket exists by now, so it has expired by then.
    pending.endsAt = Math.min(pending.endsAt, performance.now() + ticketLifetime);
    pending.onMatch?.(match);
  }
}
